//! Read-only BlueZ D-Bus BLE discovery & multi-vendor MTA advertisement parser (`P8-T02-R04`).
//!
//! Uses `zbus` on the system bus without enabling BlueZ experimental features or restarting
//! `bluetoothd`. Deduplicates peers by redacted session hash so raw MAC addresses are never leaked.

use crate::ble_adv::{decode_sd_ffff_name, UUID_MTA_SD_01FF};
use crate::error::{NearbyError, Result};
use crate::security::redact_mac;
use crate::vendor::{
    classify_mta_uuid, infer_vendor, parse_mta_6byte_service_uuid, MtaVendor, MtaVersion,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use zbus::Connection;

const DBUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Discovered nearby MTA-compatible peer (privacy-redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    /// Opaque redacted peer identifier (`peer-<hash8>`), never raw MAC.
    pub peer_id: String,
    /// User-visible device name when broadcast.
    pub display_name: String,
    /// Inferred vendor ecosystem (vivo, OPPO, OnePlus, realme, Xiaomi, Honor, generic, etc.).
    pub vendor: MtaVendor,
    /// Matched MTA protocol version(s).
    pub mta_versions: Vec<MtaVersion>,
    /// Matched MTA service UUID hints.
    pub matched_uuids: Vec<String>,
    /// RSSI in dBm if reported by BlueZ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi: Option<i16>,
    /// Whether the peer advertised 5 GHz Wi-Fi Direct capability in its 6-byte service data UUID.
    #[serde(default)]
    pub supports_5ghz: bool,
    /// Short 4-hex-digit sender ID decoded from a 27-byte MTA name frame when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_id: Option<String>,
}

/// Decoded fields extracted from a device's BLE `ServiceData` entries.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DecodedServiceData {
    pub(crate) name: Option<String>,
    pub(crate) sender_id: Option<String>,
    pub(crate) brand: Option<MtaVendor>,
    pub(crate) supports_5ghz: bool,
    pub(crate) has_6byte_mta: bool,
    pub(crate) has_27byte_name: bool,
}

pub(crate) fn decode_mta_service_data_entries<'a, I>(entries: I) -> DecodedServiceData
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    let mut out = DecodedServiceData::default();
    for (uuid, raw) in entries {
        match raw.len() {
            6 => {
                if uuid.trim().eq_ignore_ascii_case(UUID_MTA_SD_01FF) {
                    // 0x01ff carries `[sender_id_hi, sender_id_lo, 0, 0, 0, 0]` in MTA v1.
                    if out.sender_id.is_none() {
                        out.sender_id = Some(format!("{:02x}{:02x}", raw[0], raw[1]));
                    }
                    continue;
                }
                if let Some((s5g, vendor)) = parse_mta_6byte_service_uuid(uuid) {
                    out.has_6byte_mta = true;
                    out.supports_5ghz |= s5g;
                    if out.brand.is_none() || out.brand == Some(MtaVendor::GenericMta) {
                        out.brand = Some(vendor);
                    }
                }
            }
            27 => {
                if let Some(decoded) = decode_sd_ffff_name(raw) {
                    out.has_27byte_name = true;
                    out.name = Some(decoded);
                    out.sender_id = Some(format!("{:02x}{:02x}", raw[8], raw[9]));
                }
            }
            _ => {}
        }
    }
    out
}

struct DiscoveryGuard {
    proxy: Option<zbus::Proxy<'static>>,
}

impl Drop for DiscoveryGuard {
    fn drop(&mut self) {
        if let Some(proxy) = self.proxy.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tokio::time::timeout(
                        DBUS_TIMEOUT,
                        proxy.call::<_, _, ()>("StopDiscovery", &()),
                    )
                    .await;
                });
            }
        }
    }
}

fn looks_like_mac_alias(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() != 17 {
        return false;
    }
    trimmed.bytes().enumerate().all(|(i, b)| match i % 3 {
        2 => matches!(b, b':' | b'-'),
        _ => b.is_ascii_hexdigit(),
    })
}

/// Scans cached/active BlueZ `org.bluez.Device1` objects for multi-vendor MTA advertisements.
///
/// Runs a passive read-only discovery window up to `timeout` (capped at 30 s) and gracefully stops
/// discovery on exit. When `include_non_mta` is `false`, returns only peers advertising MTA v1/v2
/// UUIDs matching `enabled_vendors`.
pub async fn scan_mta_peers(
    timeout: Duration,
    enabled_vendors: &BTreeSet<MtaVendor>,
    active_discovery: bool,
) -> Result<Vec<DiscoveredPeer>> {
    let bounded = timeout.min(Duration::from_secs(30));
    let connection = tokio::time::timeout(DBUS_TIMEOUT, Connection::system())
        .await
        .map_err(|_| NearbyError::Timeout("system D-Bus connection timed out".into()))?
        .map_err(|err| NearbyError::Unavailable(format!("system D-Bus unavailable: {err}")))?;

    let obj_mgr = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::fdo::ObjectManagerProxy::builder(&connection)
            .destination("org.bluez")
            .map_err(|err| NearbyError::Unavailable(err.to_string()))?
            .path("/")
            .map_err(|err| NearbyError::Unavailable(err.to_string()))?
            .build(),
    )
    .await
    .map_err(|_| NearbyError::Timeout("BlueZ ObjectManager init timed out".into()))?
    .map_err(|err| NearbyError::Unavailable(err.to_string()))?;

    // Discover the first available BlueZ Adapter1 path instead of hardcoding hci0.
    let initial = tokio::time::timeout(DBUS_TIMEOUT, obj_mgr.get_managed_objects())
        .await
        .map_err(|_| NearbyError::Timeout("BlueZ enumeration timed out".into()))?
        .map_err(|err| NearbyError::Unavailable(format!("BlueZ enumeration failed: {err}")))?;
    let adapter_path = initial
        .iter()
        .find_map(|(path, ifaces)| {
            ifaces
                .contains_key("org.bluez.Adapter1")
                .then(|| path.to_string())
        })
        .ok_or_else(|| NearbyError::Unavailable("no BlueZ Adapter1 found".into()))?;

    let mut guard = DiscoveryGuard { proxy: None };
    if active_discovery {
        let proxy = tokio::time::timeout(
            DBUS_TIMEOUT,
            zbus::Proxy::new(&connection, "org.bluez", adapter_path, "org.bluez.Adapter1"),
        )
        .await
        .map_err(|_| NearbyError::Timeout("BlueZ adapter proxy timed out".into()))?
        .map_err(|err| NearbyError::Unavailable(format!("BlueZ adapter unavailable: {err}")))?;
        match tokio::time::timeout(DBUS_TIMEOUT, proxy.call::<_, _, ()>("StartDiscovery", &()))
            .await
        {
            Ok(Ok(())) => {
                guard.proxy = Some(proxy);
                tokio::time::sleep(bounded).await;
            }
            Ok(Err(e)) if e.to_string().contains("InProgress") => {
                tokio::time::sleep(bounded).await;
            }
            Ok(Err(e)) => {
                return Err(NearbyError::Unavailable(format!(
                    "BLE StartDiscovery failed: {e}"
                )));
            }
            Err(_) => {
                return Err(NearbyError::Timeout("BLE StartDiscovery timed out".into()));
            }
        }
    }

    let managed_res = tokio::time::timeout(DBUS_TIMEOUT, obj_mgr.get_managed_objects()).await;
    if let Some(proxy) = guard.proxy.take() {
        let _ =
            tokio::time::timeout(DBUS_TIMEOUT, proxy.call::<_, _, ()>("StopDiscovery", &())).await;
    }
    let managed = managed_res
        .map_err(|_| NearbyError::Timeout("BlueZ enumeration timed out".into()))?
        .map_err(|err| NearbyError::Unavailable(format!("BlueZ enumeration failed: {err}")))?;

    let mut peers: BTreeMap<String, DiscoveredPeer> = BTreeMap::new();
    for (_path, interfaces) in managed {
        let Some(dev) = interfaces.get("org.bluez.Device1") else {
            continue;
        };
        let address = dev
            .get("Address")
            .and_then(|v| v.downcast_ref::<String>().ok())
            .unwrap_or_default();
        if address.is_empty() {
            continue;
        }
        let name = dev
            .get("Name")
            .or_else(|| dev.get("Alias"))
            .and_then(|v| v.downcast_ref::<String>().ok())
            .unwrap_or_else(|| "Unknown".to_string());
        let rssi = dev.get("RSSI").and_then(|v| v.downcast_ref::<i16>().ok());

        let mut matched_uuids = Vec::new();
        let mut versions = BTreeSet::new();

        if let Some(uuids_val) = dev.get("UUIDs") {
            if let Ok(arr) = uuids_val.downcast_ref::<zbus::zvariant::Array<'_>>() {
                for item in arr.iter() {
                    if let Ok(uuid_str) = item.downcast_ref::<String>() {
                        if let Some(ver) = classify_mta_uuid(&uuid_str) {
                            versions.insert(ver);
                            matched_uuids.push(uuid_str);
                        }
                    }
                }
            }
        }

        let mut raw_sd_entries: Vec<(String, Vec<u8>)> = Vec::new();
        if let Some(sd_val) = dev.get("ServiceData") {
            if let Ok(dict) = sd_val.downcast_ref::<zbus::zvariant::Dict<'_, '_>>() {
                for entry in dict.iter() {
                    if let Ok(k) = entry.0.downcast_ref::<String>() {
                        if let Some(ver) = classify_mta_uuid(&k) {
                            versions.insert(ver);
                            if !matched_uuids.contains(&k) {
                                matched_uuids.push(k.clone());
                            }
                        }
                        if let Ok(bytes) = entry.1.downcast_ref::<zbus::zvariant::Array<'_>>() {
                            let raw: Vec<u8> = bytes
                                .iter()
                                .take(64)
                                .filter_map(|v| v.downcast_ref::<u8>().ok())
                                .collect();
                            raw_sd_entries.push((k, raw));
                        }
                    }
                }
            }
        }

        let decoded_sd = decode_mta_service_data_entries(
            raw_sd_entries
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice())),
        );
        // Devices like vivo OriginOS 7 may expose 0x0314 (6B) + 0x0000 (27B) in ServiceData
        // even when BlueZ did not cache 0x3331 in UUIDs.
        if decoded_sd.has_6byte_mta && decoded_sd.has_27byte_name {
            versions.insert(MtaVersion::V1);
        }

        if versions.is_empty() {
            continue;
        }

        let raw_name = decoded_sd.name.unwrap_or(name);
        let effective_name = if looks_like_mac_alias(&raw_name) {
            "MTA Peer (name hidden)".to_string()
        } else {
            raw_name
        };
        let vendor = match decoded_sd.brand {
            Some(v) if v != MtaVendor::GenericMta => v,
            _ => infer_vendor(Some(&effective_name), None),
        };
        if !enabled_vendors.contains(&vendor) {
            continue;
        }

        let peer_id = redact_mac(&address);
        let safe_name = effective_name
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect::<String>();

        peers
            .entry(peer_id.clone())
            .or_insert_with(|| DiscoveredPeer {
                peer_id,
                display_name: safe_name,
                vendor,
                mta_versions: versions.into_iter().collect(),
                matched_uuids,
                rssi,
                supports_5ghz: decoded_sd.supports_5ghz,
                sender_id: decoded_sd.sender_id,
            });
    }

    Ok(peers.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_live_vivo_0000_and_0314_service_data() {
        // Exact wire shape observed from vivo X100s / OriginOS 7 ("Orange的vivo").
        let sd_6b = [0x39u8, 0x33, 0x37, 0x39, 0x3d, 0x2e];
        let mut sd_27b = [0u8; 27];
        sd_27b[8] = 0x7d;
        sd_27b[9] = 0x2b;
        let name = "Orange的vivo".as_bytes();
        sd_27b[10..10 + name.len()].copy_from_slice(name);
        sd_27b[26] = 1;

        let decoded = decode_mta_service_data_entries([
            ("00000314-0000-1000-8000-00805f9b34fb", sd_6b.as_slice()),
            ("00000000-0000-1000-8000-00805f9b34fb", sd_27b.as_slice()),
        ]);
        assert!(decoded.has_6byte_mta);
        assert!(decoded.has_27byte_name);
        assert!(decoded.supports_5ghz);
        assert_eq!(decoded.brand, Some(MtaVendor::Vivo));
        assert_eq!(decoded.name.as_deref(), Some("Orange的vivo"));
        assert_eq!(decoded.sender_id.as_deref(), Some("7d2b"));
    }
}
