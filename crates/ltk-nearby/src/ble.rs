//! Read-only BlueZ D-Bus BLE discovery & multi-vendor MTA advertisement parser (`P8-T02-R04`).
//!
//! Uses `zbus` on the system bus without enabling BlueZ experimental features or restarting
//! `bluetoothd`. Deduplicates peers by redacted session hash so raw MAC addresses are never leaked.

use crate::ble_adv::{decode_sd_ffff_name, UUID_MTA_SD_FFFF};
use crate::error::{NearbyError, Result};
use crate::security::redact_mac;
use crate::vendor::{classify_mta_uuid, infer_vendor, MtaVendor, MtaVersion};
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
        if tokio::time::timeout(DBUS_TIMEOUT, proxy.call::<_, _, ()>("StartDiscovery", &()))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            guard.proxy = Some(proxy);
            tokio::time::sleep(bounded).await;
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

        let mut sd_name: Option<String> = None;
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
                        if k.eq_ignore_ascii_case(UUID_MTA_SD_FFFF) {
                            if let Ok(bytes) = entry.1.downcast_ref::<zbus::zvariant::Array<'_>>() {
                                let raw: Vec<u8> = bytes
                                    .iter()
                                    .take(64)
                                    .filter_map(|v| v.downcast_ref::<u8>().ok())
                                    .collect();
                                if let Some(decoded) = decode_sd_ffff_name(&raw) {
                                    sd_name = Some(decoded);
                                }
                            }
                        }
                    }
                }
            }
        }

        if versions.is_empty() {
            continue;
        }

        let raw_name = sd_name.unwrap_or(name);
        let effective_name = if looks_like_mac_alias(&raw_name) {
            "MTA Peer (name hidden)".to_string()
        } else {
            raw_name
        };
        let vendor = infer_vendor(Some(&effective_name), None);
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
            });
    }

    Ok(peers.into_values().collect())
}
