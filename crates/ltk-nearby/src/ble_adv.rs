//! BlueZ D-Bus BLE Peripheral Advertising (`LEAdvertisingManager1`) and GATT Server (`GattManager1`).
//!
//! Independently implemented in pure Rust (`GPL-3.0-only`) using the public MTA v1 wire identifiers
//! documented in the MIT-licensed CatShare reference:
//! - Advertising Service UUID: `00003331-0000-1000-8000-008123456789`
//! - Service Data `0x01ff`: 2-byte random sender ID + 4 zero bytes
//! - Service Data `0xffff`: 8 zero bytes + 2-byte sender ID + 16-byte UTF-8 name + version byte (`1`)
//! - Primary GATT Service `0x9955` with `CHAR_STATUS` (`0x9954`) and `CHAR_P2P` (`0x9953`).
//!
//! Plaintext P2P PSKs received on `CHAR_P2P` are never logged and are zeroized after callback dispatch.

use crate::error::{NearbyError, Result};
use crate::vendor::{
    UUID_MTA_V1_ADV, UUID_MTA_V1_CHAR_P2P, UUID_MTA_V1_CHAR_STATUS, UUID_MTA_V1_GATT_SERVICE,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use zbus::fdo;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::Connection;
use zeroize::Zeroize;

/// Service Data UUID carrying the short random sender ID (`0x01ff`).
pub const UUID_MTA_SD_01FF: &str = "000001ff-0000-1000-8000-00805f9b34fb";
/// Service Data UUID carrying the UTF-8 broadcast device name and flag byte (`0xffff`).
pub const UUID_MTA_SD_FFFF: &str = "0000ffff-0000-1000-8000-00805f9b34fb";

const ADV_PATH: &str = "/org/linuxtoolkit/nearby/adv0";
const ADV_NAME_PATH: &str = "/org/linuxtoolkit/nearby/adv1";
const GATT_APP_PATH: &str = "/org/linuxtoolkit/nearby/gatt";
const GATT_SVC_PATH: &str = "/org/linuxtoolkit/nearby/gatt/service0";
const GATT_CHAR_STATUS_PATH: &str = "/org/linuxtoolkit/nearby/gatt/service0/char_status";
const GATT_CHAR_P2P_PATH: &str = "/org/linuxtoolkit/nearby/gatt/service0/char_p2p";
const MAX_GATT_WRITE_BYTES: usize = 1024;
const DBUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Incoming P2P handshake payload written by a phone sender to `CHAR_P2P` (`0x9953`).
///
/// Implements `Drop` zeroization of `psk` so ephemeral credentials do not linger in heap memory.
#[derive(Clone, Deserialize)]
pub struct IncomingP2pHandshake {
    /// Sender session identifier.
    #[serde(default)]
    pub id: Option<String>,
    /// Temporary Wi-Fi Direct / hotspot SSID.
    pub ssid: String,
    /// Temporary Wi-Fi Direct / hotspot PSK (zeroized on drop; never logged!).
    pub psk: String,
    /// Sender MAC field as reported in GATT payload (may be encrypted if `key` is set).
    pub mac: String,
    /// Sender transfer port.
    pub port: u16,
    /// Optional peer ephemeral public key (base64).
    #[serde(default)]
    pub key: Option<String>,
}

impl std::fmt::Debug for IncomingP2pHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingP2pHandshake")
            .field("id", &self.id)
            .field("ssid", &"<redacted>")
            .field("psk", &"<redacted>")
            .field("mac", &"<redacted>")
            .field("port", &self.port)
            .field("has_key", &self.key.is_some())
            .finish()
    }
}

impl Drop for IncomingP2pHandshake {
    fn drop(&mut self) {
        self.psk.zeroize();
        self.ssid.zeroize();
        self.mac.zeroize();
    }
}

/// Encodes the 6-byte `0x01ff` MTA service data frame.
pub fn encode_sd_01ff(sender_id: [u8; 2]) -> Vec<u8> {
    vec![sender_id[0], sender_id[1], 0, 0, 0, 0]
}

/// Encodes the 27-byte `0xffff` MTA scan-response service data frame containing the UTF-8 device name.
///
/// Truncates cleanly on UTF-8 character boundaries to at most 15 bytes (appending `\t` if truncated),
/// matching MTA v1 receiver expectations across vivo/OPPO/Xiaomi share sheets.
pub fn encode_sd_ffff(sender_id: [u8; 2], device_name: &str) -> Vec<u8> {
    let mut data = vec![0u8; 27];
    data[8] = sender_id[0];
    data[9] = sender_id[1];

    let sanitized: String = device_name.chars().filter(|c| !c.is_control()).collect();
    let raw = sanitized.as_bytes();
    let name_bytes = if raw.len() <= 15 {
        raw.to_vec()
    } else {
        let mut end = 15;
        while end > 0 && !sanitized.is_char_boundary(end) {
            end -= 1;
        }
        let mut buf = Vec::with_capacity(end + 1);
        buf.extend_from_slice(&raw[..end]);
        buf.push(b'\t');
        buf
    };
    let copy_len = name_bytes.len().min(16);
    data[10..10 + copy_len].copy_from_slice(&name_bytes[..copy_len]);
    data[26] = 1;
    data
}

/// Decodes the UTF-8 device name from a received `0xffff` MTA service data payload if valid.
pub fn decode_sd_ffff_name(data: &[u8]) -> Option<String> {
    if data.len() < 27 {
        return None;
    }
    let slice = &data[10..26];
    let trimmed = slice
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return None;
    }
    let text = String::from_utf8(trimmed).ok()?;
    let clean: String = text
        .trim_end_matches('\t')
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// BlueZ `org.bluez.LEAdvertisement1` object exported while discoverable.
///
/// Legacy BLE `adv_data` is strictly capped at 31 bytes (3-byte flags + 28 bytes payload):
/// - `ServiceUUIDs`: `00003331-0000-1000-8000-008123456789` (18 bytes)
/// - `ServiceData[0x01ff]`: 6-byte sender ID frame (10 bytes total on air)
///   Total = 3 + 18 + 10 = 31 bytes exact.
///
/// A companion `MtaNameAdvertisement` carries the 27-byte `0xffff` UTF-8 device name frame
/// (4 + 27 = 31 bytes exact) when BlueZ supports multiple instances.
struct MtaAdvertisement {
    service_uuids: Vec<String>,
    sd_01ff: Vec<u8>,
    duration_secs: u16,
}

#[zbus::interface(name = "org.bluez.LEAdvertisement1")]
impl MtaAdvertisement {
    #[zbus(property)]
    fn r#type(&self) -> &str {
        "peripheral"
    }

    #[zbus(property)]
    fn service_uuids(&self) -> Vec<String> {
        self.service_uuids.clone()
    }

    #[zbus(property)]
    fn service_data(&self) -> HashMap<String, OwnedValue> {
        let mut map = HashMap::new();
        if let Ok(v) = Value::from(self.sd_01ff.clone()).try_to_owned() {
            map.insert(UUID_MTA_SD_01FF.to_string(), v);
        }
        map
    }

    #[zbus(property)]
    fn discoverable(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn duration(&self) -> u16 {
        self.duration_secs
    }

    fn release(&self) {
        tracing::info!("BlueZ released MTA BLE advertisement");
    }
}

struct MtaNameAdvertisement {
    sd_ffff: Vec<u8>,
    duration_secs: u16,
}

#[zbus::interface(name = "org.bluez.LEAdvertisement1")]
impl MtaNameAdvertisement {
    #[zbus(property)]
    fn r#type(&self) -> &str {
        "peripheral"
    }

    #[zbus(property)]
    fn service_data(&self) -> HashMap<String, OwnedValue> {
        let mut map = HashMap::new();
        if let Ok(v) = Value::from(self.sd_ffff.clone()).try_to_owned() {
            map.insert(UUID_MTA_SD_FFFF.to_string(), v);
        }
        map
    }

    #[zbus(property)]
    fn discoverable(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn duration(&self) -> u16 {
        self.duration_secs
    }

    fn release(&self) {
        tracing::info!("BlueZ released MTA name BLE advertisement");
    }
}

struct GattApp;

#[zbus::interface(name = "org.freedesktop.DBus.ObjectManager")]
impl GattApp {
    fn get_managed_objects(
        &self,
    ) -> HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>> {
        let mut out: HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>> =
            HashMap::new();

        if let (Ok(svc_p), Ok(svc_uuid), Ok(primary)) = (
            OwnedObjectPath::try_from(GATT_SVC_PATH),
            Value::from(UUID_MTA_V1_GATT_SERVICE.to_string()).try_to_owned(),
            Value::from(true).try_to_owned(),
        ) {
            let mut props = HashMap::new();
            props.insert("UUID".to_string(), svc_uuid);
            props.insert("Primary".to_string(), primary);
            let mut ifaces = HashMap::new();
            ifaces.insert("org.bluez.GattService1".to_string(), props);
            out.insert(svc_p, ifaces);
        }

        insert_char(
            &mut out,
            GATT_CHAR_STATUS_PATH,
            UUID_MTA_V1_CHAR_STATUS,
            &["read", "write"],
        );
        insert_char(
            &mut out,
            GATT_CHAR_P2P_PATH,
            UUID_MTA_V1_CHAR_P2P,
            &["read", "write"],
        );
        out
    }
}

fn insert_char(
    out: &mut HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>>,
    char_path: &str,
    uuid: &str,
    flags: &[&str],
) {
    let flag_vec: Vec<String> = flags.iter().map(|s| (*s).to_string()).collect();
    if let (Ok(cp), Ok(sp), Ok(u), Ok(f)) = (
        OwnedObjectPath::try_from(char_path),
        ObjectPath::try_from(GATT_SVC_PATH),
        Value::from(uuid.to_string()).try_to_owned(),
        Value::from(flag_vec).try_to_owned(),
    ) {
        if let Ok(sp_owned) = Value::from(sp.to_owned()).try_to_owned() {
            let mut props = HashMap::new();
            props.insert("Service".to_string(), sp_owned);
            props.insert("UUID".to_string(), u);
            props.insert("Flags".to_string(), f);
            let mut ifaces = HashMap::new();
            ifaces.insert("org.bluez.GattCharacteristic1".to_string(), props);
            out.insert(cp, ifaces);
        }
    }
}

struct GattServiceObj {
    uuid: String,
}

#[zbus::interface(name = "org.bluez.GattService1")]
impl GattServiceObj {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> &str {
        &self.uuid
    }

    #[zbus(property)]
    fn primary(&self) -> bool {
        true
    }
}

struct StatusCharObj {
    payload: Arc<Mutex<Vec<u8>>>,
}

#[zbus::interface(name = "org.bluez.GattCharacteristic1")]
impl StatusCharObj {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> &str {
        UUID_MTA_V1_CHAR_STATUS
    }

    #[zbus(property)]
    fn service(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked(GATT_SVC_PATH)
    }

    #[zbus(property)]
    fn flags(&self) -> Vec<String> {
        vec!["read".to_string(), "write".to_string()]
    }

    fn read_value(&self, options: HashMap<String, OwnedValue>) -> fdo::Result<Vec<u8>> {
        let offset = options
            .get("offset")
            .and_then(|v| v.downcast_ref::<u16>().ok())
            .unwrap_or(0) as usize;
        let guard = self
            .payload
            .lock()
            .map_err(|_| fdo::Error::Failed("status lock poisoned".into()))?;
        if offset >= guard.len() {
            return Ok(Vec::new());
        }
        Ok(guard[offset..].to_vec())
    }

    fn write_value(
        &self,
        value: Vec<u8>,
        _options: HashMap<String, OwnedValue>,
    ) -> fdo::Result<()> {
        if value.len() > MAX_GATT_WRITE_BYTES {
            return Err(fdo::Error::InvalidArgs("status write too large".into()));
        }
        Ok(())
    }
}

struct P2pCharObj {
    tx: mpsc::Sender<IncomingP2pHandshake>,
}

#[zbus::interface(name = "org.bluez.GattCharacteristic1")]
impl P2pCharObj {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> &str {
        UUID_MTA_V1_CHAR_P2P
    }

    #[zbus(property)]
    fn service(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked(GATT_SVC_PATH)
    }

    #[zbus(property)]
    fn flags(&self) -> Vec<String> {
        vec!["read".to_string(), "write".to_string()]
    }

    fn read_value(&self, _options: HashMap<String, OwnedValue>) -> fdo::Result<Vec<u8>> {
        Ok(Vec::new())
    }

    fn write_value(
        &self,
        mut value: Vec<u8>,
        _options: HashMap<String, OwnedValue>,
    ) -> fdo::Result<()> {
        if value.is_empty() || value.len() > MAX_GATT_WRITE_BYTES {
            value.zeroize();
            return Err(fdo::Error::InvalidArgs(
                "CHAR_P2P payload length out of bounds".into(),
            ));
        }
        let parsed = serde_json::from_slice::<IncomingP2pHandshake>(&value);
        value.zeroize();
        let req = parsed.map_err(|_| fdo::Error::InvalidArgs("invalid CHAR_P2P JSON".into()))?;
        let _ = self.tx.try_send(req);
        Ok(())
    }
}

/// Active BLE advertiser + GATT server handle. Call [`AdvertiserHandle::stop`] to unregister cleanly.
pub struct AdvertiserHandle {
    connection: Connection,
    adapter_path: String,
    gatt_registered: bool,
    adv_registered: bool,
    adv_name_registered: bool,
}

impl AdvertiserHandle {
    /// Unregisters BLE advertisement and GATT application from BlueZ.
    pub async fn stop(&mut self) {
        if self.adv_registered || self.adv_name_registered {
            if let Ok(Ok(adv_mgr)) = tokio::time::timeout(
                DBUS_TIMEOUT,
                zbus::Proxy::new(
                    &self.connection,
                    "org.bluez",
                    self.adapter_path.as_str(),
                    "org.bluez.LEAdvertisingManager1",
                ),
            )
            .await
            {
                if self.adv_name_registered {
                    if let Ok(path) = ObjectPath::try_from(ADV_NAME_PATH) {
                        let _ = tokio::time::timeout(
                            DBUS_TIMEOUT,
                            adv_mgr.call::<_, _, ()>("UnregisterAdvertisement", &(path,)),
                        )
                        .await;
                    }
                    self.adv_name_registered = false;
                }
                if self.adv_registered {
                    if let Ok(path) = ObjectPath::try_from(ADV_PATH) {
                        let _ = tokio::time::timeout(
                            DBUS_TIMEOUT,
                            adv_mgr.call::<_, _, ()>("UnregisterAdvertisement", &(path,)),
                        )
                        .await;
                    }
                    self.adv_registered = false;
                }
            }
        }
        if self.gatt_registered {
            if let Ok(Ok(gatt_mgr)) = tokio::time::timeout(
                DBUS_TIMEOUT,
                zbus::Proxy::new(
                    &self.connection,
                    "org.bluez",
                    self.adapter_path.as_str(),
                    "org.bluez.GattManager1",
                ),
            )
            .await
            {
                if let Ok(path) = ObjectPath::try_from(GATT_APP_PATH) {
                    let _ = tokio::time::timeout(
                        DBUS_TIMEOUT,
                        gatt_mgr.call::<_, _, ()>("UnregisterApplication", &(path,)),
                    )
                    .await;
                }
            }
            self.gatt_registered = false;
        }
    }
}

impl Drop for AdvertiserHandle {
    fn drop(&mut self) {
        if !self.adv_registered && !self.adv_name_registered && !self.gatt_registered {
            return;
        }
        let conn = self.connection.clone();
        let adapter_path = self.adapter_path.clone();
        let adv = self.adv_registered;
        let adv_name = self.adv_name_registered;
        let gatt = self.gatt_registered;
        self.adv_registered = false;
        self.adv_name_registered = false;
        self.gatt_registered = false;
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let mut tmp = AdvertiserHandle {
                    connection: conn,
                    adapter_path,
                    gatt_registered: gatt,
                    adv_registered: adv,
                    adv_name_registered: adv_name,
                };
                tmp.stop().await;
            });
        }
    }
}

/// Starts advertising this Linux host to nearby MTA phones (vivo/OPPO/OnePlus/realme/Xiaomi/Honor)
/// and registers the primary `0x9955` GATT service with `CHAR_STATUS` and `CHAR_P2P`.
pub async fn start_mta_advertiser(
    device_name: &str,
    duration_secs: u16,
    p2p_tx: mpsc::Sender<IncomingP2pHandshake>,
) -> Result<(AdvertiserHandle, [u8; 2])> {
    let mut sender_id = [0u8; 2];
    getrandom::fill(&mut sender_id)
        .map_err(|err| NearbyError::Io(format!("getrandom failed: {err}")))?;

    let status_json = serde_json::json!({
        "state": 0,
        "key": serde_json::Value::Null,
        "mac": "02:00:00:00:00:00"
    });
    let status_bytes =
        serde_json::to_vec(&status_json).map_err(|err| NearbyError::Protocol(err.to_string()))?;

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

    let objects = tokio::time::timeout(DBUS_TIMEOUT, obj_mgr.get_managed_objects())
        .await
        .map_err(|_| NearbyError::Timeout("BlueZ enumeration timed out".into()))?
        .map_err(|err| NearbyError::Unavailable(err.to_string()))?;
    let adapter_path = objects
        .iter()
        .find_map(|(path, ifaces)| {
            ifaces
                .contains_key("org.bluez.Adapter1")
                .then(|| path.to_string())
        })
        .ok_or_else(|| NearbyError::Unavailable("no BlueZ Adapter1 found".into()))?;

    let server = connection.object_server();
    let bounded_duration = duration_secs.clamp(5, 3600);
    let adv = MtaAdvertisement {
        service_uuids: vec![UUID_MTA_V1_ADV.to_string()],
        sd_01ff: encode_sd_01ff(sender_id),
        duration_secs: bounded_duration,
    };
    let adv_name = MtaNameAdvertisement {
        sd_ffff: encode_sd_ffff(sender_id, device_name),
        duration_secs: bounded_duration,
    };
    server
        .at(ADV_PATH, adv)
        .await
        .map_err(|e| NearbyError::Unavailable(format!("export LEAdvertisement1 failed: {e}")))?;
    server
        .at(ADV_NAME_PATH, adv_name)
        .await
        .map_err(|e| NearbyError::Unavailable(format!("export name adv failed: {e}")))?;
    server
        .at(GATT_APP_PATH, GattApp)
        .await
        .map_err(|e| NearbyError::Unavailable(format!("export GATT app failed: {e}")))?;
    server
        .at(
            GATT_SVC_PATH,
            GattServiceObj {
                uuid: UUID_MTA_V1_GATT_SERVICE.to_string(),
            },
        )
        .await
        .map_err(|e| NearbyError::Unavailable(format!("export GATT service failed: {e}")))?;
    server
        .at(
            GATT_CHAR_STATUS_PATH,
            StatusCharObj {
                payload: Arc::new(Mutex::new(status_bytes)),
            },
        )
        .await
        .map_err(|e| NearbyError::Unavailable(format!("export CHAR_STATUS failed: {e}")))?;
    server
        .at(GATT_CHAR_P2P_PATH, P2pCharObj { tx: p2p_tx })
        .await
        .map_err(|e| NearbyError::Unavailable(format!("export CHAR_P2P failed: {e}")))?;

    let mut handle = AdvertiserHandle {
        connection: connection.clone(),
        adapter_path: adapter_path.clone(),
        gatt_registered: false,
        adv_registered: false,
        adv_name_registered: false,
    };

    let gatt_mgr = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(
            &connection,
            "org.bluez",
            adapter_path.as_str(),
            "org.bluez.GattManager1",
        ),
    )
    .await
    .map_err(|_| NearbyError::Timeout("GattManager1 proxy timed out".into()))?
    .map_err(|e| NearbyError::Unavailable(e.to_string()))?;

    let empty_opts: HashMap<String, Value<'_>> = HashMap::new();
    let app_obj_path =
        ObjectPath::try_from(GATT_APP_PATH).map_err(|e| NearbyError::Unavailable(e.to_string()))?;
    tokio::time::timeout(
        DBUS_TIMEOUT,
        gatt_mgr.call::<_, _, ()>("RegisterApplication", &(app_obj_path, empty_opts)),
    )
    .await
    .map_err(|_| NearbyError::Timeout("RegisterApplication timed out".into()))?
    .map_err(|e| NearbyError::Unavailable(format!("RegisterApplication failed: {e}")))?;
    handle.gatt_registered = true;

    let adv_mgr = match tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(
            &connection,
            "org.bluez",
            adapter_path.as_str(),
            "org.bluez.LEAdvertisingManager1",
        ),
    )
    .await
    {
        Ok(Ok(proxy)) => proxy,
        Ok(Err(e)) => {
            handle.stop().await;
            return Err(NearbyError::Unavailable(e.to_string()));
        }
        Err(_) => {
            handle.stop().await;
            return Err(NearbyError::Timeout(
                "LEAdvertisingManager1 proxy timed out".into(),
            ));
        }
    };

    let adv_obj_path = match ObjectPath::try_from(ADV_PATH) {
        Ok(p) => p,
        Err(e) => {
            handle.stop().await;
            return Err(NearbyError::Unavailable(e.to_string()));
        }
    };
    let empty_adv_opts: HashMap<String, Value<'_>> = HashMap::new();
    match tokio::time::timeout(
        DBUS_TIMEOUT,
        adv_mgr.call::<_, _, ()>("RegisterAdvertisement", &(adv_obj_path, empty_adv_opts)),
    )
    .await
    {
        Ok(Ok(())) => {
            handle.adv_registered = true;
        }
        Ok(Err(e)) => {
            handle.stop().await;
            return Err(NearbyError::Unavailable(format!(
                "RegisterAdvertisement failed: {e}"
            )));
        }
        Err(_) => {
            handle.stop().await;
            return Err(NearbyError::Timeout(
                "RegisterAdvertisement timed out".into(),
            ));
        }
    }

    // Companion advertisement carrying the 27-byte `0xffff` UTF-8 device name (optional).
    if let Ok(name_obj_path) = ObjectPath::try_from(ADV_NAME_PATH) {
        let name_opts: HashMap<String, Value<'_>> = HashMap::new();
        match tokio::time::timeout(
            DBUS_TIMEOUT,
            adv_mgr.call::<_, _, ()>("RegisterAdvertisement", &(name_obj_path, name_opts)),
        )
        .await
        {
            Ok(Ok(())) => {
                handle.adv_name_registered = true;
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "companion 0xffff name advertisement unavailable; keeping primary 0x3331+0x01ff active");
            }
            Err(_) => {
                tracing::warn!("companion 0xffff name advertisement timed out");
            }
        }
    }

    Ok((handle, sender_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_mta_service_data_with_unicode() {
        let sd = encode_sd_ffff([0xab, 0xcd], "LinuxToolKit");
        assert_eq!(sd.len(), 27);
        assert_eq!(&sd[8..10], &[0xab, 0xcd]);
        assert_eq!(sd[26], 1);
        assert_eq!(decode_sd_ffff_name(&sd).as_deref(), Some("LinuxToolKit"));

        let sd_zh = encode_sd_ffff([0x01, 0x02], "我的Ubuntu电脑测试名");
        assert_eq!(sd_zh.len(), 27);
        let decoded = decode_sd_ffff_name(&sd_zh);
        assert!(decoded.is_some());
        assert!(decoded.as_deref().is_some_and(|s| s.starts_with("我的")));
    }

    #[test]
    fn redacts_incoming_handshake_debug_output() {
        let hs = IncomingP2pHandshake {
            id: Some("1234".into()),
            ssid: "DIRECT-secret".into(),
            psk: "super-secret-psk".into(),
            mac: "AA:BB:CC:DD:EE:FF".into(),
            port: 8443,
            key: None,
        };
        let dbg = format!("{hs:?}");
        assert!(!dbg.contains("super-secret-psk"));
        assert!(!dbg.contains("AA:BB:CC"));
        assert!(!dbg.contains("DIRECT-secret"));
    }
}
