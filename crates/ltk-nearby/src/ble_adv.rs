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

use crate::crypto::BleEcdhKeypair;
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
use zbus::names::OwnedUniqueName;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::Connection;
use zeroize::Zeroize;

/// Service Data UUID carrying the short random sender ID (`0x01ff`).
pub const UUID_MTA_SD_01FF: &str = "000001ff-0000-1000-8000-00805f9b34fb";
/// Service Data UUID carrying the UTF-8 broadcast device name and flag byte (`0xffff`).
pub const UUID_MTA_SD_FFFF: &str = "0000ffff-0000-1000-8000-00805f9b34fb";

const ADV_PATH: &str = "/org/linuxtoolkit/nearby/adv0";
const ADV_EXT_PATH: &str = "/org/linuxtoolkit/nearby/adv_ext";
const ADV_SPLIT_PATH: &str = "/org/linuxtoolkit/nearby/adv_split";
const ADV_PROBE_PATH: &str = "/org/linuxtoolkit/nearby/adv_probe";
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
    /// Sender human-readable device name (e.g. `"Orange的vivo"`), when sent by OriginOS / MTA peers.
    #[serde(default)]
    pub name: Option<String>,
    /// Temporary Wi-Fi Direct / hotspot SSID.
    pub ssid: String,
    /// Temporary Wi-Fi Direct / hotspot PSK (zeroized on drop; never logged!).
    pub psk: String,
    /// Sender MAC field as reported in GATT payload (may be encrypted if `key` is set).
    pub mac: String,
    /// Optional Wi-Fi operating frequency in MHz (e.g. `5180` for 5 GHz ch 36).
    #[serde(default)]
    pub freq: Option<u32>,
    /// Optional file count advertised by sender.
    #[serde(default)]
    pub count: Option<u32>,
    /// Sender transfer port.
    pub port: u16,
    /// Optional peer ephemeral public key (base64).
    #[serde(default)]
    pub key: Option<String>,
    /// Set when `ssid`/`psk`/`mac` arrived encrypted with the session ECDH key and were decrypted.
    #[serde(skip)]
    pub encrypted: bool,
}

impl std::fmt::Debug for IncomingP2pHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingP2pHandshake")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("ssid", &"<redacted>")
            .field("psk", &"<redacted>")
            .field("mac", &"<redacted>")
            .field("freq", &self.freq)
            .field("count", &self.count)
            .field("port", &self.port)
            .field("has_key", &self.key.is_some())
            .field("encrypted", &self.encrypted)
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

/// Decrypts `ssid`/`psk`/`mac` of an incoming `CHAR_P2P` handshake when the phone sent `key`
/// (MTA ECDH P-256 + AES-256-CTR; see MIT CatShare `GattServerService`/`BleSecurity`).
///
/// Returns `Ok(())` unchanged for legacy plaintext handshakes (`key == None`). On success the
/// ciphertext fields are zeroized before being replaced with the decrypted plaintext strings.
pub fn decrypt_incoming_handshake(
    hs: &mut IncomingP2pHandshake,
    keypair: &BleEcdhKeypair,
) -> Result<()> {
    let Some(peer_key) = hs.key.take() else {
        return Ok(());
    };
    let cipher = keypair.derive_cipher(&peer_key)?;
    let ssid = cipher.decrypt_base64(&hs.ssid)?;
    let psk = cipher.decrypt_base64(&hs.psk)?;
    let mac = cipher.decrypt_base64(&hs.mac)?;
    if ssid.is_empty() || ssid.len() > 32 || psk.len() < 8 || psk.len() > 63 {
        return Err(NearbyError::Protocol(
            "decrypted CHAR_P2P SSID/PSK failed length validation".into(),
        ));
    }
    hs.ssid.zeroize();
    hs.psk.zeroize();
    hs.mac.zeroize();
    hs.ssid = ssid;
    hs.psk = psk;
    hs.mac = mac;
    hs.encrypted = true;
    Ok(())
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

/// Exact 16-byte little-endian wire encoding of `00003331-0000-1000-8000-008123456789`.
const MTA_V1_ADV_UUID_LE: [u8; 16] = [
    0x89, 0x67, 0x45, 0x23, 0x81, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00, 0x31, 0x33, 0x00, 0x00,
];

/// Encodes the exact 28-byte legacy `ADV_IND` payload without the 3-byte `Flags` prefix
/// (`0x3331` + `0x01ff`), for use with `btmgmt add-ext-adv-params -c -g ...` + `add-ext-adv-data`.
pub fn encode_legacy_adv_payload(sender_id: [u8; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(&[0x11, 0x07]);
    out.extend_from_slice(&MTA_V1_ADV_UUID_LE);
    let sd = encode_sd_01ff(sender_id);
    out.extend_from_slice(&[0x09, 0x16, 0xff, 0x01]);
    out.extend_from_slice(&sd);
    out
}

/// Encodes the exact 31-byte legacy `ADV_IND` payload (`Flags` + `0x3331` + `0x01ff`).
///
/// Verified against live vivo X100s / OriginOS 7 discovery via Linux kernel MGMT (`btmgmt add-adv`).
pub fn encode_legacy_adv_data(sender_id: [u8; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(31);
    out.extend_from_slice(&[0x02, 0x01, 0x06]);
    out.extend_from_slice(&encode_legacy_adv_payload(sender_id));
    out
}

/// Encodes the exact 31-byte legacy `SCAN_RSP` payload carrying the 27-byte `0xffff` UTF-8 name frame.
///
/// BlueZ `5.72-0ubuntu5.8` `LEAdvertisement1` lacks a `ScanResponse` property; this payload is used
/// when broadcasting via a sanctioned kernel MGMT helper or newer BlueZ stack.
pub fn encode_legacy_scan_rsp(sender_id: [u8; 2], device_name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(31);
    let sd = encode_sd_ffff(sender_id, device_name);
    out.extend_from_slice(&[0x1e, 0x16, 0xff, 0xff]);
    out.extend_from_slice(&sd);
    out
}

/// Lowercase hexadecimal formatter for diagnostic MGMT payload output.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Advertising transport mode for BLE discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdvMode {
    /// Prefer single-PDU BLE 5 extended advertising (`0x3331` + `0x01ff` + `0xffff`) when supported;
    /// fall back to legacy 31-byte `0x3331` + `0x01ff` if the adapter rejects extended advertising.
    #[default]
    Auto,
    /// Require single-PDU BLE 5 extended advertising (`SecondaryChannel = "1M"`).
    Extended,
    /// Force legacy 31-byte advertising (`0x3331` + `0x01ff`; omits `0xffff` because BlueZ 5.72
    /// exposes no `ScanResponse` property and `3 + 4 + 27 = 34 > 31` bytes in legacy mode).
    Legacy,
    /// Prefer legacy ADV_IND + SCAN_RSP through BlueZ; retain GATT-only receive on older daemons.
    Receive,
    /// Register only the `0x9955` GATT server (for pairing with an external legacy `ADV_IND` +
    /// `SCAN_RSP` broadcaster such as `btmgmt add-adv` on BlueZ 5.72).
    GattOnly,
}

impl AdvMode {
    /// Stable lowercase identifier for CLI/JSON status reporting.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Extended => "extended",
            Self::Legacy => "legacy",
            Self::Receive => "receive",
            Self::GattOnly => "gatt_only",
        }
    }
}

/// BlueZ `org.bluez.LEAdvertisement1` legacy object exported while discoverable.
///
/// Legacy BLE `adv_data` is strictly capped at 31 bytes (3-byte flags + 28 bytes payload):
/// - `ServiceUUIDs`: `00003331-0000-1000-8000-008123456789` (18 bytes)
/// - `ServiceData[0x01ff]`: 6-byte sender ID frame (10 bytes total on air)
///   Total = 3 + 18 + 10 = 31 bytes exact.
///
/// Because BlueZ 5.72 `LEAdvertisement1` lacks a `ScanResponse` property, the 27-byte `0xffff`
/// name frame cannot fit into legacy `adv_data` (3 + 4 + 27 = 34 bytes > 31 bytes) and is sent
/// in a single combined PDU via [`MtaExtendedAdvertisement`] whenever `SecondaryChannel` is supported.
struct MtaAdvertisement {
    service_uuids: Vec<String>,
    sd_01ff: Vec<u8>,
    duration_secs: u16,
}

#[zbus::interface(name = "org.bluez.LEAdvertisement1")]
impl MtaAdvertisement {
    #[zbus(property, name = "Type")]
    fn r#type(&self) -> &str {
        "peripheral"
    }

    #[zbus(property, name = "ServiceUUIDs")]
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

/// BlueZ BLE 5 extended `org.bluez.LEAdvertisement1` carrying `0x3331`, `0x01ff`, and `0xffff`
/// inside a single advertisement PDU on the selected `SecondaryChannel` (`"1M"` preferred).
struct MtaExtendedAdvertisement {
    service_uuids: Vec<String>,
    sd_01ff: Vec<u8>,
    sd_ffff: Vec<u8>,
    secondary_channel: String,
    duration_secs: u16,
}

/// BlueZ owns both frames and the advertising instance for the lifetime of this D-Bus client.
struct MtaSplitAdvertisement {
    sd_01ff: Vec<u8>,
    sd_ffff: Vec<u8>,
    timeout_secs: u16,
}

#[zbus::interface(name = "org.bluez.LEAdvertisement1")]
impl MtaSplitAdvertisement {
    #[zbus(property, name = "Type")]
    fn r#type(&self) -> &str {
        "peripheral"
    }

    #[zbus(property, name = "ServiceUUIDs")]
    fn service_uuids(&self) -> Vec<&str> {
        vec![UUID_MTA_V1_ADV]
    }

    #[zbus(property)]
    fn service_data(&self) -> HashMap<&str, Value<'_>> {
        HashMap::from([(UUID_MTA_SD_01FF, Value::from(self.sd_01ff.clone()))])
    }

    #[zbus(property)]
    fn scan_response_service_data(&self) -> HashMap<&str, Value<'_>> {
        HashMap::from([(UUID_MTA_SD_FFFF, Value::from(self.sd_ffff.clone()))])
    }

    #[zbus(property)]
    fn discoverable(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn timeout(&self) -> u16 {
        self.timeout_secs
    }

    fn release(&self) {
        tracing::debug!("BlueZ released split MTA BLE advertisement");
    }
}

/// Older BlueZ accepts but ignores unknown advertisement properties. A registration with a
/// deliberately invalid ScanResponseServiceData property distinguishes that case from a daemon
/// that parses it. The probe carries only the GATT service UUID, with no MTA discovery payload.
struct ScanResponseProbe;

#[zbus::interface(name = "org.bluez.LEAdvertisement1")]
impl ScanResponseProbe {
    #[zbus(property, name = "Type")]
    fn r#type(&self) -> &str {
        "broadcast"
    }

    #[zbus(property, name = "ServiceUUIDs")]
    fn service_uuids(&self) -> Vec<&str> {
        vec![UUID_MTA_V1_GATT_SERVICE]
    }

    #[zbus(property)]
    fn scan_response_service_data(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn timeout(&self) -> u16 {
        5
    }

    fn release(&self) {}
}

async fn supports_split_advertising(
    bluez_owner: &OwnedUniqueName,
    adapter_path: &str,
) -> Result<bool> {
    // Drop the probe connection on every return path, including timeouts. BlueZ ties
    // registrations to the bus sender and removes this instance when that sender exits.
    let connection = tokio::time::timeout(DBUS_TIMEOUT, Connection::system())
        .await
        .map_err(|_| NearbyError::Timeout("BlueZ advertisement probe connection timed out".into()))?
        .map_err(|err| {
            NearbyError::Unavailable(format!(
                "BlueZ advertisement probe connection failed: {err}"
            ))
        })?;
    let manager = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(
            &connection,
            bluez_owner.as_str(),
            adapter_path,
            "org.bluez.LEAdvertisingManager1",
        ),
    )
    .await
    .map_err(|_| NearbyError::Timeout("BlueZ advertisement probe manager timed out".into()))?
    .map_err(|err| {
        NearbyError::Unavailable(format!("BlueZ advertisement probe manager failed: {err}"))
    })?;
    let server = connection.object_server();
    server
        .at(ADV_PROBE_PATH, ScanResponseProbe)
        .await
        .map_err(|err| {
            NearbyError::Unavailable(format!("export BLE capability probe failed: {err}"))
        })?;
    let path = ObjectPath::from_static_str_unchecked(ADV_PROBE_PATH);
    let opts: HashMap<String, Value<'_>> = HashMap::new();
    let result = tokio::time::timeout(
        DBUS_TIMEOUT,
        manager.call::<_, _, ()>("RegisterAdvertisement", &(path.clone(), opts)),
    )
    .await;
    let supported = match result {
        Ok(Err(zbus::Error::MethodError(name, Some(message), _)))
            if name.as_str() == "org.bluez.Error.Failed"
                && message == "Failed to parse advertisement." =>
        {
            Ok(true)
        }
        Ok(Ok(())) => {
            tokio::time::timeout(
                DBUS_TIMEOUT,
                manager.call::<_, _, ()>("UnregisterAdvertisement", &(path,)),
            )
            .await
            .map_err(|_| {
                NearbyError::Timeout("BlueZ advertisement probe cleanup timed out".into())
            })?
            .map_err(|err| {
                NearbyError::Unavailable(format!("BlueZ advertisement probe cleanup failed: {err}"))
            })?;
            Ok(false)
        }
        Ok(Err(err)) => Err(NearbyError::Unavailable(format!(
            "BlueZ advertisement probe failed: {err}"
        ))),
        Err(_) => Err(NearbyError::Timeout(
            "BlueZ advertisement probe timed out".into(),
        )),
    };
    let _ = server.remove::<ScanResponseProbe, _>(ADV_PROBE_PATH).await;
    supported
}

#[zbus::interface(name = "org.bluez.LEAdvertisement1")]
impl MtaExtendedAdvertisement {
    #[zbus(property, name = "Type")]
    fn r#type(&self) -> &str {
        "peripheral"
    }

    #[zbus(property, name = "ServiceUUIDs")]
    fn service_uuids(&self) -> Vec<String> {
        self.service_uuids.clone()
    }

    #[zbus(property)]
    fn service_data(&self) -> HashMap<String, OwnedValue> {
        let mut map = HashMap::new();
        if let Ok(v) = Value::from(self.sd_01ff.clone()).try_to_owned() {
            map.insert(UUID_MTA_SD_01FF.to_string(), v);
        }
        if let Ok(v) = Value::from(self.sd_ffff.clone()).try_to_owned() {
            map.insert(UUID_MTA_SD_FFFF.to_string(), v);
        }
        map
    }

    #[zbus(property)]
    fn discoverable(&self) -> bool {
        true
    }

    #[zbus(property, name = "SecondaryChannel")]
    fn secondary_channel(&self) -> &str {
        &self.secondary_channel
    }

    #[zbus(property)]
    fn duration(&self) -> u16 {
        self.duration_secs
    }

    fn release(&self) {
        tracing::info!("BlueZ released extended MTA BLE advertisement");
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
    keypair: Arc<BleEcdhKeypair>,
    bluez_owner: OwnedUniqueName,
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
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        if header.sender() != Some(self.bluez_owner.inner()) {
            value.zeroize();
            return Err(fdo::Error::AccessDenied(
                "only BlueZ may submit a GATT handshake".into(),
            ));
        }
        if value.is_empty() || value.len() > MAX_GATT_WRITE_BYTES {
            value.zeroize();
            return Err(fdo::Error::InvalidArgs(
                "CHAR_P2P payload length out of bounds".into(),
            ));
        }
        let parsed = serde_json::from_slice::<IncomingP2pHandshake>(&value);
        value.zeroize();
        let mut req =
            parsed.map_err(|_| fdo::Error::InvalidArgs("invalid CHAR_P2P JSON".into()))?;
        if let Err(err) = decrypt_incoming_handshake(&mut req, &self.keypair) {
            return Err(fdo::Error::InvalidArgs(format!(
                "CHAR_P2P decryption failed: {err}"
            )));
        }
        self.tx
            .try_send(req)
            .map_err(|_| fdo::Error::Failed("receiver busy".into()))?;
        Ok(())
    }
}

/// Active BLE advertiser + GATT server handle. Call [`AdvertiserHandle::stop`] to unregister cleanly.
pub struct AdvertiserHandle {
    connection: Connection,
    bluez_owner: OwnedUniqueName,
    adapter_path: String,
    gatt_registered: bool,
    adv_registered: bool,
    adv_extended: bool,
    adv_split: bool,
    objects_exported: bool,
    active_mode: String,
    name_frame_active: bool,
}

impl AdvertiserHandle {
    /// Active advertisement mode description (e.g. `"extended_1m"`, `"extended_2m"`, `"legacy_no_name"`, or `"gatt_only"`).
    pub fn active_mode(&self) -> &str {
        &self.active_mode
    }

    /// Whether the 27-byte `0xffff` UTF-8 device name frame is currently being broadcast.
    pub fn name_frame_active(&self) -> bool {
        self.name_frame_active
    }

    /// Active BlueZ adapter path (e.g. `"/org/bluez/hci0"`).
    pub fn adapter_path(&self) -> &str {
        &self.adapter_path
    }

    /// Numeric HCI adapter index parsed from [`Self::adapter_path`] (e.g. `0` for `hci0`).
    pub fn adapter_index(&self) -> Option<u32> {
        self.adapter_path
            .rsplit('/')
            .next()
            .and_then(|s| s.strip_prefix("hci"))
            .and_then(|n| n.parse::<u32>().ok())
    }

    /// Unregisters BLE advertisement and GATT application from BlueZ and removes exported D-Bus objects.
    pub async fn stop(&mut self) {
        let adv_path = if self.adv_split {
            ADV_SPLIT_PATH
        } else if self.adv_extended {
            ADV_EXT_PATH
        } else {
            ADV_PATH
        };
        if self.adv_registered {
            if let Ok(Ok(adv_mgr)) = tokio::time::timeout(
                DBUS_TIMEOUT,
                zbus::Proxy::new(
                    &self.connection,
                    self.bluez_owner.as_str(),
                    self.adapter_path.as_str(),
                    "org.bluez.LEAdvertisingManager1",
                ),
            )
            .await
            {
                if let Ok(path) = ObjectPath::try_from(adv_path) {
                    let _ = tokio::time::timeout(
                        DBUS_TIMEOUT,
                        adv_mgr.call::<_, _, ()>("UnregisterAdvertisement", &(path,)),
                    )
                    .await;
                }
            }
            self.adv_registered = false;
        }
        if self.gatt_registered {
            if let Ok(Ok(gatt_mgr)) = tokio::time::timeout(
                DBUS_TIMEOUT,
                zbus::Proxy::new(
                    &self.connection,
                    self.bluez_owner.as_str(),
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
        if self.objects_exported {
            let server = self.connection.object_server();
            if self.adv_split {
                let _ = server
                    .remove::<MtaSplitAdvertisement, _>(ADV_SPLIT_PATH)
                    .await;
            } else if self.adv_extended {
                let _ = server
                    .remove::<MtaExtendedAdvertisement, _>(ADV_EXT_PATH)
                    .await;
            } else {
                let _ = server.remove::<MtaAdvertisement, _>(ADV_PATH).await;
            }
            let _ = server.remove::<P2pCharObj, _>(GATT_CHAR_P2P_PATH).await;
            let _ = server
                .remove::<StatusCharObj, _>(GATT_CHAR_STATUS_PATH)
                .await;
            let _ = server.remove::<GattServiceObj, _>(GATT_SVC_PATH).await;
            let _ = server.remove::<GattApp, _>(GATT_APP_PATH).await;
            self.objects_exported = false;
        }
    }
}

impl Drop for AdvertiserHandle {
    fn drop(&mut self) {
        if !self.adv_registered && !self.gatt_registered && !self.objects_exported {
            return;
        }
        let conn = self.connection.clone();
        let bluez_owner = self.bluez_owner.clone();
        let adapter_path = self.adapter_path.clone();
        let adv = self.adv_registered;
        let adv_ext = self.adv_extended;
        let adv_split = self.adv_split;
        let gatt = self.gatt_registered;
        let exported = self.objects_exported;
        self.adv_registered = false;
        self.gatt_registered = false;
        self.objects_exported = false;
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let mut tmp = AdvertiserHandle {
                    connection: conn,
                    bluez_owner,
                    adapter_path,
                    gatt_registered: gatt,
                    adv_registered: adv,
                    adv_extended: adv_ext,
                    adv_split,
                    objects_exported: exported,
                    active_mode: String::new(),
                    name_frame_active: false,
                };
                tmp.stop().await;
            });
        }
    }
}

fn select_secondary_channel(supported: &[String]) -> Option<String> {
    for preferred in ["1M", "2M"] {
        if supported.iter().any(|c| c == preferred) {
            return Some(preferred.to_string());
        }
    }
    None
}

/// Starts advertising this Linux host using [`AdvMode::Auto`] (single-PDU BLE 5 extended
/// advertising when supported, falling back to legacy 31-byte `0x3331` + `0x01ff`).
pub async fn start_mta_advertiser(
    device_name: &str,
    duration_secs: u16,
    p2p_tx: mpsc::Sender<IncomingP2pHandshake>,
) -> Result<(AdvertiserHandle, [u8; 2])> {
    start_mta_advertiser_with_mode(device_name, duration_secs, AdvMode::Auto, p2p_tx).await
}

/// Starts advertising this Linux host to nearby MTA phones (vivo/OPPO/OnePlus/realme/Xiaomi/Honor)
/// with the requested [`AdvMode`] and registers the primary `0x9955` GATT service (`CHAR_STATUS`/`CHAR_P2P`).
pub async fn start_mta_advertiser_with_mode(
    device_name: &str,
    duration_secs: u16,
    mode: AdvMode,
    p2p_tx: mpsc::Sender<IncomingP2pHandshake>,
) -> Result<(AdvertiserHandle, [u8; 2])> {
    let mut sender_id = [0u8; 2];
    getrandom::fill(&mut sender_id)
        .map_err(|err| NearbyError::Io(format!("getrandom failed: {err}")))?;

    // Advertise a fresh per-session P-256 public key so MTA peers encrypt CHAR_P2P credentials
    // (matches MIT CatShare `GattServerService`; legacy plaintext peers keep sending plaintext).
    let ecdh_keypair = Arc::new(BleEcdhKeypair::generate()?);
    let status_json = serde_json::json!({
        "state": 0,
        "key": ecdh_keypair.public_key_base64(),
        "mac": "02:00:00:00:00:00"
    });
    let status_bytes =
        serde_json::to_vec(&status_json).map_err(|err| NearbyError::Protocol(err.to_string()))?;

    let connection = tokio::time::timeout(DBUS_TIMEOUT, Connection::system())
        .await
        .map_err(|_| NearbyError::Timeout("system D-Bus connection timed out".into()))?
        .map_err(|err| NearbyError::Unavailable(format!("system D-Bus unavailable: {err}")))?;

    let bluez_owner = tokio::time::timeout(DBUS_TIMEOUT, async {
        let dbus = fdo::DBusProxy::new(&connection)
            .await
            .map_err(fdo::Error::ZBus)?;
        let name = zbus::names::BusName::from_static_str("org.bluez")
            .map_err(|err| fdo::Error::InvalidArgs(err.to_string()))?;
        dbus.get_name_owner(name).await
    })
    .await
    .map_err(|_| NearbyError::Timeout("BlueZ bus owner lookup timed out".into()))?
    .map_err(|err| NearbyError::Unavailable(format!("cannot resolve BlueZ bus owner: {err}")))?;
    let obj_mgr = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::fdo::ObjectManagerProxy::builder(&connection)
            .destination(bluez_owner.as_str())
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
        .filter_map(|(path, ifaces)| {
            let adapter = ifaces.get("org.bluez.Adapter1")?;
            let powered = adapter.get("Powered")?.downcast_ref::<bool>().ok()?;
            (powered && ifaces.contains_key("org.bluez.GattManager1")).then(|| path.to_string())
        })
        .min()
        .ok_or_else(|| {
            NearbyError::Unavailable("no powered Bluetooth adapter with GATT available".into())
        })?;

    let server = connection.object_server();
    let bounded_duration = duration_secs.clamp(5, 3600);
    let sd_01ff = encode_sd_01ff(sender_id);
    let sd_ffff = encode_sd_ffff(sender_id, device_name);

    let mut handle = AdvertiserHandle {
        connection: connection.clone(),
        bluez_owner: bluez_owner.clone(),
        adapter_path: adapter_path.clone(),
        gatt_registered: false,
        adv_registered: false,
        adv_extended: false,
        adv_split: false,
        objects_exported: false,
        active_mode: String::new(),
        name_frame_active: false,
    };

    server
        .at(GATT_APP_PATH, GattApp)
        .await
        .map_err(|e| NearbyError::Unavailable(format!("export GATT app failed: {e}")))?;
    handle.objects_exported = true;
    if let Err(e) = server
        .at(
            GATT_SVC_PATH,
            GattServiceObj {
                uuid: UUID_MTA_V1_GATT_SERVICE.to_string(),
            },
        )
        .await
    {
        handle.stop().await;
        return Err(NearbyError::Unavailable(format!(
            "export GATT service failed: {e}"
        )));
    }
    if let Err(e) = server
        .at(
            GATT_CHAR_STATUS_PATH,
            StatusCharObj {
                payload: Arc::new(Mutex::new(status_bytes)),
            },
        )
        .await
    {
        handle.stop().await;
        return Err(NearbyError::Unavailable(format!(
            "export CHAR_STATUS failed: {e}"
        )));
    }
    if let Err(e) = server
        .at(
            GATT_CHAR_P2P_PATH,
            P2pCharObj {
                tx: p2p_tx,
                keypair: Arc::clone(&ecdh_keypair),
                bluez_owner: bluez_owner.clone(),
            },
        )
        .await
    {
        handle.stop().await;
        return Err(NearbyError::Unavailable(format!(
            "export CHAR_P2P failed: {e}"
        )));
    }

    let gatt_mgr = match tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(
            &connection,
            bluez_owner.as_str(),
            adapter_path.as_str(),
            "org.bluez.GattManager1",
        ),
    )
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            handle.stop().await;
            return Err(NearbyError::Unavailable(e.to_string()));
        }
        Err(_) => {
            handle.stop().await;
            return Err(NearbyError::Timeout("GattManager1 proxy timed out".into()));
        }
    };

    let empty_opts: HashMap<String, Value<'_>> = HashMap::new();
    let app_obj_path = match ObjectPath::try_from(GATT_APP_PATH) {
        Ok(p) => p,
        Err(e) => {
            handle.stop().await;
            return Err(NearbyError::Unavailable(e.to_string()));
        }
    };
    match tokio::time::timeout(
        DBUS_TIMEOUT,
        gatt_mgr.call::<_, _, ()>("RegisterApplication", &(app_obj_path, empty_opts)),
    )
    .await
    {
        Ok(Ok(())) => {
            handle.gatt_registered = true;
        }
        Ok(Err(e)) => {
            handle.stop().await;
            return Err(NearbyError::Unavailable(format!(
                "RegisterApplication failed: {e}"
            )));
        }
        Err(_) => {
            handle.stop().await;
            return Err(NearbyError::Timeout("RegisterApplication timed out".into()));
        }
    }

    if mode == AdvMode::GattOnly
        || mode == AdvMode::Receive
            && !supports_split_advertising(&bluez_owner, &adapter_path).await?
    {
        if mode == AdvMode::Receive {
            tracing::warn!(
                "BlueZ does not support the MTA scan response; GATT-only receive is active"
            );
        }
        handle.active_mode = "gatt_only".to_string();
        handle.name_frame_active = false;
        return Ok((handle, sender_id));
    }

    let adv_mgr = match tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(
            &connection,
            bluez_owner.as_str(),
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

    if mode == AdvMode::Receive {
        let adv = MtaSplitAdvertisement {
            sd_01ff,
            sd_ffff,
            timeout_secs: bounded_duration,
        };
        handle.adv_split = true;
        if let Err(err) = server.at(ADV_SPLIT_PATH, adv).await {
            handle.stop().await;
            return Err(NearbyError::Unavailable(format!(
                "export split LEAdvertisement1 failed: {err}"
            )));
        }
        let path = ObjectPath::from_static_str_unchecked(ADV_SPLIT_PATH);
        let opts: HashMap<String, Value<'_>> = HashMap::new();
        // A timed-out registration may still be pending in BlueZ. Unregister our object
        // explicitly and let the dedicated bus connection close as a second safeguard.
        handle.adv_registered = true;
        match tokio::time::timeout(
            DBUS_TIMEOUT,
            adv_mgr.call::<_, _, ()>("RegisterAdvertisement", &(path, opts)),
        )
        .await
        {
            Ok(Ok(())) => {
                handle.active_mode = "legacy_split".to_string();
                handle.name_frame_active = true;
                return Ok((handle, sender_id));
            }
            Ok(Err(err)) => {
                handle.stop().await;
                return Err(NearbyError::Unavailable(format!(
                    "register split advertisement failed: {err}"
                )));
            }
            Err(_) => {
                handle.stop().await;
                return Err(NearbyError::Timeout(
                    "register split advertisement timed out".into(),
                ));
            }
        }
    }

    let secondary_channel = if mode == AdvMode::Legacy {
        None
    } else {
        match tokio::time::timeout(
            DBUS_TIMEOUT,
            adv_mgr.get_property::<Vec<String>>("SupportedSecondaryChannels"),
        )
        .await
        {
            Ok(Ok(supported)) => select_secondary_channel(&supported),
            Ok(Err(e)) if mode == AdvMode::Extended => {
                handle.stop().await;
                return Err(NearbyError::Unavailable(format!(
                    "query SupportedSecondaryChannels failed: {e}"
                )));
            }
            Err(_) if mode == AdvMode::Extended => {
                handle.stop().await;
                return Err(NearbyError::Timeout(
                    "query SupportedSecondaryChannels timed out".into(),
                ));
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "query SupportedSecondaryChannels failed; falling back to legacy");
                None
            }
            Err(_) => {
                tracing::warn!(
                    "query SupportedSecondaryChannels timed out; falling back to legacy"
                );
                None
            }
        }
    };

    let mut try_legacy = mode == AdvMode::Legacy;
    if mode != AdvMode::Legacy {
        if let Some(channel) = secondary_channel {
            let ext_obj_path = match ObjectPath::try_from(ADV_EXT_PATH) {
                Ok(p) => p,
                Err(e) => {
                    handle.stop().await;
                    return Err(NearbyError::Unavailable(e.to_string()));
                }
            };
            let ext_adv = MtaExtendedAdvertisement {
                service_uuids: vec![UUID_MTA_V1_ADV.to_string()],
                sd_01ff: sd_01ff.clone(),
                sd_ffff,
                secondary_channel: channel.clone(),
                duration_secs: bounded_duration,
            };
            if let Err(e) = server.at(ADV_EXT_PATH, ext_adv).await {
                handle.stop().await;
                return Err(NearbyError::Unavailable(format!(
                    "export extended LEAdvertisement1 failed: {e}"
                )));
            }
            handle.adv_extended = true;
            let opts: HashMap<String, Value<'_>> = HashMap::new();
            match tokio::time::timeout(
                DBUS_TIMEOUT,
                adv_mgr.call::<_, _, ()>("RegisterAdvertisement", &(ext_obj_path.clone(), opts)),
            )
            .await
            {
                Ok(Ok(())) => {
                    handle.adv_registered = true;
                    handle.active_mode = format!("extended_{}", channel.to_ascii_lowercase());
                    handle.name_frame_active = true;
                }
                Ok(Err(e)) if mode == AdvMode::Auto => {
                    tracing::warn!(error = %e, "extended BLE advertisement rejected; falling back to legacy 0x3331+0x01ff");
                    let _ = server
                        .remove::<MtaExtendedAdvertisement, _>(ADV_EXT_PATH)
                        .await;
                    handle.adv_extended = false;
                    try_legacy = true;
                }
                Ok(Err(e)) => {
                    handle.stop().await;
                    return Err(NearbyError::Unavailable(format!(
                        "RegisterAdvertisement (extended) failed: {e}"
                    )));
                }
                Err(_) if mode == AdvMode::Auto => {
                    tracing::warn!(
                        "extended BLE advertisement timed out; attempting best-effort cleanup and falling back to legacy"
                    );
                    let _ = tokio::time::timeout(
                        DBUS_TIMEOUT,
                        adv_mgr.call::<_, _, ()>("UnregisterAdvertisement", &(ext_obj_path,)),
                    )
                    .await;
                    let _ = server
                        .remove::<MtaExtendedAdvertisement, _>(ADV_EXT_PATH)
                        .await;
                    handle.adv_extended = false;
                    try_legacy = true;
                }
                Err(_) => {
                    handle.stop().await;
                    return Err(NearbyError::Timeout(
                        "RegisterAdvertisement (extended) timed out".into(),
                    ));
                }
            }
        } else if mode == AdvMode::Extended {
            handle.stop().await;
            return Err(NearbyError::Unavailable(
                "adapter does not report 1M/2M SupportedSecondaryChannels".into(),
            ));
        } else {
            tracing::warn!(
                "adapter lacks BLE 5 SecondaryChannel support; falling back to legacy 0x3331+0x01ff"
            );
            try_legacy = true;
        }
    }

    if try_legacy {
        let adv_obj_path = match ObjectPath::try_from(ADV_PATH) {
            Ok(p) => p,
            Err(e) => {
                handle.stop().await;
                return Err(NearbyError::Unavailable(e.to_string()));
            }
        };
        let adv = MtaAdvertisement {
            service_uuids: vec![UUID_MTA_V1_ADV.to_string()],
            sd_01ff,
            duration_secs: bounded_duration,
        };
        if let Err(e) = server.at(ADV_PATH, adv).await {
            handle.stop().await;
            return Err(NearbyError::Unavailable(format!(
                "export LEAdvertisement1 failed: {e}"
            )));
        }
        handle.adv_extended = false;
        let opts: HashMap<String, Value<'_>> = HashMap::new();
        match tokio::time::timeout(
            DBUS_TIMEOUT,
            adv_mgr.call::<_, _, ()>("RegisterAdvertisement", &(adv_obj_path, opts)),
        )
        .await
        {
            Ok(Ok(())) => {
                handle.adv_registered = true;
                handle.active_mode = "legacy_no_name".to_string();
                handle.name_frame_active = false;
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
        let adv_bytes = encode_legacy_adv_data([0xab, 0xcd]);
        assert_eq!(adv_bytes.len(), 31);
        assert_eq!(
            encode_hex(&adv_bytes),
            "0201061107896745238100008000100000313300000916ff01abcd00000000"
        );
        let scan_rsp = encode_legacy_scan_rsp([0xab, 0xcd], "LinuxToolKit");
        assert_eq!(scan_rsp.len(), 31);
        assert_eq!(
            encode_hex(&scan_rsp),
            "1e16ffff0000000000000000abcd4c696e7578546f6f6c4b69740000000001"
        );
    }

    #[test]
    fn selects_preferred_secondary_channel() {
        assert_eq!(
            select_secondary_channel(&["Coded".into(), "2M".into(), "1M".into()]).as_deref(),
            Some("1M")
        );
        assert_eq!(
            select_secondary_channel(&["Coded".into(), "2M".into()]).as_deref(),
            Some("2M")
        );
        assert_eq!(select_secondary_channel(&["Coded".into()]), None);
        assert_eq!(select_secondary_channel(&[]), None);
    }

    #[test]
    fn split_advertisement_keeps_the_device_name_in_scan_response() {
        use zbus::object_server::Interface;
        let sender_id = [0x12, 0x34];
        let advertisement = MtaSplitAdvertisement {
            sd_01ff: encode_sd_01ff(sender_id),
            sd_ffff: encode_sd_ffff(sender_id, "我的电脑"),
            timeout_secs: 30,
        };
        assert_eq!(advertisement.service_uuids(), [UUID_MTA_V1_ADV]);
        assert_eq!(
            advertisement.service_data(),
            HashMap::from([(UUID_MTA_SD_01FF, Value::from(encode_sd_01ff(sender_id)))])
        );
        assert_eq!(
            advertisement.scan_response_service_data(),
            HashMap::from([(
                UUID_MTA_SD_FFFF,
                Value::from(encode_sd_ffff(sender_id, "我的电脑"))
            )])
        );
        assert_eq!(advertisement.timeout(), 30);

        let mut xml = String::new();
        advertisement.introspect_to_writer(&mut xml, 0);
        assert!(xml.contains("name=\"ScanResponseServiceData\" type=\"a{sv}\""));
        assert!(!xml.contains("SecondaryChannel"));
    }

    #[test]
    fn dbus_advertisement_introspection_matches_bluez_casing() {
        use zbus::object_server::Interface;
        let adv = MtaAdvertisement {
            service_uuids: vec![UUID_MTA_V1_ADV.to_string()],
            sd_01ff: encode_sd_01ff([0x12, 0x34]),
            duration_secs: 60,
        };
        let mut xml = String::new();
        adv.introspect_to_writer(&mut xml, 0);
        for expected in [
            "name=\"Type\"",
            "name=\"ServiceUUIDs\"",
            "name=\"ServiceData\"",
            "name=\"Discoverable\"",
            "name=\"Duration\"",
        ] {
            assert!(xml.contains(expected), "missing {expected} in:\n{xml}");
        }
        assert!(!xml.contains("ServiceUuids"), "wrong casing in:\n{xml}");
        let sd = adv.service_data();
        assert_eq!(
            sd.get(UUID_MTA_SD_01FF)
                .map(|v| v.value_signature().to_string())
                .as_deref(),
            Some("ay")
        );

        let ext = MtaExtendedAdvertisement {
            service_uuids: vec![UUID_MTA_V1_ADV.to_string()],
            sd_01ff: encode_sd_01ff([0x12, 0x34]),
            sd_ffff: encode_sd_ffff([0x12, 0x34], "LinuxToolKit"),
            secondary_channel: "1M".to_string(),
            duration_secs: 60,
        };
        let mut ext_xml = String::new();
        ext.introspect_to_writer(&mut ext_xml, 0);
        for expected in [
            "name=\"Type\"",
            "name=\"ServiceUUIDs\"",
            "name=\"ServiceData\"",
            "name=\"Discoverable\"",
            "name=\"SecondaryChannel\"",
            "name=\"Duration\"",
        ] {
            assert!(
                ext_xml.contains(expected),
                "missing {expected} in:\n{ext_xml}"
            );
        }
        assert!(
            !ext_xml.contains("ServiceUuids"),
            "wrong casing in:\n{ext_xml}"
        );
        let ext_sd = ext.service_data();
        assert_eq!(
            ext_sd
                .get(UUID_MTA_SD_FFFF)
                .map(|v| v.value_signature().to_string())
                .as_deref(),
            Some("ay")
        );
    }

    #[test]
    fn redacts_incoming_handshake_debug_output() {
        let hs = IncomingP2pHandshake {
            id: Some("1234".into()),
            name: Some("Orange的vivo".into()),
            ssid: "DIRECT-secret".into(),
            psk: "super-secret-psk".into(),
            mac: "AA:BB:CC:DD:EE:FF".into(),
            freq: Some(5180),
            count: Some(1),
            port: 8443,
            key: None,
            encrypted: false,
        };
        let dbg = format!("{hs:?}");
        assert!(!dbg.contains("super-secret-psk"));
        assert!(!dbg.contains("AA:BB:CC"));
        assert!(!dbg.contains("DIRECT-secret"));
        assert!(dbg.contains("5180"));
    }

    #[test]
    fn decrypts_encrypted_char_p2p_and_passes_plaintext_through() -> Result<()> {
        // Advertiser (Linux GATT server) and phone ephemeral keypairs.
        let server_kp = BleEcdhKeypair::generate()?;
        let phone_kp = BleEcdhKeypair::generate()?;
        let phone_cipher = phone_kp.derive_cipher(server_kp.public_key_base64())?;

        // Phone reads CHAR_STATUS.key (server pubkey), derives AES-CTR cipher, encrypts fields,
        // and includes its own public key in CHAR_P2P (matching MIT CatShare GattServerService).
        let json = serde_json::json!({
            "id": "9379",
            "name": "Orange的vivo",
            "ssid": phone_cipher.encrypt_base64("DIRECT-vv-abcd12"),
            "psk": phone_cipher.encrypt_base64("s3cr3tPw"),
            "mac": phone_cipher.encrypt_base64("02:11:22:33:44:55"),
            "freq": 5180,
            "count": 2,
            "port": 10113,
            "key": phone_kp.public_key_base64(),
        });
        let bytes = serde_json::to_vec(&json).map_err(|e| NearbyError::Protocol(e.to_string()))?;
        let mut hs: IncomingP2pHandshake =
            serde_json::from_slice(&bytes).map_err(|e| NearbyError::Protocol(e.to_string()))?;
        assert!(hs.key.is_some());
        assert!(!hs.encrypted);

        decrypt_incoming_handshake(&mut hs, &server_kp)?;
        assert_eq!(hs.ssid, "DIRECT-vv-abcd12");
        assert_eq!(hs.psk, "s3cr3tPw");
        assert_eq!(hs.mac, "02:11:22:33:44:55");
        assert_eq!(hs.freq, Some(5180));
        assert_eq!(hs.count, Some(2));
        assert_eq!(hs.port, 10113);
        assert!(hs.key.is_none());
        assert!(hs.encrypted);
        let dbg = format!("{hs:?}");
        assert!(!dbg.contains("s3cr3tPw"));

        // Legacy plaintext handshake (no `key`) is accepted untouched.
        let plain_json = serde_json::json!({
            "ssid": "DIRECT-plain",
            "psk": "plainPsk1",
            "mac": "02:00:00:00:00:01",
            "port": 40000,
        });
        let plain_bytes =
            serde_json::to_vec(&plain_json).map_err(|e| NearbyError::Protocol(e.to_string()))?;
        let mut plain: IncomingP2pHandshake = serde_json::from_slice(&plain_bytes)
            .map_err(|e| NearbyError::Protocol(e.to_string()))?;
        decrypt_incoming_handshake(&mut plain, &server_kp)?;
        assert_eq!(plain.ssid, "DIRECT-plain");
        assert_eq!(plain.psk, "plainPsk1");
        assert!(!plain.encrypted);

        // Wrong/garbage peer key must fail closed without emitting plaintext.
        let bad_json = serde_json::json!({
            "ssid": "AAAA",
            "psk": "BBBB",
            "mac": "CCCC",
            "port": 40000,
            "key": "not-a-valid-spki-key",
        });
        let bad_bytes =
            serde_json::to_vec(&bad_json).map_err(|e| NearbyError::Protocol(e.to_string()))?;
        let mut bad: IncomingP2pHandshake =
            serde_json::from_slice(&bad_bytes).map_err(|e| NearbyError::Protocol(e.to_string()))?;
        assert!(decrypt_incoming_handshake(&mut bad, &server_kp).is_err());
        Ok(())
    }
}
