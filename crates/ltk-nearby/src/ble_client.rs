//! BlueZ D-Bus BLE GATT Client for Linux → Phone MTA handshakes (`0x9955` / `0x9954` / `0x9953`).
//!
//! Connects to a discovered peer by redacted `peer_id` (re-resolving the live BlueZ D-Bus device
//! path internally without exposing raw MACs to logs or CLI output), reads `CHAR_STATUS` (`0x9954`),
//! optionally encrypts `ssid`/`psk`/`mac` with ECDH P-256 + AES-256-CTR when the peer advertises a
//! public `key`, writes `CHAR_P2P` (`0x9953`), and disconnects cleanly.

use crate::ble::decode_mta_service_data_entries;
use crate::crypto::BleEcdhKeypair;
use crate::error::{NearbyError, Result};
use crate::security::redact_mac;
use crate::vendor::{UUID_MTA_V1_CHAR_P2P, UUID_MTA_V1_CHAR_STATUS};
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::Connection;
use zeroize::Zeroize;

const DBUS_TIMEOUT: Duration = Duration::from_secs(6);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(12);
const DISCOVERY_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Peer status response decoded from `CHAR_STATUS` (`0x9954`).
#[derive(Debug, Clone, Deserialize)]
pub struct PeerGattStatus {
    /// Device busy/ready state (`0` = ready to receive).
    #[serde(default)]
    pub state: i32,
    /// Optional peer base64 X.509 SPKI P-256 public key for encrypting `CHAR_P2P`.
    #[serde(default)]
    pub key: Option<String>,
    /// Peer reported MAC address (redacted in logs).
    #[serde(default)]
    pub mac: Option<String>,
}

/// Outgoing P2P session parameters written to a phone receiver's `CHAR_P2P` (`0x9953`).
pub struct OutgoingP2pHandshake<'a> {
    /// Short session ID.
    pub id: &'a str,
    /// Sender device display name.
    pub name: &'a str,
    /// Ephemeral SSID hosted by this Linux sender.
    pub ssid: &'a str,
    /// Ephemeral WPA2 passphrase (never logged!).
    pub psk: &'a str,
    /// Local Wi-Fi interface MAC address.
    pub mac: &'a str,
    /// Operating frequency (MHz) of the hosted AP, e.g. `2437` for 2.4 GHz channel 6.
    pub freq: u32,
    /// Number of files offered in this session.
    pub count: u32,
    /// Local TLS WSS/HTTPS server port.
    pub port: u16,
}

/// Selector resolving a live BlueZ `Device1` object for an outgoing handshake.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeerSelector<'a> {
    /// Redacted `peer-<hash8>` ID from `nearby scan` (hash of the current BLE address).
    pub peer_id: Option<&'a str>,
    /// 4-hex MTA sender ID from `nearby scan`; fallback when the phone rotates its BLE address.
    pub sender_id: Option<&'a str>,
}

/// Connects to the BlueZ device matching `target_peer_id`, reads `CHAR_STATUS (0x9954)`, and writes
/// `CHAR_P2P (0x9953)` (automatically using ECDH P-256 + AES-CTR if the peer provides `key`).
pub async fn send_gatt_p2p_handshake(
    target_peer_id: &str,
    handshake: &OutgoingP2pHandshake<'_>,
) -> Result<PeerGattStatus> {
    let (_source, cancel) = ltk_core::CancellationSource::new();
    send_gatt_p2p_handshake_selected(
        &PeerSelector {
            peer_id: Some(target_peer_id),
            sender_id: None,
        },
        handshake,
        &cancel,
    )
    .await
}

/// Resolves the peer by [`PeerSelector`] (cached BlueZ device first, otherwise an active 12 s
/// BLE discovery window kept alive until the GATT connection is established), reads `CHAR_STATUS`,
/// and writes `CHAR_P2P`.
///
/// BlueZ drops temporary (unpaired) LE device objects shortly after discovery stops, so a
/// `peer_id` printed by a previous `nearby scan` may already be gone; active discovery inside the
/// send flow makes scan → send reliable. The optional `sender_id` fallback covers phones that
/// rotate their random BLE address between scan and send.
pub async fn send_gatt_p2p_handshake_selected(
    selector: &PeerSelector<'_>,
    handshake: &OutgoingP2pHandshake<'_>,
    cancel: &ltk_core::CancellationToken,
) -> Result<PeerGattStatus> {
    let mut cancel = cancel.clone();
    if cancel.is_cancelled() {
        return Err(NearbyError::Cancelled);
    }
    if selector.peer_id.is_none() && selector.sender_id.is_none() {
        return Err(NearbyError::Protocol(
            "peer selector requires a peer_id or sender_id".into(),
        ));
    }
    let conn = tokio::time::timeout(DBUS_TIMEOUT, Connection::system())
        .await
        .map_err(|_| NearbyError::Timeout("system D-Bus connection timed out".into()))?
        .map_err(|e| NearbyError::Unavailable(format!("system D-Bus unavailable: {e}")))?;

    let obj_mgr = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::fdo::ObjectManagerProxy::builder(&conn)
            .destination("org.bluez")
            .map_err(|e| NearbyError::Unavailable(e.to_string()))?
            .path("/")
            .map_err(|e| NearbyError::Unavailable(e.to_string()))?
            .build(),
    )
    .await
    .map_err(|_| NearbyError::Timeout("BlueZ ObjectManager init timed out".into()))?
    .map_err(|e| NearbyError::Unavailable(e.to_string()))?;

    let (device_path, discovery) =
        resolve_device_path(&conn, &obj_mgr, selector, DISCOVERY_TIMEOUT, &mut cancel).await?;
    let dev_proxy = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(
            &conn,
            "org.bluez",
            device_path.as_str(),
            "org.bluez.Device1",
        ),
    )
    .await;
    let dev_proxy = match dev_proxy {
        Ok(Ok(proxy)) => proxy,
        Ok(Err(e)) => {
            stop_discovery(discovery).await;
            return Err(NearbyError::Unavailable(e.to_string()));
        }
        Err(_) => {
            stop_discovery(discovery).await;
            return Err(NearbyError::Timeout("BlueZ Device1 proxy timed out".into()));
        }
    };

    if cancel.is_cancelled() {
        stop_discovery(discovery).await;
        return Err(NearbyError::Cancelled);
    }
    let connected: bool = tokio::time::timeout(DBUS_TIMEOUT, dev_proxy.get_property("Connected"))
        .await
        .ok()
        .and_then(|value| value.ok())
        .unwrap_or(false);
    let res = async {
        if !connected {
            // Wait for the bounded Connect call before issuing Disconnect on cancellation.
            let connect_res = tokio::time::timeout(
                Duration::from_secs(12),
                dev_proxy.call::<_, _, ()>("Connect", &()),
            ).await;
            stop_discovery(discovery).await;
            connect_res
                .map_err(|_| NearbyError::Timeout("BLE GATT Connect timed out".into()))?
                .map_err(|e| NearbyError::Unavailable(format!("BLE GATT Connect failed: {e}")))?;
        } else {
            stop_discovery(discovery).await;
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(NearbyError::Cancelled),
            result = perform_gatt_exchange(&conn, &obj_mgr, &dev_proxy, &device_path, handshake) => result,
        }
    }.await;
    let _ = tokio::time::timeout(DBUS_TIMEOUT, dev_proxy.call::<_, _, ()>("Disconnect", &())).await;
    res
}

struct DiscoverySession {
    proxy: Option<zbus::Proxy<'static>>,
}

impl DiscoverySession {
    async fn stop(mut self) {
        if let Some(proxy) = self.proxy.take() {
            let _ =
                tokio::time::timeout(DBUS_TIMEOUT, proxy.call::<_, _, ()>("StopDiscovery", &()))
                    .await;
        }
    }
}

impl Drop for DiscoverySession {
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

async fn stop_discovery(session: Option<DiscoverySession>) {
    if let Some(session) = session {
        session.stop().await;
    }
}

struct DeviceCandidate {
    path: String,
    address: String,
    sender_id: Option<String>,
    name: String,
}

struct BluezSnapshot {
    adapter_path: Option<String>,
    devices: Vec<DeviceCandidate>,
}

async fn snapshot_bluez(
    obj_mgr: &zbus::fdo::ObjectManagerProxy<'_>,
    context: &str,
) -> Result<BluezSnapshot> {
    let managed = tokio::time::timeout(DBUS_TIMEOUT, obj_mgr.get_managed_objects())
        .await
        .map_err(|_| NearbyError::Timeout(format!("{context} timed out")))?
        .map_err(|e| NearbyError::Unavailable(format!("{context} failed: {e}")))?;

    let mut snapshot = BluezSnapshot {
        adapter_path: None,
        devices: Vec::new(),
    };
    for (path, ifaces) in managed {
        if ifaces.contains_key("org.bluez.Adapter1") {
            snapshot.adapter_path = Some(path.to_string());
        }
        let Some(dev) = ifaces.get("org.bluez.Device1") else {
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
        snapshot.devices.push(DeviceCandidate {
            path: path.to_string(),
            address,
            sender_id: extract_sender_id(dev),
            name,
        });
    }
    Ok(snapshot)
}

fn extract_sender_id(dev: &HashMap<String, OwnedValue>) -> Option<String> {
    let sd_val = dev.get("ServiceData")?;
    let dict = sd_val.downcast_ref::<zbus::zvariant::Dict<'_, '_>>().ok()?;
    let mut raw_entries: Vec<(String, Vec<u8>)> = Vec::new();
    for (k, v) in dict.iter() {
        if let Ok(uuid) = k.downcast_ref::<String>() {
            if let Ok(bytes) = v.downcast_ref::<zbus::zvariant::Array<'_>>() {
                let raw: Vec<u8> = bytes
                    .iter()
                    .take(64)
                    .filter_map(|b| b.downcast_ref::<u8>().ok())
                    .collect();
                raw_entries.push((uuid, raw));
            }
        }
    }
    decode_mta_service_data_entries(
        raw_entries
            .iter()
            .map(|(uuid, raw)| (uuid.as_str(), raw.as_slice())),
    )
    .sender_id
}

/// Pure selector matching over device candidates. Exact `peer_id` (address hash) matches always
/// win over `sender_id` fallbacks.
fn pick_matching_device(
    candidates: &[DeviceCandidate],
    selector: &PeerSelector<'_>,
) -> Option<String> {
    if let Some(peer_id) = selector.peer_id {
        if let Some(dev) = candidates
            .iter()
            .find(|dev| !dev.address.is_empty() && redact_mac(&dev.address) == peer_id)
        {
            return Some(dev.path.clone());
        }
    }
    if let Some(sender_id) = selector.sender_id {
        if let Some(dev) = candidates.iter().find(|dev| {
            dev.sender_id
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(sender_id))
        }) {
            return Some(dev.path.clone());
        }
    }
    None
}

fn summarize_visible_mta_peers(snapshot: &BluezSnapshot) -> String {
    let mut found = Vec::new();
    for dev in &snapshot.devices {
        if let Some(sender_id) = dev.sender_id.as_deref() {
            let safe_name: String = dev
                .name
                .chars()
                .filter(|c| !c.is_control())
                .take(32)
                .collect();
            found.push(format!(
                "peer_id={}, sender_id={sender_id}, name={safe_name}",
                redact_mac(&dev.address)
            ));
        }
    }
    if found.is_empty() {
        "no MTA peers advertised during the window".to_string()
    } else {
        format!("discovered: {}", found.join("; "))
    }
}

async fn resolve_device_path(
    conn: &Connection,
    obj_mgr: &zbus::fdo::ObjectManagerProxy<'_>,
    selector: &PeerSelector<'_>,
    timeout: Duration,
    cancel: &mut ltk_core::CancellationToken,
) -> Result<(OwnedObjectPath, Option<DiscoverySession>)> {
    let snapshot = snapshot_bluez(obj_mgr, "BlueZ enumeration").await?;
    if let Some(path) = pick_matching_device(&snapshot.devices, selector) {
        let path = OwnedObjectPath::try_from(path)
            .map_err(|e| NearbyError::Unavailable(format!("invalid BlueZ object path: {e}")))?;
        return Ok((path, None));
    }
    let adapter_path = snapshot
        .adapter_path
        .ok_or_else(|| NearbyError::Unavailable("no BlueZ Adapter1 found".into()))?;

    let adapter = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(conn, "org.bluez", adapter_path, "org.bluez.Adapter1"),
    )
    .await
    .map_err(|_| NearbyError::Timeout("BlueZ adapter proxy timed out".into()))?
    .map_err(|e| NearbyError::Unavailable(format!("BlueZ adapter unavailable: {e}")))?;
    match tokio::time::timeout(
        DBUS_TIMEOUT,
        adapter.call::<_, _, ()>("StartDiscovery", &()),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) if e.to_string().contains("InProgress") => {}
        Ok(Err(e)) => {
            return Err(NearbyError::Unavailable(format!(
                "BLE StartDiscovery failed: {e}"
            )));
        }
        Err(_) => return Err(NearbyError::Timeout("BLE StartDiscovery timed out".into())),
    }
    let session = DiscoverySession {
        proxy: Some(adapter),
    };
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let snapshot = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                session.stop().await;
                return Err(NearbyError::Cancelled);
            }
            result = async {
                tokio::time::sleep(DISCOVERY_POLL_INTERVAL).await;
                snapshot_bluez(obj_mgr, "BlueZ discovery enumeration").await
            } => result,
        };
        let snapshot = match snapshot {
            Ok(s) => s,
            Err(e) => {
                session.stop().await;
                return Err(e);
            }
        };
        if let Some(path) = pick_matching_device(&snapshot.devices, selector) {
            let path = OwnedObjectPath::try_from(path)
                .map_err(|e| NearbyError::Unavailable(format!("invalid BlueZ object path: {e}")))?;
            return Ok((path, Some(session)));
        }
        if tokio::time::Instant::now() >= deadline {
            let visible = summarize_visible_mta_peers(&snapshot);
            session.stop().await;
            return Err(NearbyError::Unavailable(format!(
                "BLE peer not found within {}s of active discovery ({visible}); keep the phone's MTA share page open and retry `nearby scan`",
                timeout.as_secs()
            )));
        }
    }
}

/// Builds the `CHAR_P2P` JSON payload for a phone receiver: encrypts `ssid`/`psk`/`mac` with
/// ECDH P-256 + AES-256-CTR when the peer advertised a `key` in `CHAR_STATUS`, and sends plaintext
/// otherwise (matching MIT CatShare `P2pSenderService`).
fn build_p2p_handshake_payload(
    peer_status: &PeerGattStatus,
    handshake: &OutgoingP2pHandshake<'_>,
) -> Result<Vec<u8>> {
    if let Some(ref peer_key) = peer_status.key {
        let kp = BleEcdhKeypair::generate()?;
        let cipher = kp.derive_cipher(peer_key)?;
        serde_json::to_vec(&serde_json::json!({
            "id": handshake.id,
            "name": handshake.name,
            "ssid": cipher.encrypt_base64(handshake.ssid),
            "psk": cipher.encrypt_base64(handshake.psk),
            "mac": cipher.encrypt_base64(handshake.mac),
            "freq": handshake.freq,
            "count": handshake.count,
            "port": handshake.port,
            "key": kp.public_key_base64(),
        }))
        .map_err(|e| NearbyError::Protocol(e.to_string()))
    } else {
        serde_json::to_vec(&serde_json::json!({
            "id": handshake.id,
            "name": handshake.name,
            "ssid": handshake.ssid,
            "psk": handshake.psk,
            "mac": handshake.mac,
            "freq": handshake.freq,
            "count": handshake.count,
            "port": handshake.port,
        }))
        .map_err(|e| NearbyError::Protocol(e.to_string()))
    }
}

async fn perform_gatt_exchange(
    conn: &Connection,
    obj_mgr: &zbus::fdo::ObjectManagerProxy<'_>,
    dev_proxy: &zbus::Proxy<'_>,
    device_path: &OwnedObjectPath,
    handshake: &OutgoingP2pHandshake<'_>,
) -> Result<PeerGattStatus> {
    // Wait up to 10s for BlueZ to finish resolving GATT services on the connected phone.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let wait = remaining.min(DBUS_TIMEOUT);
        if wait.is_zero() {
            return Err(NearbyError::Timeout(
                "timed out waiting for peer GATT services to resolve".into(),
            ));
        }
        let resolved: bool = tokio::time::timeout(wait, dev_proxy.get_property("ServicesResolved"))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(false);
        if resolved {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(NearbyError::Timeout(
                "timed out waiting for peer GATT services to resolve".into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let managed = tokio::time::timeout(DBUS_TIMEOUT, obj_mgr.get_managed_objects())
        .await
        .map_err(|_| NearbyError::Timeout("BlueZ GATT enumeration timed out".into()))?
        .map_err(|e| NearbyError::Unavailable(e.to_string()))?;

    let prefix = format!("{}/", device_path.as_str());
    let mut status_path: Option<OwnedObjectPath> = None;
    let mut p2p_path: Option<OwnedObjectPath> = None;
    for (path, ifaces) in managed {
        if !path.as_str().starts_with(&prefix) {
            continue;
        }
        let Some(ch) = ifaces.get("org.bluez.GattCharacteristic1") else {
            continue;
        };
        let uuid = ch
            .get("UUID")
            .and_then(|v| v.downcast_ref::<String>().ok())
            .unwrap_or_default();
        if uuid.eq_ignore_ascii_case(UUID_MTA_V1_CHAR_STATUS) {
            status_path = Some(path);
        } else if uuid.eq_ignore_ascii_case(UUID_MTA_V1_CHAR_P2P) {
            p2p_path = Some(path);
        }
    }

    let status_obj = status_path.ok_or_else(|| {
        NearbyError::Protocol("peer does not expose MTA CHAR_STATUS (0x9954)".into())
    })?;
    let p2p_obj = p2p_path.ok_or_else(|| {
        NearbyError::Protocol("peer does not expose MTA CHAR_P2P (0x9953)".into())
    })?;

    let status_proxy = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(
            conn,
            "org.bluez",
            status_obj.as_str(),
            "org.bluez.GattCharacteristic1",
        ),
    )
    .await
    .map_err(|_| NearbyError::Timeout("CHAR_STATUS proxy timed out".into()))?
    .map_err(|e| NearbyError::Unavailable(e.to_string()))?;

    let empty_opts: HashMap<String, Value<'_>> = HashMap::new();
    let status_bytes: Vec<u8> =
        tokio::time::timeout(DBUS_TIMEOUT, status_proxy.call("ReadValue", &(empty_opts,)))
            .await
            .map_err(|_| NearbyError::Timeout("CHAR_STATUS ReadValue timed out".into()))?
            .map_err(|e| NearbyError::Protocol(format!("CHAR_STATUS ReadValue failed: {e}")))?;

    let peer_status: PeerGattStatus = serde_json::from_slice(&status_bytes)
        .map_err(|e| NearbyError::Protocol(format!("malformed CHAR_STATUS JSON: {e}")))?;
    if peer_status.state != 0 {
        return Err(NearbyError::Protocol(format!(
            "peer receiver reported busy state {}",
            peer_status.state
        )));
    }

    let mut payload_bytes = build_p2p_handshake_payload(&peer_status, handshake)?;

    let p2p_proxy = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(
            conn,
            "org.bluez",
            p2p_obj.as_str(),
            "org.bluez.GattCharacteristic1",
        ),
    )
    .await
    .map_err(|_| NearbyError::Timeout("CHAR_P2P proxy timed out".into()))?
    .map_err(|e| NearbyError::Unavailable(e.to_string()))?;

    let write_opts: HashMap<String, Value<'_>> = HashMap::new();
    let write_res = tokio::time::timeout(
        DBUS_TIMEOUT,
        p2p_proxy.call::<_, _, ()>("WriteValue", &(payload_bytes.clone(), write_opts)),
    )
    .await;
    payload_bytes.zeroize();
    write_res
        .map_err(|_| NearbyError::Timeout("CHAR_P2P WriteValue timed out".into()))?
        .map_err(|e| NearbyError::Protocol(format!("CHAR_P2P WriteValue failed: {e}")))?;

    Ok(peer_status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_encrypted_and_plaintext_char_p2p_payloads() -> Result<()> {
        let handshake = OutgoingP2pHandshake {
            id: "abcd1234",
            name: "LinuxToolKit",
            ssid: "DIRECT-lt-0a1b2c",
            psk: "ephemeralPsk9",
            mac: "aa:bb:cc:dd:ee:ff",
            freq: 2437,
            count: 2,
            port: 41000,
        };

        // Peer (phone) advertises its ECDH public key -> we must encrypt and include our pubkey.
        let peer_kp = BleEcdhKeypair::generate()?;
        let encrypted_status = PeerGattStatus {
            state: 0,
            key: Some(peer_kp.public_key_base64().to_string()),
            mac: None,
        };
        let mut payload = build_p2p_handshake_payload(&encrypted_status, &handshake)?;
        let v: serde_json::Value =
            serde_json::from_slice(&payload).map_err(|e| NearbyError::Protocol(e.to_string()))?;
        assert_ne!(v["ssid"].as_str().unwrap_or(""), handshake.ssid);
        assert_ne!(v["psk"].as_str().unwrap_or(""), handshake.psk);
        assert_eq!(v["port"].as_u64(), Some(41000));
        assert_eq!(v["freq"].as_u64(), Some(2437));
        assert_eq!(v["count"].as_u64(), Some(2));
        assert_eq!(v["name"].as_str(), Some("LinuxToolKit"));
        let our_key = v["key"]
            .as_str()
            .ok_or_else(|| NearbyError::Protocol("missing key field".into()))?;
        let peer_cipher = peer_kp.derive_cipher(our_key)?;
        assert_eq!(
            peer_cipher.decrypt_base64(v["ssid"].as_str().unwrap_or(""))?,
            handshake.ssid
        );
        assert_eq!(
            peer_cipher.decrypt_base64(v["psk"].as_str().unwrap_or(""))?,
            handshake.psk
        );
        assert_eq!(
            peer_cipher.decrypt_base64(v["mac"].as_str().unwrap_or(""))?,
            handshake.mac
        );
        payload.zeroize();

        // Legacy peer without `key` receives plaintext (no `key` field in payload).
        let plain_status = PeerGattStatus {
            state: 0,
            key: None,
            mac: None,
        };
        let plain = build_p2p_handshake_payload(&plain_status, &handshake)?;
        let pv: serde_json::Value =
            serde_json::from_slice(&plain).map_err(|e| NearbyError::Protocol(e.to_string()))?;
        assert_eq!(pv["ssid"].as_str(), Some(handshake.ssid));
        assert_eq!(pv["psk"].as_str(), Some(handshake.psk));
        assert_eq!(pv["mac"].as_str(), Some(handshake.mac));
        assert!(pv.get("key").is_none());

        // Malformed peer key must fail closed.
        let bad_status = PeerGattStatus {
            state: 0,
            key: Some("not-valid-base64!!!".into()),
            mac: None,
        };
        assert!(build_p2p_handshake_payload(&bad_status, &handshake).is_err());
        Ok(())
    }

    #[test]
    fn selector_prefers_peer_id_and_falls_back_to_sender_id() {
        let candidates = vec![
            DeviceCandidate {
                path: "/org/bluez/hci0/dev_AA".to_string(),
                address: "AA:BB:CC:DD:EE:01".to_string(),
                sender_id: Some("1234".to_string()),
                name: "Phone A".to_string(),
            },
            DeviceCandidate {
                path: "/org/bluez/hci0/dev_BB".to_string(),
                address: "AA:BB:CC:DD:EE:02".to_string(),
                sender_id: Some("7d2b".to_string()),
                name: "Phone B".to_string(),
            },
        ];
        let target_peer = redact_mac("AA:BB:CC:DD:EE:01");
        assert_eq!(
            pick_matching_device(
                &candidates,
                &PeerSelector {
                    peer_id: Some(&target_peer),
                    sender_id: None
                }
            )
            .as_deref(),
            Some("/org/bluez/hci0/dev_AA")
        );
        // Stale/rotated address hash falls back to the stable MTA sender_id.
        assert_eq!(
            pick_matching_device(
                &candidates,
                &PeerSelector {
                    peer_id: Some("peer-00000000"),
                    sender_id: Some("7D2B")
                }
            )
            .as_deref(),
            Some("/org/bluez/hci0/dev_BB")
        );
        // Exact peer_id wins even if sender_id matches another candidate.
        assert_eq!(
            pick_matching_device(
                &candidates,
                &PeerSelector {
                    peer_id: Some(&target_peer),
                    sender_id: Some("7d2b")
                }
            )
            .as_deref(),
            Some("/org/bluez/hci0/dev_AA")
        );
        assert!(pick_matching_device(
            &candidates,
            &PeerSelector {
                peer_id: Some("peer-ffffffff"),
                sender_id: Some("abcd")
            }
        )
        .is_none());
    }
}
