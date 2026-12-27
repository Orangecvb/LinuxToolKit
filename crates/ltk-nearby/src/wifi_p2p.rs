//! NetworkManager D-Bus Wi-Fi Direct / ephemeral AP session controller with `JournalStore` recovery.
//!
//! Strictly follows `P8-T02-R05` and `P8-T02-R06`:
//! - Never passes PSKs via CLI arguments (`nmcli`), environment variables, logs, or journal files;
//!   ephemeral passphrases travel solely in memory over the system D-Bus connection dictionary.
//! - Refuses single-NIC disconnect unless both config and per-session user consent explicitly allow it.
//! - Persists the exact NetworkManager connection UUID and D-Bus object path in `JournalStore`
//!   *before* activation, sets `ipv4.never-default = true` so the temporary P2P link never hijacks
//!   the host's default route, and tears down only session-owned resources before restoring baseline.

use crate::error::{NearbyError, Result};
use crate::network::{
    JournalStore, NetworkBaseline, NetworkRollbackExecutor, NetworkTransactionJournal,
    OwnedResource, TxState,
};
use chrono::Utc;
use ltk_core::CancellationToken;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::Connection;
use zeroize::{Zeroize, Zeroizing};

const NM_DEST: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_IFACE: &str = "org.freedesktop.NetworkManager";
const NM_SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const NM_SETTINGS_IFACE: &str = "org.freedesktop.NetworkManager.Settings";
const NM_CONN_IFACE: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const NM_DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
const NM_ACTIVE_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const NM_IP4_IFACE: &str = "org.freedesktop.NetworkManager.IP4Config";

const NM_DEVICE_TYPE_WIFI: u32 = 2;
const NM_ACTIVE_STATE_ACTIVATED: u32 = 2;
const DBUS_TIMEOUT: Duration = Duration::from_secs(6);

/// Generates a random RFC 4122 v4 UUID string using `getrandom`.
fn generate_uuid_v4() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| NearbyError::Io(format!("getrandom failed for UUID: {err}")))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11],
        bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

/// Generates an ephemeral WPA2 passphrase (12 URL/ASCII-safe alphanumeric characters).
pub fn generate_ephemeral_psk() -> Result<String> {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz";
    let mut raw = [0u8; 12];
    getrandom::fill(&mut raw)
        .map_err(|err| NearbyError::Io(format!("getrandom failed for PSK: {err}")))?;
    let mut out = String::with_capacity(12);
    for b in raw {
        out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
    }
    raw.zeroize();
    Ok(out)
}

/// Default 2.4 GHz channel for the Linux-hosted MTA hotspot.
pub const MTA_AP_CHANNEL: u32 = 6;
/// Center frequency (MHz) corresponding to [`MTA_AP_CHANNEL`], advertised in `CHAR_P2P` `freq`.
pub const MTA_AP_FREQ_MHZ: u32 = 2437;

/// Frequency band for the temporary Linux-hosted MTA hotspot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HotspotBand {
    /// Use the 2.4 GHz compatibility path on channel 6.
    #[default]
    Ghz2_4,
    /// Use 5 GHz on channel 36, subject to adapter and regulatory availability.
    Ghz5,
}

impl HotspotBand {
    fn settings(self) -> (&'static str, u32, u32) {
        match self {
            Self::Ghz2_4 => ("bg", MTA_AP_CHANNEL, MTA_AP_FREQ_MHZ),
            Self::Ghz5 => ("a", 36, 5180),
        }
    }

    /// Centre frequency in MHz to advertise through MTA GATT.
    pub fn frequency_mhz(self) -> u32 {
        self.settings().2
    }
}

/// Generates an ephemeral `DIRECT-lt-XXXXXX` SSID for Linux-hosted P2P GO sessions.
pub fn generate_ephemeral_ssid() -> Result<String> {
    let mut raw = [0u8; 3];
    getrandom::fill(&mut raw)
        .map_err(|err| NearbyError::Io(format!("getrandom failed for SSID: {err}")))?;
    Ok(format!(
        "DIRECT-lt-{:02x}{:02x}{:02x}",
        raw[0], raw[1], raw[2]
    ))
}

struct WifiDeviceInfo {
    device_path: OwnedObjectPath,
    iface_name: String,
    hw_address: String,
    active_conn_path: Option<OwnedObjectPath>,
    active_conn_uuid: Option<String>,
    active_conn_name: Option<String>,
}

async fn find_primary_wifi_device(conn: &Connection) -> Result<WifiDeviceInfo> {
    let nm = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(conn, NM_DEST, NM_PATH, NM_IFACE),
    )
    .await
    .map_err(|_| NearbyError::Timeout("NetworkManager proxy timed out".into()))?
    .map_err(|e| NearbyError::Network(format!("NetworkManager unavailable: {e}")))?;

    let devices: Vec<OwnedObjectPath> =
        tokio::time::timeout(DBUS_TIMEOUT, nm.call("GetDevices", &()))
            .await
            .map_err(|_| NearbyError::Timeout("NetworkManager GetDevices timed out".into()))?
            .map_err(|e| NearbyError::Network(format!("NetworkManager GetDevices failed: {e}")))?;

    for dev_path in devices {
        let dev = match tokio::time::timeout(
            DBUS_TIMEOUT,
            zbus::Proxy::new(conn, NM_DEST, dev_path.as_str(), NM_DEVICE_IFACE),
        )
        .await
        {
            Ok(Ok(p)) => p,
            _ => continue,
        };
        let dev_type: u32 = dev.get_property("DeviceType").await.unwrap_or(0);
        if dev_type != NM_DEVICE_TYPE_WIFI {
            continue;
        }
        let iface_name: String = dev
            .get_property("Interface")
            .await
            .unwrap_or_else(|_| "wlan0".into());
        let hw_address: String = dev.get_property("HwAddress").await.unwrap_or_default();
        let active_path: Option<OwnedObjectPath> = dev
            .get_property::<OwnedObjectPath>("ActiveConnection")
            .await
            .ok()
            .filter(|p| p.as_str() != "/");

        let mut active_uuid = None;
        let mut active_name = None;
        if let Some(ref ap) = active_path {
            if let Ok(Ok(ac)) = tokio::time::timeout(
                DBUS_TIMEOUT,
                zbus::Proxy::new(conn, NM_DEST, ap.as_str(), NM_ACTIVE_IFACE),
            )
            .await
            {
                active_uuid = ac.get_property::<String>("Uuid").await.ok();
                active_name = ac.get_property::<String>("Id").await.ok();
            }
        }
        return Ok(WifiDeviceInfo {
            device_path: dev_path,
            iface_name,
            hw_address,
            active_conn_path: active_path,
            active_conn_uuid: active_uuid,
            active_conn_name: active_name,
        });
    }

    Err(NearbyError::Unavailable(
        "no NetworkManager Wi-Fi station device found".into(),
    ))
}

/// Captures the current NetworkManager Wi-Fi baseline without mutating any state.
pub async fn capture_network_baseline(conn: &Connection) -> Result<NetworkBaseline> {
    let wifi = find_primary_wifi_device(conn).await?;
    Ok(NetworkBaseline {
        wifi_interface: Some(wifi.iface_name),
        active_connection_uuid: wifi.active_conn_uuid,
        active_connection_path: wifi.active_conn_path.map(|p| p.to_string()),
        active_connection_name: wifi.active_conn_name,
        // Honest default until real concurrent STA+P2P activation is verified on this adapter.
        supports_concurrent_p2p: false,
        had_default_route: true,
        captured_at: Utc::now().to_rfc3339(),
    })
}

/// Live handle to an active ephemeral NetworkManager Wi-Fi P2P client connection (receiver joins phone GO).
pub struct ActiveP2pClientSession {
    connection: Connection,
    journal_store: JournalStore,
    journal: NetworkTransactionJournal,
    wifi_device_path: OwnedObjectPath,
    active_path: OwnedObjectPath,
    /// Phone Group Owner IPv4 address (DHCP gateway on the P2P subnet, typically `192.168.49.1`).
    pub peer_go_ip: Ipv4Addr,
    /// Local IPv4 address assigned on the P2P link.
    pub local_ip: Ipv4Addr,
    cleaned_up: bool,
}

impl ActiveP2pClientSession {
    /// Deactivates and deletes the ephemeral NM connection, restores the baseline Wi-Fi connection
    /// if it was disconnected, and updates `JournalStore`.
    pub async fn teardown(&mut self) -> Result<()> {
        if self.cleaned_up {
            return Ok(());
        }
        teardown_and_restore(
            &self.connection,
            &self.journal_store,
            &mut self.journal,
            &self.wifi_device_path,
            Some(&self.active_path),
        )
        .await?;
        self.cleaned_up = true;
        Ok(())
    }
}

/// Live handle to an active ephemeral Linux-hosted Wi-Fi AP/P2P GO (sender hosts phone receiver).
pub struct ActiveP2pGoSession {
    connection: Connection,
    journal_store: JournalStore,
    journal: NetworkTransactionJournal,
    wifi_device_path: OwnedObjectPath,
    active_path: OwnedObjectPath,
    /// Ephemeral SSID broadcast by this host.
    pub ssid: String,
    /// Ephemeral WPA2 passphrase (zeroized on drop; never logged!).
    pub psk: String,
    /// Local Wi-Fi interface MAC address for `CHAR_P2P`.
    pub local_mac: String,
    /// Local IPv4 address to bind the single-session TLS server (never `0.0.0.0`).
    pub bind_ip: Ipv4Addr,
    cleaned_up: bool,
}

impl Drop for ActiveP2pGoSession {
    fn drop(&mut self) {
        self.psk.zeroize();
        self.ssid.zeroize();
    }
}

impl ActiveP2pGoSession {
    /// Tears down the ephemeral AP/GO connection and restores baseline connectivity.
    pub async fn teardown(&mut self) -> Result<()> {
        if self.cleaned_up {
            return Ok(());
        }
        self.psk.zeroize();
        teardown_and_restore(
            &self.connection,
            &self.journal_store,
            &mut self.journal,
            &self.wifi_device_path,
            Some(&self.active_path),
        )
        .await?;
        self.cleaned_up = true;
        Ok(())
    }
}

/// Per-transfer controls for creating and activating a temporary network connection.
pub struct NetworkSessionOptions<'a> {
    /// Persistent journal used to recover the exact session connection.
    pub journal_store: JournalStore,
    /// Unique identifier for the transfer.
    pub session_id: &'a str,
    /// Whether configuration permits a temporary Wi-Fi disconnect.
    pub config_allows_disconnect: bool,
    /// Whether the user approved a disconnect for this transfer.
    pub session_user_consent: bool,
    /// Maximum time to wait for the temporary connection to get IPv4.
    pub activation_timeout: Duration,
    /// Cancellation signal for this transfer.
    pub cancel: &'a CancellationToken,
}

/// Joins a phone's temporary Wi-Fi Direct Group Owner through NetworkManager.
pub async fn join_p2p_go_session(
    opts: NetworkSessionOptions<'_>,
    ssid: &str,
    psk: &str,
) -> Result<ActiveP2pClientSession> {
    if ssid.is_empty() || ssid.len() > 32 || psk.len() < 8 || psk.len() > 63 {
        return Err(NearbyError::Protocol(
            "invalid P2P SSID or WPA2 PSK length".into(),
        ));
    }
    let live = start_network_session(&opts, "rx", |id, uuid, iface| {
        build_sta_connection_dict(id, uuid, iface, ssid, psk)
    })
    .await?;
    let peer_go_ip = live.gateway.unwrap_or_else(|| {
        let [a, b, c, _] = live.ip.octets();
        Ipv4Addr::new(a, b, c, 1)
    });
    Ok(ActiveP2pClientSession {
        connection: live.connection,
        journal_store: opts.journal_store,
        journal: live.journal,
        wifi_device_path: live.wifi.device_path,
        active_path: live.active_path,
        peer_go_ip,
        local_ip: live.ip,
        cleaned_up: false,
    })
}

/// Creates a temporary Linux-hosted WPA2 AP through NetworkManager.
pub async fn create_p2p_go_session(opts: NetworkSessionOptions<'_>) -> Result<ActiveP2pGoSession> {
    create_p2p_go_session_with_band(opts, HotspotBand::default()).await
}

/// Creates a temporary WPA2 hotspot on the requested band through NetworkManager.
pub async fn create_p2p_go_session_with_band(
    opts: NetworkSessionOptions<'_>,
    band: HotspotBand,
) -> Result<ActiveP2pGoSession> {
    let ssid = generate_ephemeral_ssid()?;
    let mut psk = Zeroizing::new(generate_ephemeral_psk()?);
    let live = start_network_session(&opts, "tx", |id, uuid, iface| {
        build_ap_connection_dict(id, uuid, iface, &ssid, &psk, band)
    })
    .await?;
    Ok(ActiveP2pGoSession {
        connection: live.connection,
        journal_store: opts.journal_store,
        journal: live.journal,
        wifi_device_path: live.wifi.device_path,
        active_path: live.active_path,
        ssid,
        psk: std::mem::take(&mut *psk),
        local_mac: live.wifi.hw_address,
        bind_ip: live.ip,
        cleaned_up: false,
    })
}

struct ActiveNetwork {
    connection: Connection,
    journal: NetworkTransactionJournal,
    wifi: WifiDeviceInfo,
    active_path: OwnedObjectPath,
    ip: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
}

async fn start_network_session(
    opts: &NetworkSessionOptions<'_>,
    direction: &str,
    settings: impl FnOnce(&str, &str, &str) -> Result<NmSettingsMap>,
) -> Result<ActiveNetwork> {
    let mut cancel = opts.cancel.clone();
    let (connection, wifi) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(NearbyError::Cancelled),
        result = async {
            let conn = tokio::time::timeout(DBUS_TIMEOUT, Connection::system())
                .await
                .map_err(|_| NearbyError::Timeout("system D-Bus timed out".into()))?
                .map_err(|e| NearbyError::Network(format!("system D-Bus unavailable: {e}")))?;
            let wifi = tokio::time::timeout(DBUS_TIMEOUT, find_primary_wifi_device(&conn))
                .await
                .map_err(|_| NearbyError::Timeout("Wi-Fi device lookup timed out".into()))??;
            Ok::<_, NearbyError>((conn, wifi))
        } => result?,
    };
    let baseline = NetworkBaseline {
        wifi_interface: Some(wifi.iface_name.clone()),
        active_connection_uuid: wifi.active_conn_uuid.clone(),
        active_connection_path: wifi.active_conn_path.as_ref().map(|p| p.to_string()),
        active_connection_name: wifi.active_conn_name.clone(),
        supports_concurrent_p2p: false,
        had_default_route: true,
        captured_at: Utc::now().to_rfc3339(),
    };
    let uuid = generate_uuid_v4()?;
    let conn_id = format!("ltk-mta-{direction}-{}", &uuid[..8]);
    let settings_map = settings(&conn_id, &uuid, &wifi.iface_name)?;
    let store = &opts.journal_store;
    let mut journal = store.begin(
        opts.session_id,
        baseline,
        opts.config_allows_disconnect,
        opts.session_user_consent,
    )?;
    // Record the exact UUID before sending AddConnectionUnsaved. A timed-out call can
    // still have created the connection.
    store.record_owned(
        &mut journal,
        OwnedResource {
            kind: "nm_connection".into(),
            uuid: Some(uuid),
            dbus_path: None,
        },
    )?;

    let mut active_path = None;
    let result = async {
        if cancel.is_cancelled() {
            return Err(NearbyError::Cancelled);
        }
        let settings_path = add_unsaved_connection(&connection, settings_map).await?;
        if let Some(resource) = journal.owned_resources.last_mut() {
            resource.dbus_path = Some(settings_path.to_string());
        }
        store.save(&journal)?;
        if cancel.is_cancelled() {
            return Err(NearbyError::Cancelled);
        }
        // Let the bounded activation call return so rollback can deactivate the exact
        // active object. Waiting for its IP address is read-only and interruptible.
        let path = activate_connection(&connection, &settings_path, &wifi.device_path).await?;
        active_path = Some(path.clone());
        let (ip, gateway) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(NearbyError::Cancelled),
            result = wait_for_ip4(&connection, &path, opts.activation_timeout) => result?,
        };
        journal.state = TxState::Activated;
        journal.updated_at = Utc::now().to_rfc3339();
        store.save(&journal)?;
        Ok((path, ip, gateway))
    }
    .await;
    match result {
        Ok((active_path, ip, gateway)) => Ok(ActiveNetwork {
            connection,
            journal,
            wifi,
            active_path,
            ip,
            gateway,
        }),
        Err(err) => {
            match teardown_and_restore(
                &connection,
                store,
                &mut journal,
                &wifi.device_path,
                active_path.as_ref(),
            )
            .await
            {
                Ok(()) => Err(err),
                Err(cleanup) => Err(NearbyError::Network(format!(
                    "{err}; {cleanup}; run `ltk-daemon nearby recover`"
                ))),
            }
        }
    }
}

type NmSettingsMap = HashMap<String, HashMap<String, OwnedValue>>;

fn to_owned_val<T: Into<Value<'static>>>(v: T) -> Result<OwnedValue> {
    v.into()
        .try_to_owned()
        .map_err(|e| NearbyError::Network(format!("D-Bus variant encode failed: {e}")))
}

fn build_sta_connection_dict(
    conn_id: &str,
    uuid: &str,
    iface: &str,
    ssid: &str,
    psk: &str,
) -> Result<NmSettingsMap> {
    let mut root: NmSettingsMap = HashMap::new();

    let mut conn = HashMap::new();
    conn.insert("id".into(), to_owned_val(conn_id.to_string())?);
    conn.insert("uuid".into(), to_owned_val(uuid.to_string())?);
    conn.insert("type".into(), to_owned_val("802-11-wireless".to_string())?);
    conn.insert("interface-name".into(), to_owned_val(iface.to_string())?);
    conn.insert("autoconnect".into(), to_owned_val(false)?);
    root.insert("connection".into(), conn);

    let mut wifi = HashMap::new();
    wifi.insert("ssid".into(), to_owned_val(ssid.as_bytes().to_vec())?);
    wifi.insert("mode".into(), to_owned_val("infrastructure".to_string())?);
    root.insert("802-11-wireless".into(), wifi);

    let mut sec = HashMap::new();
    sec.insert("key-mgmt".into(), to_owned_val("wpa-psk".to_string())?);
    sec.insert("psk".into(), to_owned_val(psk.to_string())?);
    root.insert("802-11-wireless-security".into(), sec);

    let mut ipv4 = HashMap::new();
    ipv4.insert("method".into(), to_owned_val("auto".to_string())?);
    ipv4.insert("never-default".into(), to_owned_val(true)?);
    root.insert("ipv4".into(), ipv4);

    let mut ipv6 = HashMap::new();
    ipv6.insert("method".into(), to_owned_val("ignore".to_string())?);
    root.insert("ipv6".into(), ipv6);

    Ok(root)
}

fn build_ap_connection_dict(
    conn_id: &str,
    uuid: &str,
    iface: &str,
    ssid: &str,
    psk: &str,
    band: HotspotBand,
) -> Result<NmSettingsMap> {
    let mut root: NmSettingsMap = HashMap::new();

    let mut conn = HashMap::new();
    conn.insert("id".into(), to_owned_val(conn_id.to_string())?);
    conn.insert("uuid".into(), to_owned_val(uuid.to_string())?);
    conn.insert("type".into(), to_owned_val("802-11-wireless".to_string())?);
    conn.insert("interface-name".into(), to_owned_val(iface.to_string())?);
    conn.insert("autoconnect".into(), to_owned_val(false)?);
    root.insert("connection".into(), conn);

    let mut wifi = HashMap::new();
    wifi.insert("ssid".into(), to_owned_val(ssid.as_bytes().to_vec())?);
    wifi.insert("mode".into(), to_owned_val("ap".to_string())?);
    let (nm_band, channel, _) = band.settings();
    wifi.insert("band".into(), to_owned_val(nm_band.to_string())?);
    wifi.insert("channel".into(), to_owned_val(channel)?);
    root.insert("802-11-wireless".into(), wifi);

    let mut sec = HashMap::new();
    sec.insert("key-mgmt".into(), to_owned_val("wpa-psk".to_string())?);
    sec.insert("psk".into(), to_owned_val(psk.to_string())?);
    sec.insert("proto".into(), to_owned_val(vec!["rsn".to_string()])?);
    sec.insert("pairwise".into(), to_owned_val(vec!["ccmp".to_string()])?);
    sec.insert("group".into(), to_owned_val(vec!["ccmp".to_string()])?);
    root.insert("802-11-wireless-security".into(), sec);

    let mut ipv4 = HashMap::new();
    ipv4.insert("method".into(), to_owned_val("shared".to_string())?);
    ipv4.insert("never-default".into(), to_owned_val(true)?);
    root.insert("ipv4".into(), ipv4);

    let mut ipv6 = HashMap::new();
    ipv6.insert("method".into(), to_owned_val("ignore".to_string())?);
    root.insert("ipv6".into(), ipv6);

    Ok(root)
}

async fn add_unsaved_connection(
    conn: &Connection,
    settings_map: NmSettingsMap,
) -> Result<OwnedObjectPath> {
    let settings = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(conn, NM_DEST, NM_SETTINGS_PATH, NM_SETTINGS_IFACE),
    )
    .await
    .map_err(|_| NearbyError::Timeout("NM Settings proxy timed out".into()))?
    .map_err(|e| NearbyError::Network(format!("NM Settings unavailable: {e}")))?;

    tokio::time::timeout(
        DBUS_TIMEOUT,
        settings.call::<_, _, OwnedObjectPath>("AddConnectionUnsaved", &(settings_map,)),
    )
    .await
    .map_err(|_| NearbyError::Timeout("AddConnectionUnsaved timed out".into()))?
    .map_err(|e| NearbyError::Network(format!("AddConnectionUnsaved failed: {e}")))
}

async fn activate_connection(
    conn: &Connection,
    settings_path: &OwnedObjectPath,
    device_path: &OwnedObjectPath,
) -> Result<OwnedObjectPath> {
    let nm = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(conn, NM_DEST, NM_PATH, NM_IFACE),
    )
    .await
    .map_err(|_| NearbyError::Timeout("NM proxy timed out".into()))?
    .map_err(|e| NearbyError::Network(format!("NM unavailable: {e}")))?;

    let specific = ObjectPath::try_from("/")
        .map_err(|e| NearbyError::Network(format!("invalid object path: {e}")))?;
    tokio::time::timeout(
        DBUS_TIMEOUT,
        nm.call::<_, _, OwnedObjectPath>(
            "ActivateConnection",
            &(settings_path.as_ref(), device_path.as_ref(), specific),
        ),
    )
    .await
    .map_err(|_| NearbyError::Timeout("ActivateConnection timed out".into()))?
    .map_err(|e| NearbyError::Network(format!("ActivateConnection failed: {e}")))
}

async fn wait_for_ip4(
    conn: &Connection,
    active_path: &OwnedObjectPath,
    timeout: Duration,
) -> Result<(Ipv4Addr, Option<Ipv4Addr>)> {
    tokio::time::timeout(timeout, async {
        loop {
            if let Ok(Ok(ac)) = tokio::time::timeout(
                DBUS_TIMEOUT,
                zbus::Proxy::new(conn, NM_DEST, active_path.as_str(), NM_ACTIVE_IFACE),
            )
            .await
            {
                let state: u32 = ac.get_property("State").await.unwrap_or(0);
                if state == NM_ACTIVE_STATE_ACTIVATED {
                    if let Ok(ip4_path) = ac.get_property::<OwnedObjectPath>("Ip4Config").await {
                        if ip4_path.as_str() != "/" {
                            if let Some(pair) = read_ip4_config(conn, &ip4_path).await {
                                return Ok(pair);
                            }
                        }
                    }
                } else if state >= 3 {
                    return Err(NearbyError::Network(format!(
                        "P2P Wi-Fi connection entered terminal NM state {state}"
                    )));
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .map_err(|_| NearbyError::Timeout("timed out waiting for Wi-Fi P2P IPv4 assignment".into()))?
}

async fn read_ip4_config(
    conn: &Connection,
    ip4_path: &OwnedObjectPath,
) -> Option<(Ipv4Addr, Option<Ipv4Addr>)> {
    let ip4 = tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(conn, NM_DEST, ip4_path.as_str(), NM_IP4_IFACE),
    )
    .await
    .ok()?
    .ok()?;
    let addr_data: Vec<HashMap<String, OwnedValue>> = ip4.get_property("AddressData").await.ok()?;
    let local_ip = addr_data.iter().find_map(|entry| {
        entry
            .get("address")
            .and_then(|v| v.downcast_ref::<String>().ok())
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
    })?;
    let gateway = ip4
        .get_property::<String>("Gateway")
        .await
        .ok()
        .and_then(|s| s.parse::<Ipv4Addr>().ok());
    Some((local_ip, gateway))
}

async fn teardown_and_restore(
    conn: &Connection,
    journal_store: &JournalStore,
    journal: &mut NetworkTransactionJournal,
    wifi_device_path: &OwnedObjectPath,
    active_path: Option<&OwnedObjectPath>,
) -> Result<()> {
    journal.state = TxState::Restoring;
    journal.updated_at = Utc::now().to_rfc3339();
    // A transient journal write error must not skip network cleanup.
    let _ = journal_store.save(journal);

    if let Some(ap) = active_path {
        let _ = tokio::time::timeout(DBUS_TIMEOUT, async {
            let nm = zbus::Proxy::new(conn, NM_DEST, NM_PATH, NM_IFACE).await?;
            nm.call::<_, _, ()>("DeactivateConnection", &(ap.as_ref(),))
                .await
        })
        .await;
    }
    let mut errors = Vec::new();
    for resource in &journal.owned_resources {
        if let Err(err) = delete_session_connection(conn, resource).await {
            errors.push(err.to_string());
        }
    }

    if let Some(ref uuid) = journal.baseline.active_connection_uuid {
        if !restore_baseline_uuid(conn, uuid, wifi_device_path).await {
            errors
                .push("baseline Wi-Fi connection did not return to ACTIVATED automatically".into());
        }
    }

    journal.updated_at = Utc::now().to_rfc3339();
    if errors.is_empty() {
        journal.state = TxState::Restored;
        journal.owned_resources.clear();
        journal.note = Some("session P2P connection deleted and baseline restored".into());
        journal_store.save(journal)?;
        Ok(())
    } else {
        journal.state = TxState::NeedsManualRecovery;
        let detail = errors.join("; ");
        journal.note = Some(detail.clone());
        journal_store.save(journal)?;
        Err(NearbyError::Network(detail))
    }
}

async fn delete_session_connection(conn: &Connection, resource: &OwnedResource) -> Result<()> {
    let uuid = resource
        .uuid
        .as_deref()
        .ok_or_else(|| NearbyError::Network("session connection has no recorded UUID".into()))?;
    let result = tokio::time::timeout(DBUS_TIMEOUT, async {
        let settings = zbus::Proxy::new(conn, NM_DEST, NM_SETTINGS_PATH, NM_SETTINGS_IFACE).await?;
        let path: OwnedObjectPath = settings.call("GetConnectionByUuid", &(uuid,)).await?;
        let sc = zbus::Proxy::new(conn, NM_DEST, path.as_str(), NM_CONN_IFACE).await?;
        sc.call::<_, _, ()>("Delete", &()).await
    })
    .await;
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(zbus::Error::MethodError(name, _, _)))
            if matches!(
                name.as_str(),
                "org.freedesktop.NetworkManager.Settings.InvalidConnection"
                    | "org.freedesktop.NetworkManager.Settings.Connection.UnknownConnection"
            ) =>
        {
            Ok(())
        }
        Ok(Err(_)) => Err(NearbyError::Network(
            "could not delete the session's NetworkManager connection".into(),
        )),
        Err(_) => Err(NearbyError::Timeout(
            "deleting the session's NetworkManager connection timed out".into(),
        )),
    }
}

async fn restore_baseline_uuid(
    conn: &Connection,
    uuid: &str,
    wifi_device_path: &OwnedObjectPath,
) -> bool {
    let already_active = tokio::time::timeout(DBUS_TIMEOUT, async {
        let device =
            zbus::Proxy::new(conn, NM_DEST, wifi_device_path.as_str(), NM_DEVICE_IFACE).await?;
        let path: OwnedObjectPath = device.get_property("ActiveConnection").await?;
        let active = zbus::Proxy::new(conn, NM_DEST, path.as_str(), NM_ACTIVE_IFACE).await?;
        let current: String = active.get_property("Uuid").await?;
        let state: u32 = active.get_property("State").await?;
        Ok::<_, zbus::Error>(current == uuid && state == NM_ACTIVE_STATE_ACTIVATED)
    })
    .await;
    if matches!(already_active, Ok(Ok(true))) {
        return true;
    }
    let settings = match tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(conn, NM_DEST, NM_SETTINGS_PATH, NM_SETTINGS_IFACE),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => return false,
    };
    let conn_path: OwnedObjectPath =
        match tokio::time::timeout(DBUS_TIMEOUT, settings.call("GetConnectionByUuid", &(uuid,)))
            .await
        {
            Ok(Ok(p)) => p,
            _ => return false,
        };
    let Ok(active_path) = activate_connection(conn, &conn_path, wifi_device_path).await else {
        return false;
    };
    wait_for_ip4(conn, &active_path, Duration::from_secs(15))
        .await
        .is_ok()
}

/// Helper adapter allowing `JournalStore::rollback_idempotent` to operate synchronously when needed.
pub struct DryRunBaselineChecker;

impl NetworkRollbackExecutor for DryRunBaselineChecker {
    fn remove_owned(&mut self, _resource: &OwnedResource) -> Result<()> {
        Ok(())
    }

    fn verify_baseline(&mut self, _baseline: &NetworkBaseline) -> Result<bool> {
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_uuid_ssid_and_psk() -> Result<()> {
        let uuid = generate_uuid_v4()?;
        assert_eq!(uuid.len(), 36);
        let ssid = generate_ephemeral_ssid()?;
        assert!(ssid.starts_with("DIRECT-lt-"));
        assert_eq!(ssid.len(), 16);
        let psk = generate_ephemeral_psk()?;
        assert_eq!(psk.len(), 12);
        assert!(psk.chars().all(|c| c.is_ascii_alphanumeric()));

        let sta = build_sta_connection_dict("id", &uuid, "wlp0s20f3", &ssid, &psk)?;
        assert!(sta.contains_key("802-11-wireless-security"));
        assert!(sta.contains_key("ipv4"));

        for (band, nm_band, channel, frequency) in [
            (HotspotBand::default(), "bg", 6, 2437),
            (HotspotBand::Ghz5, "a", 36, 5180),
        ] {
            let ap = build_ap_connection_dict("id", &uuid, "wlp0s20f3", &ssid, &psk, band)?;
            let wifi = &ap["802-11-wireless"];
            assert_eq!(wifi["band"].downcast_ref::<&str>().ok(), Some(nm_band));
            assert_eq!(wifi["channel"].downcast_ref::<u32>().ok(), Some(channel));
            assert_eq!(band.frequency_mhz(), frequency);
        }
        Ok(())
    }
}
