//! Restricted `keep-network-client` mode for bidirectional keep-network file reception (C008).
//!
//! Creates a dedicated `NL80211_IFTYPE_P2P_CLIENT` virtual interface on the chosen PHY, attaches
//! it to the *existing* system `wpa_supplicant` via D-Bus (never spawning an unmanaged supplicant
//! and never passing PSK through argv/env/logs/journal), acquires an isolated IPv4 lease via
//! `dhcpcd` with `--nogateway`, `--nohook resolv.conf`, and `--script /bin/true`, and leaves the
//! primary STA connection, default route, and system DNS completely untouched.

use crate::nl;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::BufRead;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::Connection;
use zeroize::Zeroize;

const WPA_DEST: &str = "fi.w1.wpa_supplicant1";
const WPA_ROOT_PATH: &str = "/fi/w1/wpa_supplicant1";
const WPA_ROOT_IFACE: &str = "fi.w1.wpa_supplicant1";
const WPA_IFACE: &str = "fi.w1.wpa_supplicant1.Interface";
const DHCPCD_BIN: &str = "/usr/sbin/dhcpcd";
const IP_BIN: &str = "/usr/sbin/ip";
const MAX_CLIENT_SPEC_BYTES: u64 = 4096;
const ASSOC_TIMEOUT: Duration = Duration::from_secs(18);
const DHCP_TIMEOUT: Duration = Duration::from_secs(15);

/// Stdin handshake passed once from `ltk-daemon` (never argv/env/journal).
#[derive(Deserialize)]
pub struct ClientJoinSpec {
    pub ssid: String,
    pub psk: String,
    #[serde(default)]
    pub peer_freq_mhz: Option<u32>,
}

impl Drop for ClientJoinSpec {
    fn drop(&mut self) {
        self.ssid.zeroize();
        self.psk.zeroize();
    }
}

impl ClientJoinSpec {
    /// Reads and validates one bounded newline-terminated JSON object from stdin,
    /// leaving stdin open so EOF later serves as the teardown signal.
    pub fn read_from_stdin() -> Result<Self, String> {
        let stdin = std::io::stdin();
        let mut line = zeroize::Zeroizing::new(Vec::new());
        let mut limited = std::io::Read::take(stdin.lock(), MAX_CLIENT_SPEC_BYTES + 1);
        let read = limited
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("cannot read client join spec: {e}"))?;
        if read == 0 || line.len() as u64 > MAX_CLIENT_SPEC_BYTES {
            return Err("client join spec missing or too large".into());
        }
        let spec: Self = serde_json::from_slice(line.trim_ascii())
            .map_err(|_| "invalid client join spec JSON".to_string())?;
        if spec.ssid.is_empty()
            || spec.ssid.len() > 32
            || spec.ssid.bytes().any(|b| b < 0x20 || b == 0x7f)
            || !(8..=63).contains(&spec.psk.len())
            || spec.psk.bytes().any(|b| b < 0x20 || b == 0x7f)
            || spec
                .peer_freq_mhz
                .is_some_and(|f| !crate::is_allowed_p2p_freq(f))
        {
            return Err("invalid client SSID, PSK, or peer frequency".into());
        }
        Ok(spec)
    }
}

/// Active virtual P2P-client handle holding ownership proofs for exact teardown.
pub struct P2pClientHandle {
    conn: Connection,
    pub ifname: String,
    pub ifindex: u32,
    wpa_iface_path: Option<OwnedObjectPath>,
    wpa_network_path: Option<OwnedObjectPath>,
    pub local_ip: Ipv4Addr,
    pub peer_go_ip: Ipv4Addr,
    pub frequency_mhz: Option<u32>,
    pub width_mhz: Option<u32>,
    pub host_route_added: bool,
    pub subnet_collisions: Vec<String>,
    cleaned: bool,
}

fn to_owned<T: Into<Value<'static>>>(v: T) -> Result<OwnedValue, String> {
    v.into()
        .try_to_owned()
        .map_err(|e| format!("D-Bus value encode failed: {e}"))
}

/// Creates a P2P-client interface, associates via system `wpa_supplicant` D-Bus, and obtains an
/// isolated IPv4 lease without touching the primary STA, default route, or system DNS.
pub async fn start_p2p_client(
    wiphy: u32,
    ifname: &str,
    spec: &ClientJoinSpec,
    on_iface_created: impl FnOnce(u32) -> Result<(), String>,
    on_host_route: impl FnOnce(&str) -> Result<(), String>,
) -> Result<P2pClientHandle, String> {
    nl::create_p2p_client_iface(wiphy, ifname)?;
    let ifindex = match std::fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        Some(idx) => idx,
        None => {
            if let Ok(radio) = nl::query_iface_radio(ifname) {
                let _ = nl::delete_iface(radio.ifindex);
            }
            return Err(format!("created {ifname} but could not read its ifindex"));
        }
    };
    if let Err(err) = on_iface_created(ifindex) {
        let _ = nl::delete_iface(ifindex);
        return Err(err);
    }

    let conn = match Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            let _ = nl::delete_iface(ifindex);
            return Err(format!("system D-Bus unavailable: {e}"));
        }
    };

    let mut handle = P2pClientHandle {
        conn: conn.clone(),
        ifname: ifname.to_string(),
        ifindex,
        wpa_iface_path: None,
        wpa_network_path: None,
        local_ip: Ipv4Addr::UNSPECIFIED,
        peer_go_ip: Ipv4Addr::UNSPECIFIED,
        frequency_mhz: None,
        width_mhz: None,
        host_route_added: false,
        subnet_collisions: Vec::new(),
        cleaned: false,
    };

    let result: Result<(), String> = async {
        // Bring link up cleanly before registering with wpa_supplicant.
        let up = Command::new(IP_BIN)
            .args(["link", "set", "dev", ifname, "up"])
            .env_clear()
            .status()
            .map_err(|e| format!("cannot run ip link set up: {e}"))?;
        if !up.success() {
            return Err(format!("failed to bring {ifname} up"));
        }

        let wpa = zbus::Proxy::new(&conn, WPA_DEST, WPA_ROOT_PATH, WPA_ROOT_IFACE)
            .await
            .map_err(|e| format!("wpa_supplicant D-Bus proxy failed: {e}"))?;
        let mut create_args: HashMap<String, OwnedValue> = HashMap::new();
        create_args.insert("Ifname".into(), to_owned(ifname.to_string())?);
        create_args.insert("Driver".into(), to_owned("nl80211".to_string())?);
        let iface_path: OwnedObjectPath = wpa
            .call("CreateInterface", &(create_args,))
            .await
            .map_err(|e| format!("wpa_supplicant CreateInterface failed: {e}"))?;
        handle.wpa_iface_path = Some(iface_path.clone());

        let iface_proxy = zbus::Proxy::new(&conn, WPA_DEST, iface_path.as_str(), WPA_IFACE)
            .await
            .map_err(|e| format!("wpa_supplicant Interface proxy failed: {e}"))?;

        let mut net_args: HashMap<String, OwnedValue> = HashMap::new();
        net_args.insert("ssid".into(), to_owned(spec.ssid.clone())?);
        net_args.insert("psk".into(), to_owned(spec.psk.clone())?);
        net_args.insert("key_mgmt".into(), to_owned("WPA-PSK".to_string())?);
        net_args.insert("proto".into(), to_owned("RSN".to_string())?);
        net_args.insert("scan_ssid".into(), to_owned(1i32)?);
        if let Some(freq) = spec.peer_freq_mhz {
            net_args.insert("freq_list".into(), to_owned(freq.to_string())?);
        }
        let net_path: OwnedObjectPath = iface_proxy
            .call("AddNetwork", &(net_args,))
            .await
            .map_err(|e| format!("wpa_supplicant AddNetwork failed: {e}"))?;
        handle.wpa_network_path = Some(net_path.clone());

        iface_proxy
            .call::<_, _, ()>("SelectNetwork", &(net_path.as_ref(),))
            .await
            .map_err(|e| format!("wpa_supplicant SelectNetwork failed: {e}"))?;

        // Wait for wpa_supplicant State == "completed".
        let deadline = Instant::now() + ASSOC_TIMEOUT;
        loop {
            let state: String = iface_proxy.get_property("State").await.unwrap_or_default();
            if state == "completed" {
                break;
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for P2P-client association on {ifname} (last state: {state})"
                ));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        // Obtain IPv4 lease strictly isolated from default route and DNS.
        let (local_ip, peer_ip) = obtain_isolated_lease(ifname)?;
        handle.local_ip = local_ip;
        handle.peer_go_ip = peer_ip;

        // Detect any overlapping local subnet (e.g. Docker bridge 192.168.48.0/20).
        let [a, b, c, _] = peer_ip.octets();
        let collisions = nl::detect_subnet_collisions(Ipv4Addr::new(a, b, c, 0), 24, Some(ifname));
        if !collisions.is_empty() {
            let host = format!("{peer_ip}/32");
            on_host_route(&host)?;
            let status = Command::new(IP_BIN)
                .args(["route", "replace", &host, "dev", ifname, "scope", "link"])
                .env_clear()
                .status();
            if status.is_ok_and(|s| s.success()) {
                handle.host_route_added = true;
            }
        }
        handle.subnet_collisions = collisions;

        // Query actual kernel-reported operating frequency and channel width.
        if let Ok(radio) = nl::query_iface_radio(ifname) {
            handle.frequency_mhz = radio.frequency_mhz;
            handle.width_mhz = radio.width_mhz;
        }
        Ok(())
    }
    .await;

    if let Err(err) = result {
        // NOTE: caller removes PolicyGuard before calling `remove_wpa_interface` if needed.
        let _ = handle.stop_data_plane().await;
        return Err(err);
    }
    Ok(handle)
}

fn validate_peer_ip_in_subnet(local_ip: Ipv4Addr, candidate: Option<Ipv4Addr>) -> Ipv4Addr {
    let [la, lb, lc, _] = local_ip.octets();
    let fallback = Ipv4Addr::new(la, lb, lc, 1);
    match candidate {
        Some(ip)
            if ip.is_private()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && ip != local_ip
                && ip.octets()[0] == la
                && ip.octets()[1] == lb
                && ip.octets()[2] == lc =>
        {
            ip
        }
        _ => fallback,
    }
}

fn obtain_isolated_lease(ifname: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    let status = Command::new(DHCPCD_BIN)
        .args([
            "-4",
            "-1",
            "-B",
            "-G",
            "-f",
            "/dev/null",
            "-t",
            &DHCP_TIMEOUT.as_secs().to_string(),
            "-C",
            "resolv.conf",
            "-C",
            "hostname",
            "-C",
            "mtu",
            "-C",
            "wpa_supplicant",
            "-O",
            "domain_name_servers",
            "-O",
            "domain_name",
            "-O",
            "domain_search",
            "-O",
            "routers",
            "-O",
            "classless_static_routes",
            "-O",
            "ms_classless_static_routes",
            "-O",
            "static_routes",
            "-c",
            "/bin/true",
            ifname,
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run {DHCPCD_BIN}: {e}"))?;

    if !status.status.success() {
        let err = String::from_utf8_lossy(&status.stderr);
        return Err(format!("dhcpcd failed on {ifname}: {}", err.trim()));
    }

    let dump = Command::new(DHCPCD_BIN)
        .args(["-4", "-U", ifname])
        .env_clear()
        .output()
        .map_err(|e| format!("dhcpcd -U failed: {e}"))?;
    let text = String::from_utf8_lossy(&dump.stdout);
    let mut local_ip = None;
    let mut peer_ip = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("ip_address=") {
            local_ip = v.trim_matches('\'').parse::<Ipv4Addr>().ok();
        } else if let Some(v) = trimmed.strip_prefix("routers=") {
            peer_ip = v
                .trim_matches('\'')
                .split_whitespace()
                .next()
                .and_then(|ip| ip.parse::<Ipv4Addr>().ok());
        } else if peer_ip.is_none() {
            if let Some(v) = trimmed.strip_prefix("dhcp_server_identifier=") {
                peer_ip = v.trim_matches('\'').parse::<Ipv4Addr>().ok();
            }
        }
    }
    let local = local_ip.ok_or_else(|| "dhcpcd did not assign an IPv4 address".to_string())?;
    if !local.is_private() || local.is_loopback() || local.is_unspecified() {
        return Err(format!(
            "dhcpcd assigned non-private IPv4 {local}; refusing"
        ));
    }
    let peer = validate_peer_ip_in_subnet(local, peer_ip);
    Ok((local, peer))
}

impl P2pClientHandle {
    /// Stops DHCP, deletes host route, removes the wpa network, disconnects, and deletes the
    /// virtual netdev (safe even while `PolicyGuard` blocks D-Bus `RemoveInterface`).
    pub async fn stop_data_plane(&mut self) -> Result<(), String> {
        let mut errs = Vec::new();
        if self.host_route_added && self.peer_go_ip != Ipv4Addr::UNSPECIFIED {
            let host = format!("{}/32", self.peer_go_ip);
            match Command::new(IP_BIN)
                .args(["route", "del", &host, "dev", &self.ifname])
                .env_clear()
                .status()
            {
                Ok(st) if st.success() => self.host_route_added = false,
                Ok(st) => errs.push(format!("ip route del {host} exited {st}")),
                Err(e) => errs.push(format!("ip route del {host} failed: {e}")),
            }
        }
        let _ = Command::new(DHCPCD_BIN)
            .args(["-4", "-k", &self.ifname])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Some(ref iface_path) = self.wpa_iface_path {
            if let Ok(iface_proxy) =
                zbus::Proxy::new(&self.conn, WPA_DEST, iface_path.as_str(), WPA_IFACE).await
            {
                if let Some(net_path) = self.wpa_network_path.take() {
                    let _ = iface_proxy
                        .call::<_, _, ()>("RemoveNetwork", &(net_path.as_ref(),))
                        .await;
                }
                let _ = iface_proxy.call::<_, _, ()>("Disconnect", &()).await;
            }
        }
        if std::path::Path::new(&format!("/sys/class/net/{}", self.ifname)).exists() {
            let current_idx =
                std::fs::read_to_string(format!("/sys/class/net/{}/ifindex", self.ifname))
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok());
            if current_idx == Some(self.ifindex) {
                if let Err(err) = nl::delete_iface(self.ifindex) {
                    errs.push(format!("delete iface {} failed: {err}", self.ifname));
                }
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    /// Removes the interface object from `wpa_supplicant` (must run *after* `PolicyGuard::remove`).
    pub async fn remove_wpa_interface(&mut self) -> Result<(), String> {
        let Some(iface_path) = self.wpa_iface_path.take() else {
            return Ok(());
        };
        if let Ok(wpa) = zbus::Proxy::new(&self.conn, WPA_DEST, WPA_ROOT_PATH, WPA_ROOT_IFACE).await
        {
            if let Err(err) = wpa
                .call::<_, _, ()>("RemoveInterface", &(iface_path.as_ref(),))
                .await
            {
                // Ignore if wpa_supplicant already auto-removed it when the netdev was deleted.
                let msg = err.to_string();
                if !msg.contains("InterfaceUnknown") && !msg.contains("unknown") {
                    return Err(format!("wpa_supplicant RemoveInterface failed: {msg}"));
                }
            }
        }
        Ok(())
    }

    /// Full teardown (call *after* `PolicyGuard::remove()`).
    pub async fn stop(&mut self) -> Result<(), String> {
        if self.cleaned {
            return Ok(());
        }
        let r1 = self.stop_data_plane().await;
        let r2 = self.remove_wpa_interface().await;
        self.cleaned = r1.is_ok() && r2.is_ok();
        match (r1, r2) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(a), Ok(())) => Err(a),
            (Ok(()), Err(b)) => Err(b),
            (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_peer_ip_within_leased_subnet() {
        let local = Ipv4Addr::new(192, 168, 49, 12);
        assert_eq!(
            validate_peer_ip_in_subnet(local, Some(Ipv4Addr::new(192, 168, 49, 1))),
            Ipv4Addr::new(192, 168, 49, 1)
        );
        // Reject loopback, cross-subnet, or self IP.
        assert_eq!(
            validate_peer_ip_in_subnet(local, Some(Ipv4Addr::new(127, 0, 0, 1))),
            Ipv4Addr::new(192, 168, 49, 1)
        );
        assert_eq!(
            validate_peer_ip_in_subnet(local, Some(Ipv4Addr::new(172, 30, 64, 1))),
            Ipv4Addr::new(192, 168, 49, 1)
        );
        assert_eq!(
            validate_peer_ip_in_subnet(local, Some(local)),
            Ipv4Addr::new(192, 168, 49, 1)
        );
    }
}
