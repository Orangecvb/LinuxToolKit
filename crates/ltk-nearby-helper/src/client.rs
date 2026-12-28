//! Restricted `keep-network-client` mode for bidirectional keep-network file reception (C008).
//!
//! Creates a dedicated `NL80211_IFTYPE_P2P_CLIENT` virtual interface on the chosen PHY, connects
//! directly to the phone's Wi-Fi Direct GO using pure-Rust `nl80211` (`NL80211_CMD_CONNECT` +
//! `NL80211_ATTR_CONTROL_PORT_OVER_NL80211` + `NL80211_ATTR_SOCKET_OWNER`) and an in-process
//! WPA2-PSK (CCMP-128, HMAC-SHA1) 4-way handshake (`crate::rsna`), obtains an isolated IPv4 lease
//! via `dhcpcd` (`--nogateway`, `--nohook resolv.conf`, `--script /bin/true`), and leaves the
//! primary STA connection, default route, and system DNS completely untouched.
//!
//! Why not system `wpa_supplicant` D-Bus `CreateInterface`? Verified live on Ubuntu 24.04
//! (`wpa_supplicant 2.10` + Intel AX201 `iwlwifi`): `CreateInterface` always switches the target
//! interface to `NL80211_IFTYPE_STATION`, hitting `-EBUSY` on single-STA cards (`#{ managed } <= 1`)
//! even though `NL80211_IFTYPE_P2P_CLIENT` itself comes `UP` cleanly alongside the active STA.

use crate::nl;
use crate::rsna;
use serde::Deserialize;
use std::io::BufRead;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const DHCPCD_BIN: &str = "/usr/sbin/dhcpcd";
const IP_BIN: &str = "/usr/sbin/ip";
const MAX_CLIENT_SPEC_BYTES: u64 = 4096;
const SCAN_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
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
        let mut line = Zeroizing::new(Vec::new());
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

struct ClientJoinOutput {
    ctrl: nl::Nl80211Ctrl,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    collisions: Vec<String>,
    host_route: Option<String>,
}

/// Active virtual P2P-client handle holding ownership proofs for exact teardown.
pub struct P2pClientHandle {
    nl_ctrl: Option<nl::Nl80211Ctrl>,
    pub ifname: String,
    pub ifindex: u32,
    pub local_ip: Ipv4Addr,
    pub peer_go_ip: Ipv4Addr,
    pub frequency_mhz: Option<u32>,
    pub width_mhz: Option<u32>,
    pub host_route_added: bool,
    pub subnet_collisions: Vec<String>,
    cleaned: bool,
}

fn read_iface_mac(ifname: &str) -> Result<[u8; 6], String> {
    let raw = std::fs::read_to_string(format!("/sys/class/net/{ifname}/address"))
        .map_err(|e| format!("cannot read MAC of {ifname}: {e}"))?;
    let mut mac = [0u8; 6];
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC format on {ifname}"));
    }
    for (dst, part) in mac.iter_mut().zip(parts.iter()) {
        *dst =
            u8::from_str_radix(part, 16).map_err(|_| format!("invalid MAC octet on {ifname}"))?;
    }
    Ok(mac)
}

fn scan_for_go(
    ctrl: &mut nl::Nl80211Ctrl,
    ifindex: u32,
    ssid: &[u8],
    peer_freq_mhz: Option<u32>,
) -> Result<nl::BssInfo, String> {
    let deadline = Instant::now() + SCAN_TIMEOUT;
    let mut triggered_full = false;
    loop {
        // Trigger a targeted scan first (single channel when announced), fall back to full scan
        // once if the GO wasn't found yet.
        let scan_freq = if triggered_full { None } else { peer_freq_mhz };
        match ctrl.trigger_scan(ifindex, ssid, scan_freq) {
            Ok(()) => {}
            Err(err) if err.contains("-16") => {
                // -EBUSY: primary radio is transiently scanning; poll existing cache briefly.
            }
            Err(err) => return Err(format!("nl80211 scan trigger failed on {ifindex}: {err}")),
        }
        for _ in 0..6 {
            std::thread::sleep(Duration::from_millis(250));
            if let Some(bss) = ctrl.find_bss_by_ssid(ifindex, ssid)? {
                return Ok(bss);
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        if Instant::now() >= deadline {
            return Err("timed out locating phone Wi-Fi Direct GO in scan results".into());
        }
        if peer_freq_mhz.is_some() && !triggered_full {
            triggered_full = true;
        }
    }
}

fn perform_wpa2_handshake(
    ctrl: &mut nl::Nl80211Ctrl,
    ifindex: u32,
    bssid: &[u8; 6],
    spa: &[u8; 6],
    ssid: &[u8],
    psk: &[u8],
) -> Result<(), String> {
    let pmk = rsna::pbkdf2_pmk(psk, ssid);
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;

    // Receive EAPOL-Key Message 1/4.
    let m1 = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timed out waiting for EAPOL-Key Message 1/4".into());
        }
        let raw = ctrl.recv_control_port_frame(ifindex, remaining)?;
        let Ok(parsed) = rsna::parse_eapol_key(&raw) else {
            continue;
        };
        let is_m1 = (parsed.key_info & rsna::KEY_INFO_PAIRWISE) != 0
            && (parsed.key_info & rsna::KEY_INFO_ACK) != 0
            && (parsed.key_info & rsna::KEY_INFO_MIC) == 0;
        if is_m1 {
            let ver = parsed.key_info & rsna::KEY_INFO_VERSION_MASK;
            if ver != rsna::KEY_INFO_VERSION_HMAC_SHA1_AES {
                return Err(format!(
                    "unsupported EAPOL-Key descriptor version {ver} (expected WPA2 HMAC-SHA1/AES=2)"
                ));
            }
            break parsed;
        }
    };

    let mut snonce = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut snonce[..]).map_err(|e| format!("getrandom SNonce failed: {e}"))?;
    let ptk = rsna::derive_ptk(&pmk, bssid, spa, &m1.nonce, &snonce);
    let mut kck = Zeroizing::new([0u8; 16]);
    let mut kek = Zeroizing::new([0u8; 16]);
    let mut tk = Zeroizing::new([0u8; 16]);
    kck.copy_from_slice(&ptk[0..16]);
    kek.copy_from_slice(&ptk[16..32]);
    tk.copy_from_slice(&ptk[32..48]);

    let m2 = rsna::build_m2_frame(
        m1.protocol_version,
        &m1.replay_counter,
        &snonce,
        &rsna::RSN_IE_WPA2_PSK_CCMP,
        &kck,
    );
    ctrl.send_control_port_frame(ifindex, bssid, &m2, true)?;

    // Receive and verify EAPOL-Key Message 3/4.
    let m3 = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timed out waiting for EAPOL-Key Message 3/4".into());
        }
        let raw = ctrl.recv_control_port_frame(ifindex, remaining)?;
        let Ok(parsed) = rsna::parse_eapol_key(&raw) else {
            continue;
        };
        let is_m3 = (parsed.key_info & rsna::KEY_INFO_PAIRWISE) != 0
            && (parsed.key_info & rsna::KEY_INFO_ACK) != 0
            && (parsed.key_info & rsna::KEY_INFO_MIC) != 0
            && (parsed.key_info & rsna::KEY_INFO_INSTALL) != 0;
        if !is_m3 {
            // Re-send M2 if the GO retried M1 before processing M2.
            let is_m1 = (parsed.key_info & rsna::KEY_INFO_PAIRWISE) != 0
                && (parsed.key_info & rsna::KEY_INFO_ACK) != 0
                && (parsed.key_info & rsna::KEY_INFO_MIC) == 0;
            if is_m1 {
                let _ = ctrl.send_control_port_frame(ifindex, bssid, &m2, true);
            }
            continue;
        }
        rsna::verify_mic_sha1_128(&kck, &raw)?;
        break parsed;
    };

    // Unwrap GTK from M3 encrypted key data.
    let key_data = if (m3.key_info & rsna::KEY_INFO_ENC_KEY_DATA) != 0 {
        rsna::aes_key_unwrap(&kek, &m3.key_data)?
    } else {
        Zeroizing::new(m3.key_data.clone())
    };
    let (gtk_id, gtk) = rsna::extract_gtk_kde(&key_data)?;

    // Send M4/4 before installing the pairwise key (or unencrypted on control port).
    let m4 = rsna::build_m4_frame(m3.protocol_version, &m3.replay_counter, &kck);
    ctrl.send_control_port_frame(ifindex, bssid, &m4, true)?;

    // Install PTK + GTK and mark the peer station authorized in cfg80211.
    ctrl.install_pairwise_key(ifindex, bssid, &tk, rsna::CIPHER_SUITE_CCMP128)?;
    ctrl.install_group_key(ifindex, gtk_id, &gtk, &m3.rsc, rsna::CIPHER_SUITE_CCMP128)?;
    ctrl.set_station_authorized(ifindex, bssid)?;
    Ok(())
}

/// Creates a P2P-client interface, associates via pure-Rust `nl80211` + WPA2-PSK 4-way handshake,
/// and obtains an isolated IPv4 lease without touching the primary STA, default route, or DNS.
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

    let mut handle = P2pClientHandle {
        nl_ctrl: None,
        ifname: ifname.to_string(),
        ifindex,
        local_ip: Ipv4Addr::UNSPECIFIED,
        peer_go_ip: Ipv4Addr::UNSPECIFIED,
        frequency_mhz: None,
        width_mhz: None,
        host_route_added: false,
        subnet_collisions: Vec::new(),
        cleaned: false,
    };

    let ssid_bytes = spec.ssid.as_bytes().to_vec();
    let psk_bytes = Zeroizing::new(spec.psk.as_bytes().to_vec());
    let peer_freq = spec.peer_freq_mhz;
    let ifname_owned = ifname.to_string();

    let connect_res = tokio::task::spawn_blocking(move || -> Result<ClientJoinOutput, String> {
        let up = Command::new(IP_BIN)
            .args(["link", "set", "dev", &ifname_owned, "up"])
            .env_clear()
            .status()
            .map_err(|e| format!("cannot run ip link set up: {e}"))?;
        if !up.success() {
            return Err(format!("failed to bring {ifname_owned} up"));
        }

        let spa = read_iface_mac(&ifname_owned)?;
        let mut ctrl = nl::Nl80211Ctrl::open()?;
        let bss = scan_for_go(&mut ctrl, ifindex, &ssid_bytes, peer_freq)?;
        ctrl.connect_wpa2_psk(&nl::ConnectWpa2Params {
            ifindex,
            bssid: &bss.bssid,
            ssid: &ssid_bytes,
            freq_mhz: bss.frequency_mhz,
            rsn_ie: &rsna::RSN_IE_WPA2_PSK_CCMP,
            cipher_suite: rsna::CIPHER_SUITE_CCMP128,
            akm_suite: rsna::AKM_SUITE_PSK,
        })
        .map_err(|e| format!("nl80211 CONNECT failed on {ifname_owned}: {e}"))?;

        perform_wpa2_handshake(
            &mut ctrl,
            ifindex,
            &bss.bssid,
            &spa,
            &ssid_bytes,
            &psk_bytes,
        )?;

        // Obtain IPv4 lease strictly isolated from default route and DNS.
        let (local_ip, peer_ip) = obtain_isolated_lease(&ifname_owned)?;
        let [a, b, c, _] = peer_ip.octets();
        let collisions =
            nl::detect_subnet_collisions(Ipv4Addr::new(a, b, c, 0), 24, Some(&ifname_owned));
        let host_route = if !collisions.is_empty() {
            Some(format!("{peer_ip}/32"))
        } else {
            None
        };
        Ok(ClientJoinOutput {
            ctrl,
            local_ip,
            peer_ip,
            collisions,
            host_route,
        })
    })
    .await
    .map_err(|e| format!("P2P-client join task panicked: {e}"))?;

    match connect_res {
        Ok(out) => {
            handle.nl_ctrl = Some(out.ctrl);
            handle.local_ip = out.local_ip;
            handle.peer_go_ip = out.peer_ip;
            if let Some(host) = out.host_route {
                if let Err(err) = on_host_route(&host) {
                    let _ = handle.stop().await;
                    return Err(err);
                }
                let status = Command::new(IP_BIN)
                    .args(["route", "replace", &host, "dev", ifname, "scope", "link"])
                    .env_clear()
                    .status();
                if status.is_ok_and(|s| s.success()) {
                    handle.host_route_added = true;
                }
            }
            handle.subnet_collisions = out.collisions;
            if let Ok(radio) = nl::query_iface_radio(ifname) {
                handle.frequency_mhz = radio.frequency_mhz;
                handle.width_mhz = radio.width_mhz;
            }
            Ok(handle)
        }
        Err(err) => {
            let _ = handle.stop().await;
            Err(err)
        }
    }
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
            "-L",
            "-p",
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
        .ok();
    let mut local_ip = None;
    let mut peer_ip = None;
    if let Some(d) = dump {
        let text = String::from_utf8_lossy(&d.stdout);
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
    }
    if local_ip.is_none() {
        // `dhcpcd -1 -B` exits after configuring the interface, so `-U` may return empty.
        // Read the assigned IPv4 address directly from the interface via `ip`.
        let ip_out = Command::new(IP_BIN)
            .args(["-4", "-o", "addr", "show", "dev", ifname])
            .env_clear()
            .output()
            .map_err(|e| format!("failed to inspect IPv4 address on {ifname}: {e}"))?;
        local_ip = parse_ip_addr_ipv4(&String::from_utf8_lossy(&ip_out.stdout));
    }
    let local = local_ip.ok_or_else(|| {
        format!(
            "dhcpcd exited 0 but did not assign an IPv4 address on {ifname} (stderr: {})",
            String::from_utf8_lossy(&status.stderr).trim()
        )
    })?;
    if !local.is_private() || local.is_loopback() || local.is_unspecified() {
        return Err(format!(
            "dhcpcd assigned non-private IPv4 {local}; refusing"
        ));
    }
    let peer = validate_peer_ip_in_subnet(local, peer_ip);
    Ok((local, peer))
}

fn parse_ip_addr_ipv4(output: &str) -> Option<Ipv4Addr> {
    for line in output.lines() {
        let mut iter = line.split_whitespace();
        while let Some(tok) = iter.next() {
            if tok == "inet" {
                if let Some(cidr) = iter.next() {
                    if let Some(ip_str) = cidr.split('/').next() {
                        if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                            return Some(ip);
                        }
                    }
                }
            }
        }
    }
    None
}

impl P2pClientHandle {
    /// Stops DHCP, deletes host route, disconnects via `nl80211`, and deletes the virtual netdev.
    pub async fn stop(&mut self) -> Result<(), String> {
        if self.cleaned {
            return Ok(());
        }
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
        if let Some(mut ctrl) = self.nl_ctrl.take() {
            let _ = ctrl.disconnect(self.ifindex);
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
        self.cleaned = errs.is_empty();
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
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

    #[test]
    fn parses_ip_addr_oneline_output() {
        let sample = "72: ltkp2pc98    inet 192.168.49.142/24 brd 192.168.49.255 scope global ltkp2pc98\\       valid_lft forever preferred_lft forever\n";
        assert_eq!(
            parse_ip_addr_ipv4(sample),
            Some(Ipv4Addr::new(192, 168, 49, 142))
        );
        assert_eq!(parse_ip_addr_ipv4(""), None);
    }
}
