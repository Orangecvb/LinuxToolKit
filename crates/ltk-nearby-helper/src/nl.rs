//! Minimal pure-Rust, zero-`unsafe` `nl80211` and `/proc/net/route` helpers for `ltk-nearby-helper`.
//!
//! Avoids spawning `iw` at runtime and gives the helper exact kernel-reported radio frequency,
//! channel width, virtual P2P-client interface creation/deletion, and subnet collision detection.

use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{
    bind, recv, send, socket_with, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType,
};
use std::fs;
use std::net::Ipv4Addr;
use std::sync::{Mutex, OnceLock};

const NLMSG_HDR_LEN: usize = 16;
const GENL_HDR_LEN: usize = 4;
const NLA_HDR_LEN: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3fff;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const GENL_ID_CTRL: u16 = 0x10;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP: u16 = 0x300;

const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const NL80211_CMD_GET_INTERFACE: u8 = 5;
const NL80211_CMD_NEW_INTERFACE: u8 = 7;
const NL80211_CMD_DEL_INTERFACE: u8 = 8;
const NL80211_CMD_SET_KEY: u8 = 10;
const NL80211_CMD_NEW_KEY: u8 = 11;
const NL80211_CMD_SET_STATION: u8 = 18;
const NL80211_CMD_GET_SCAN: u8 = 32;
const NL80211_CMD_TRIGGER_SCAN: u8 = 33;
const NL80211_CMD_CONNECT: u8 = 46;
const NL80211_CMD_DISCONNECT: u8 = 48;
const NL80211_CMD_CONTROL_PORT_FRAME: u8 = 129;

const NL80211_ATTR_WIPHY: u16 = 1;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFNAME: u16 = 4;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_ATTR_MAC: u16 = 6;
const NL80211_ATTR_KEY_DATA: u16 = 7;
const NL80211_ATTR_KEY_IDX: u16 = 8;
const NL80211_ATTR_KEY_CIPHER: u16 = 9;
const NL80211_ATTR_KEY_SEQ: u16 = 10;
const NL80211_ATTR_KEY_DEFAULT: u16 = 11;
const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
const NL80211_ATTR_IE: u16 = 42;
const NL80211_ATTR_SCAN_FREQUENCIES: u16 = 44;
const NL80211_ATTR_SCAN_SSIDS: u16 = 45;
const NL80211_ATTR_BSS: u16 = 47;
const NL80211_ATTR_FRAME: u16 = 51;
const NL80211_ATTR_SSID: u16 = 52;
const NL80211_ATTR_AUTH_TYPE: u16 = 53;
const NL80211_ATTR_KEY_TYPE: u16 = 55;
const NL80211_ATTR_STA_FLAGS2: u16 = 67;
const NL80211_ATTR_CONTROL_PORT: u16 = 68;
const NL80211_ATTR_PRIVACY: u16 = 70;
const NL80211_ATTR_CIPHER_SUITES_PAIRWISE: u16 = 73;
const NL80211_ATTR_CIPHER_SUITE_GROUP: u16 = 74;
const NL80211_ATTR_WPA_VERSIONS: u16 = 75;
const NL80211_ATTR_AKM_SUITES: u16 = 76;
const NL80211_ATTR_CONTROL_PORT_ETHERTYPE: u16 = 102;
const NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT: u16 = 103;
const NL80211_ATTR_KEY_DEFAULT_TYPES: u16 = 110;
const NL80211_ATTR_CHANNEL_WIDTH: u16 = 159;
const NL80211_ATTR_SOCKET_OWNER: u16 = 204;
const NL80211_ATTR_CONTROL_PORT_OVER_NL80211: u16 = 264;

const NL80211_BSS_BSSID: u16 = 1;
const NL80211_BSS_FREQUENCY: u16 = 2;
const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
const NL80211_BSS_BEACON_IES: u16 = 11;

const NL80211_KEYTYPE_GROUP: u32 = 0;
const NL80211_KEYTYPE_PAIRWISE: u32 = 1;
const NL80211_KEY_DEFAULT_TYPE_UNICAST: u16 = 1;
const NL80211_KEY_DEFAULT_TYPE_MULTICAST: u16 = 2;
const NL80211_STA_FLAG_AUTHORIZED: u32 = 1;
const NL80211_IFTYPE_P2P_CLIENT: u32 = 8;
const NLA_F_NESTED: u16 = 1 << 15;
const ETH_P_PAE: u16 = 0x888e;

/// Parameters for `NL80211_CMD_CONNECT` with WPA2-PSK over nl80211 control port.
pub struct ConnectWpa2Params<'a> {
    pub ifindex: u32,
    pub bssid: &'a [u8; 6],
    pub ssid: &'a [u8],
    pub freq_mhz: u32,
    pub rsn_ie: &'a [u8],
    pub cipher_suite: u32,
    pub akm_suite: u32,
}

/// Discovered AP/GO BSS entry from `NL80211_CMD_GET_SCAN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BssInfo {
    pub bssid: [u8; 6],
    pub frequency_mhz: u32,
}

/// Persistent `nl80211` socket owning a `P2P-client` association and control port.
pub struct Nl80211Ctrl {
    sock: rustix::fd::OwnedFd,
    fam: u16,
    pending_frames: Vec<Vec<u8>>,
}

impl Nl80211Ctrl {
    pub fn open() -> Result<Self, String> {
        let (sock, fam) = open_genl()?;
        Ok(Self {
            sock,
            fam,
            pending_frames: Vec::new(),
        })
    }

    pub fn trigger_scan(
        &mut self,
        ifindex: u32,
        ssid: &[u8],
        freq_mhz: Option<u32>,
    ) -> Result<(), String> {
        let mut attrs = Vec::new();
        push_nla_u32(&mut attrs, NL80211_ATTR_IFINDEX, ifindex);
        let mut ssids = Vec::new();
        push_nla(&mut ssids, 0, ssid);
        push_nla(&mut attrs, NL80211_ATTR_SCAN_SSIDS | NLA_F_NESTED, &ssids);
        if let Some(freq) = freq_mhz {
            let mut freqs = Vec::new();
            push_nla_u32(&mut freqs, 0, freq);
            push_nla(
                &mut attrs,
                NL80211_ATTR_SCAN_FREQUENCIES | NLA_F_NESTED,
                &freqs,
            );
        }
        nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_TRIGGER_SCAN,
            NLM_F_REQUEST | NLM_F_ACK,
            &attrs,
            &mut self.pending_frames,
        )?;
        Ok(())
    }

    pub fn find_bss_by_ssid(
        &mut self,
        ifindex: u32,
        target_ssid: &[u8],
    ) -> Result<Option<BssInfo>, String> {
        let mut attrs = Vec::new();
        push_nla_u32(&mut attrs, NL80211_ATTR_IFINDEX, ifindex);
        let replies = nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_GET_SCAN,
            NLM_F_REQUEST | NLM_F_DUMP,
            &attrs,
            &mut self.pending_frames,
        )?;
        for body in replies {
            for (t, v) in parse_nlas(&body) {
                if t != NL80211_ATTR_BSS {
                    continue;
                }
                let mut bssid: Option<[u8; 6]> = None;
                let mut freq: Option<u32> = None;
                let mut ies_match = false;
                for (bt, bv) in parse_nlas(v) {
                    match bt {
                        NL80211_BSS_BSSID if bv.len() == 6 => {
                            let mut mac = [0u8; 6];
                            mac.copy_from_slice(bv);
                            bssid = Some(mac);
                        }
                        NL80211_BSS_FREQUENCY if bv.len() >= 4 => freq = Some(read_u32(bv)),
                        NL80211_BSS_INFORMATION_ELEMENTS | NL80211_BSS_BEACON_IES
                            if ie_ssid_matches(bv, target_ssid) =>
                        {
                            ies_match = true;
                        }
                        _ => {}
                    }
                }
                if ies_match {
                    if let (Some(bssid), Some(frequency_mhz)) = (bssid, freq) {
                        return Ok(Some(BssInfo {
                            bssid,
                            frequency_mhz,
                        }));
                    }
                }
            }
        }
        Ok(None)
    }

    pub fn connect_wpa2_psk(&mut self, p: &ConnectWpa2Params<'_>) -> Result<(), String> {
        let mut attrs = Vec::new();
        push_nla_u32(&mut attrs, NL80211_ATTR_IFINDEX, p.ifindex);
        push_nla(&mut attrs, NL80211_ATTR_MAC, p.bssid);
        push_nla(&mut attrs, NL80211_ATTR_SSID, p.ssid);
        push_nla_u32(&mut attrs, NL80211_ATTR_WIPHY_FREQ, p.freq_mhz);
        push_nla_u32(&mut attrs, NL80211_ATTR_AUTH_TYPE, 0); // OPEN_SYSTEM
        push_nla(&mut attrs, NL80211_ATTR_PRIVACY, &[]);
        push_nla_u32(&mut attrs, NL80211_ATTR_WPA_VERSIONS, 2); // NL80211_WPA_VERSION_2
        push_nla_u32(
            &mut attrs,
            NL80211_ATTR_CIPHER_SUITES_PAIRWISE,
            p.cipher_suite,
        );
        push_nla_u32(&mut attrs, NL80211_ATTR_CIPHER_SUITE_GROUP, p.cipher_suite);
        push_nla_u32(&mut attrs, NL80211_ATTR_AKM_SUITES, p.akm_suite);
        push_nla(&mut attrs, NL80211_ATTR_IE, p.rsn_ie);
        push_nla(&mut attrs, NL80211_ATTR_CONTROL_PORT, &[]);
        push_nla(
            &mut attrs,
            NL80211_ATTR_CONTROL_PORT_ETHERTYPE,
            &ETH_P_PAE.to_ne_bytes(),
        );
        push_nla(&mut attrs, NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT, &[]);
        push_nla(&mut attrs, NL80211_ATTR_CONTROL_PORT_OVER_NL80211, &[]);
        push_nla(&mut attrs, NL80211_ATTR_SOCKET_OWNER, &[]);
        nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_CONNECT,
            NLM_F_REQUEST | NLM_F_ACK,
            &attrs,
            &mut self.pending_frames,
        )?;
        Ok(())
    }

    pub fn send_control_port_frame(
        &mut self,
        ifindex: u32,
        bssid: &[u8; 6],
        frame: &[u8],
        no_encrypt: bool,
    ) -> Result<(), String> {
        let mut attrs = Vec::new();
        push_nla_u32(&mut attrs, NL80211_ATTR_IFINDEX, ifindex);
        push_nla(&mut attrs, NL80211_ATTR_MAC, bssid);
        push_nla(
            &mut attrs,
            NL80211_ATTR_CONTROL_PORT_ETHERTYPE,
            &ETH_P_PAE.to_ne_bytes(),
        );
        if no_encrypt {
            push_nla(&mut attrs, NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT, &[]);
        }
        push_nla(&mut attrs, NL80211_ATTR_FRAME, frame);
        nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_CONTROL_PORT_FRAME,
            NLM_F_REQUEST | NLM_F_ACK,
            &attrs,
            &mut self.pending_frames,
        )?;
        Ok(())
    }

    pub fn recv_control_port_frame(
        &mut self,
        ifindex: u32,
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>, String> {
        let deadline = std::time::Instant::now() + timeout;
        let _ = rustix::net::sockopt::set_socket_timeout(
            &self.sock,
            rustix::net::sockopt::Timeout::Recv,
            Some(std::time::Duration::from_millis(500)),
        );
        loop {
            if !self.pending_frames.is_empty() {
                let raw = self.pending_frames.remove(0);
                if let Some(frame) = extract_control_port_frame(&raw, ifindex) {
                    return Ok(frame);
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err("timed out waiting for EAPOL-Key frame over nl80211".into());
            }
            let mut buf = [0u8; 4096];
            let n = match recv(&self.sock, &mut buf, RecvFlags::empty()) {
                Ok((n, _)) => n,
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(format!("nl80211 control port recv failed: {e}")),
            };
            let mut offset = 0usize;
            while offset + NLMSG_HDR_LEN <= n {
                let nl_len = read_u32(&buf[offset..offset + 4]) as usize;
                let nl_type = read_u16(&buf[offset + 4..offset + 6]);
                if nl_len < NLMSG_HDR_LEN || offset + nl_len > n {
                    break;
                }
                if nl_type == self.fam && offset + NLMSG_HDR_LEN + GENL_HDR_LEN <= offset + nl_len {
                    let body = &buf[offset + NLMSG_HDR_LEN..offset + nl_len];
                    if body[0] == NL80211_CMD_CONTROL_PORT_FRAME {
                        if let Some(frame) =
                            extract_control_port_frame(&body[GENL_HDR_LEN..], ifindex)
                        {
                            return Ok(frame);
                        }
                    }
                }
                offset += align4(nl_len);
            }
        }
    }

    pub fn install_pairwise_key(
        &mut self,
        ifindex: u32,
        bssid: &[u8; 6],
        tk: &[u8; 16],
        cipher_suite: u32,
    ) -> Result<(), String> {
        let mut attrs = Vec::new();
        push_nla_u32(&mut attrs, NL80211_ATTR_IFINDEX, ifindex);
        push_nla(&mut attrs, NL80211_ATTR_MAC, bssid);
        attrs.extend_from_slice(&nla_bytes(NL80211_ATTR_KEY_IDX, &[0u8]));
        push_nla_u32(&mut attrs, NL80211_ATTR_KEY_TYPE, NL80211_KEYTYPE_PAIRWISE);
        push_nla_u32(&mut attrs, NL80211_ATTR_KEY_CIPHER, cipher_suite);
        push_nla(&mut attrs, NL80211_ATTR_KEY_DATA, tk);
        nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_NEW_KEY,
            NLM_F_REQUEST | NLM_F_ACK,
            &attrs,
            &mut self.pending_frames,
        )?;
        let mut set_attrs = Vec::new();
        push_nla_u32(&mut set_attrs, NL80211_ATTR_IFINDEX, ifindex);
        push_nla(&mut set_attrs, NL80211_ATTR_MAC, bssid);
        set_attrs.extend_from_slice(&nla_bytes(NL80211_ATTR_KEY_IDX, &[0u8]));
        push_nla(&mut set_attrs, NL80211_ATTR_KEY_DEFAULT, &[]);
        let mut types = Vec::new();
        push_nla(&mut types, NL80211_KEY_DEFAULT_TYPE_UNICAST, &[]);
        push_nla(
            &mut set_attrs,
            NL80211_ATTR_KEY_DEFAULT_TYPES | NLA_F_NESTED,
            &types,
        );
        nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_SET_KEY,
            NLM_F_REQUEST | NLM_F_ACK,
            &set_attrs,
            &mut self.pending_frames,
        )?;
        Ok(())
    }

    pub fn install_group_key(
        &mut self,
        ifindex: u32,
        key_idx: u8,
        gtk: &[u8],
        rsc: &[u8; 8],
        cipher_suite: u32,
    ) -> Result<(), String> {
        let mut attrs = Vec::new();
        push_nla_u32(&mut attrs, NL80211_ATTR_IFINDEX, ifindex);
        attrs.extend_from_slice(&nla_bytes(NL80211_ATTR_KEY_IDX, &[key_idx]));
        push_nla_u32(&mut attrs, NL80211_ATTR_KEY_TYPE, NL80211_KEYTYPE_GROUP);
        push_nla_u32(&mut attrs, NL80211_ATTR_KEY_CIPHER, cipher_suite);
        push_nla(&mut attrs, NL80211_ATTR_KEY_DATA, gtk);
        push_nla(&mut attrs, NL80211_ATTR_KEY_SEQ, &rsc[..6]);
        nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_NEW_KEY,
            NLM_F_REQUEST | NLM_F_ACK,
            &attrs,
            &mut self.pending_frames,
        )?;
        let mut set_attrs = Vec::new();
        push_nla_u32(&mut set_attrs, NL80211_ATTR_IFINDEX, ifindex);
        set_attrs.extend_from_slice(&nla_bytes(NL80211_ATTR_KEY_IDX, &[key_idx]));
        push_nla(&mut set_attrs, NL80211_ATTR_KEY_DEFAULT, &[]);
        let mut types = Vec::new();
        push_nla(&mut types, NL80211_KEY_DEFAULT_TYPE_MULTICAST, &[]);
        push_nla(
            &mut set_attrs,
            NL80211_ATTR_KEY_DEFAULT_TYPES | NLA_F_NESTED,
            &types,
        );
        nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_SET_KEY,
            NLM_F_REQUEST | NLM_F_ACK,
            &set_attrs,
            &mut self.pending_frames,
        )?;
        Ok(())
    }

    pub fn set_station_authorized(&mut self, ifindex: u32, bssid: &[u8; 6]) -> Result<(), String> {
        let mut attrs = Vec::new();
        push_nla_u32(&mut attrs, NL80211_ATTR_IFINDEX, ifindex);
        push_nla(&mut attrs, NL80211_ATTR_MAC, bssid);
        let flag_bit = 1u32 << NL80211_STA_FLAG_AUTHORIZED;
        let mut flag_update = [0u8; 8];
        flag_update[0..4].copy_from_slice(&flag_bit.to_ne_bytes());
        flag_update[4..8].copy_from_slice(&flag_bit.to_ne_bytes());
        push_nla(&mut attrs, NL80211_ATTR_STA_FLAGS2, &flag_update);
        nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_SET_STATION,
            NLM_F_REQUEST | NLM_F_ACK,
            &attrs,
            &mut self.pending_frames,
        )?;
        Ok(())
    }

    pub fn disconnect(&mut self, ifindex: u32) -> Result<(), String> {
        let mut attrs = Vec::new();
        push_nla_u32(&mut attrs, NL80211_ATTR_IFINDEX, ifindex);
        let _ = nl_request_buf(
            &self.sock,
            self.fam,
            NL80211_CMD_DISCONNECT,
            NLM_F_REQUEST | NLM_F_ACK,
            &attrs,
            &mut self.pending_frames,
        );
        Ok(())
    }
}

fn ie_ssid_matches(mut ies: &[u8], target: &[u8]) -> bool {
    while ies.len() >= 2 {
        let id = ies[0];
        let len = ies[1] as usize;
        if 2 + len > ies.len() {
            break;
        }
        if id == 0 {
            return &ies[2..2 + len] == target;
        }
        ies = &ies[2 + len..];
    }
    false
}

fn extract_control_port_frame(attrs_bytes: &[u8], expected_ifindex: u32) -> Option<Vec<u8>> {
    let mut if_ok = false;
    let mut frame: Option<Vec<u8>> = None;
    for (t, v) in parse_nlas(attrs_bytes) {
        if t == NL80211_ATTR_IFINDEX && v.len() >= 4 && read_u32(v) == expected_ifindex {
            if_ok = true;
        } else if t == NL80211_ATTR_FRAME {
            frame = Some(v.to_vec());
        }
    }
    if if_ok {
        frame
    } else {
        None
    }
}

fn nla_bytes(nla_type: u16, value: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    push_nla(&mut buf, nla_type, value);
    buf
}

/// Live radio parameters read straight from the kernel for an active wireless interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceRadio {
    pub wiphy: u32,
    pub ifindex: u32,
    pub frequency_mhz: Option<u32>,
    pub width_mhz: Option<u32>,
}

fn open_genl() -> Result<(rustix::fd::OwnedFd, u16), String> {
    let sock = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::GENERIC),
    )
    .map_err(|e| format!("cannot open NETLINK_GENERIC: {e}"))?;
    let _ = rustix::net::sockopt::set_socket_timeout(
        &sock,
        rustix::net::sockopt::Timeout::Recv,
        Some(std::time::Duration::from_secs(3)),
    );
    bind(&sock, &SocketAddrNetlink::new(0, 0)).map_err(|e| format!("netlink bind failed: {e}"))?;
    let mut attrs = Vec::new();
    push_nla(&mut attrs, CTRL_ATTR_FAMILY_NAME, b"nl80211\0");
    let msgs = nl_request(
        &sock,
        GENL_ID_CTRL,
        CTRL_CMD_GETFAMILY,
        NLM_F_REQUEST,
        &attrs,
    )?;
    for payload in msgs {
        for (t, v) in parse_nlas(&payload) {
            if t == CTRL_ATTR_FAMILY_ID && v.len() >= 2 {
                return Ok((sock, u16::from_ne_bytes([v[0], v[1]])));
            }
        }
    }
    Err("nl80211 family not found".into())
}

/// Queries live `(wiphy, ifindex, freq_mhz, width_mhz)` for `ifname` via `nl80211`.
pub fn query_iface_radio(ifname: &str) -> Result<IfaceRadio, String> {
    let (sock, fam) = open_genl()?;
    let msgs = nl_request(
        &sock,
        fam,
        NL80211_CMD_GET_INTERFACE,
        NLM_F_REQUEST | NLM_F_DUMP,
        &[],
    )?;
    for payload in msgs {
        let mut name = None;
        let mut wiphy = 0u32;
        let mut ifindex = 0u32;
        let mut freq = None;
        let mut width = None;
        for (t, v) in parse_nlas(&payload) {
            match t {
                NL80211_ATTR_IFNAME => name = parse_cstr(v),
                NL80211_ATTR_WIPHY if v.len() >= 4 => wiphy = read_u32(v),
                NL80211_ATTR_IFINDEX if v.len() >= 4 => ifindex = read_u32(v),
                NL80211_ATTR_WIPHY_FREQ if v.len() >= 4 => freq = Some(read_u32(v)),
                NL80211_ATTR_CHANNEL_WIDTH if v.len() >= 4 => {
                    width = chan_width_to_mhz(read_u32(v))
                }
                _ => {}
            }
        }
        if name.as_deref() == Some(ifname) {
            return Ok(IfaceRadio {
                wiphy,
                ifindex,
                frequency_mhz: freq,
                width_mhz: width,
            });
        }
    }
    Err(format!("interface {ifname} not found in nl80211"))
}

/// Returns the kernel wiphy index owning a `p2p-dev-*` socket or wireless interface name.
pub fn resolve_wiphy_for_p2p_socket(socket_name: &str) -> Result<u32, String> {
    let (sock, fam) = open_genl()?;
    let msgs = nl_request(
        &sock,
        fam,
        NL80211_CMD_GET_INTERFACE,
        NLM_F_REQUEST | NLM_F_DUMP,
        &[],
    )?;
    // `p2p-dev-wlp0s20` is truncated from `wlp0s20f3` by the 15-byte IFNAMSIZ limit.
    let prefix = socket_name.strip_prefix("p2p-dev-").unwrap_or(socket_name);
    for payload in msgs {
        let mut name = None;
        let mut wiphy = None;
        for (t, v) in parse_nlas(&payload) {
            match t {
                NL80211_ATTR_IFNAME => name = parse_cstr(v),
                NL80211_ATTR_WIPHY if v.len() >= 4 => wiphy = Some(read_u32(v)),
                _ => {}
            }
        }
        if let (Some(w), Some(n)) = (wiphy, name.as_deref()) {
            if n == prefix || n.starts_with(prefix) {
                return Ok(w);
            }
        }
    }
    Err(format!(
        "no wireless PHY matches p2p socket '{socket_name}'"
    ))
}

/// Creates a virtual `NL80211_IFTYPE_P2P_CLIENT` netdev on `wiphy`.
pub fn create_p2p_client_iface(wiphy: u32, ifname: &str) -> Result<(), String> {
    if ifname.is_empty()
        || ifname.len() > 15
        || !ifname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid P2P-client interface name: {ifname}"));
    }
    let (sock, fam) = open_genl()?;
    let mut attrs = Vec::new();
    push_nla_u32(&mut attrs, NL80211_ATTR_WIPHY, wiphy);
    let mut name_bytes = ifname.as_bytes().to_vec();
    name_bytes.push(0);
    push_nla(&mut attrs, NL80211_ATTR_IFNAME, &name_bytes);
    push_nla_u32(&mut attrs, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_P2P_CLIENT);
    nl_request(
        &sock,
        fam,
        NL80211_CMD_NEW_INTERFACE,
        NLM_F_REQUEST | NLM_F_ACK,
        &attrs,
    )?;
    Ok(())
}

/// Deletes an exact kernel wireless interface by `ifindex`.
pub fn delete_iface(ifindex: u32) -> Result<(), String> {
    let (sock, fam) = open_genl()?;
    let mut attrs = Vec::new();
    push_nla_u32(&mut attrs, NL80211_ATTR_IFINDEX, ifindex);
    nl_request(
        &sock,
        fam,
        NL80211_CMD_DEL_INTERFACE,
        NLM_F_REQUEST | NLM_F_ACK,
        &attrs,
    )?;
    Ok(())
}

/// Detects non-default IPv4 routes overlapping `target_net/prefix_len` (excluding `exclude_iface`).
pub fn detect_subnet_collisions(
    target_net: Ipv4Addr,
    prefix_len: u8,
    exclude_iface: Option<&str>,
) -> Vec<String> {
    let Ok(content) = fs::read_to_string("/proc/net/route") else {
        return Vec::new();
    };
    let target_mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    };
    let mut hits = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        if exclude_iface.is_some_and(|ex| ex == iface) {
            continue;
        }
        let Ok(dest_raw) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        let Ok(mask_raw) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };
        if flags & 0x1 == 0 {
            continue;
        }
        let dest = Ipv4Addr::from(dest_raw.to_le_bytes());
        let mask = Ipv4Addr::from(mask_raw.to_le_bytes());
        if dest == Ipv4Addr::UNSPECIFIED && mask == Ipv4Addr::UNSPECIFIED {
            continue;
        }
        let common = u32::from(mask) & target_mask;
        if (u32::from(dest) & common) == (u32::from(target_net) & common) {
            let entry = format!("{iface} ({dest}/{})", mask.to_bits().count_ones());
            if !hits.contains(&entry) {
                hits.push(entry);
            }
        }
    }
    hits
}

/// Reads the default route interface and gateway from `/proc/net/route`.
pub fn default_ipv4_route() -> Option<(String, Ipv4Addr)> {
    let content = fs::read_to_string("/proc/net/route").ok()?;
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 8 {
                return None;
            }
            let dest = Ipv4Addr::from(u32::from_str_radix(cols[1], 16).ok()?.to_le_bytes());
            let gw = Ipv4Addr::from(u32::from_str_radix(cols[2], 16).ok()?.to_le_bytes());
            let flags = u32::from_str_radix(cols[3], 16).ok()?;
            let metric = cols[6].parse::<u32>().ok()?;
            let mask = Ipv4Addr::from(u32::from_str_radix(cols[7], 16).ok()?.to_le_bytes());
            if dest == Ipv4Addr::UNSPECIFIED && mask == Ipv4Addr::UNSPECIFIED && (flags & 0x1) != 0
            {
                Some((metric, cols[0].to_string(), gw))
            } else {
                None
            }
        })
        .min_by_key(|(metric, _, _)| *metric)
        .map(|(_, iface, gw)| (iface, gw))
}

fn chan_width_to_mhz(raw: u32) -> Option<u32> {
    match raw {
        0 | 1 => Some(20),
        2 => Some(40),
        3 => Some(80),
        4 | 5 => Some(160),
        13 => Some(320),
        _ => None,
    }
}

fn nl_request(
    sock: &rustix::fd::OwnedFd,
    nlmsg_type: u16,
    cmd: u8,
    flags: u16,
    attrs: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
    let mut discard = Vec::new();
    nl_request_buf(sock, nlmsg_type, cmd, flags, attrs, &mut discard)
}

fn nl_request_buf(
    sock: &rustix::fd::OwnedFd,
    nlmsg_type: u16,
    cmd: u8,
    flags: u16,
    attrs: &[u8],
    pending_frames: &mut Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>, String> {
    static SEQ: OnceLock<Mutex<u32>> = OnceLock::new();
    let seq = {
        let m = SEQ.get_or_init(|| Mutex::new(1));
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        let cur = *g;
        *g = g.wrapping_add(1).max(1);
        cur
    };
    let total_len = NLMSG_HDR_LEN + GENL_HDR_LEN + attrs.len();
    let mut msg = Vec::with_capacity(total_len);
    msg.extend_from_slice(&(total_len as u32).to_ne_bytes());
    msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.push(cmd);
    msg.push(1);
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(attrs);

    send(sock, &msg, SendFlags::empty()).map_err(|e| format!("netlink send: {e}"))?;
    let is_dump = (flags & NLM_F_DUMP) == NLM_F_DUMP;
    let mut buf = vec![0u8; 65536];
    let mut out = Vec::new();
    loop {
        let (n, _) =
            recv(sock, &mut buf, RecvFlags::empty()).map_err(|e| format!("netlink recv: {e}"))?;
        if n == 0 {
            break;
        }
        let mut offset = 0usize;
        let mut done = false;
        while offset + NLMSG_HDR_LEN <= n {
            let nl_len = read_u32(&buf[offset..offset + 4]) as usize;
            let nl_type = read_u16(&buf[offset + 4..offset + 6]);
            let nl_seq = read_u32(&buf[offset + 8..offset + 12]);
            if nl_len < NLMSG_HDR_LEN || offset + nl_len > n {
                break;
            }
            if nl_seq != seq {
                if nl_type == nlmsg_type && offset + NLMSG_HDR_LEN + GENL_HDR_LEN <= offset + nl_len
                {
                    let body = &buf[offset + NLMSG_HDR_LEN..offset + nl_len];
                    if body[0] == NL80211_CMD_CONTROL_PORT_FRAME {
                        pending_frames.push(body[GENL_HDR_LEN..].to_vec());
                    }
                }
                offset += align4(nl_len);
                continue;
            }
            let body = &buf[offset + NLMSG_HDR_LEN..offset + nl_len];
            if nl_type == NLMSG_DONE {
                done = true;
                break;
            }
            if nl_type == NLMSG_ERROR {
                if body.len() >= 4 {
                    let err_code = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                    if err_code != 0 {
                        return Err(format!("nl80211 errno {err_code}"));
                    }
                }
                done = true;
                break;
            }
            if body.len() >= GENL_HDR_LEN {
                out.push(body[GENL_HDR_LEN..].to_vec());
            }
            offset += align4(nl_len);
        }
        if done || !is_dump {
            break;
        }
    }
    Ok(out)
}

fn parse_nlas(mut bytes: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while bytes.len() >= NLA_HDR_LEN {
        let len = read_u16(&bytes[0..2]) as usize;
        let nla_type = read_u16(&bytes[2..4]) & NLA_TYPE_MASK;
        if len < NLA_HDR_LEN || len > bytes.len() {
            break;
        }
        out.push((nla_type, &bytes[NLA_HDR_LEN..len]));
        let step = align4(len);
        if step > bytes.len() {
            break;
        }
        bytes = &bytes[step..];
    }
    out
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, value: &[u8]) {
    let len = (NLA_HDR_LEN + value.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(value);
    buf.resize(buf.len() + (align4(value.len()) - value.len()), 0);
}

fn push_nla_u32(buf: &mut Vec<u8>, nla_type: u16, value: u32) {
    push_nla(buf, nla_type, &value.to_ne_bytes());
}

fn read_u16(b: &[u8]) -> u16 {
    u16::from_ne_bytes([b[0], b[1]])
}

fn read_u32(b: &[u8]) -> u32 {
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn parse_cstr(bytes: &[u8]) -> Option<String> {
    let trimmed = bytes.split(|&b| b == 0).next().unwrap_or(bytes);
    if trimmed.is_empty() {
        None
    } else {
        std::str::from_utf8(trimmed).ok().map(str::to_string)
    }
}
