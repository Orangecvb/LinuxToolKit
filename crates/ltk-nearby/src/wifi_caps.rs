//! Pure-Rust, zero-`unsafe`, zero-new-dependency `nl80211` wireless capability & regulatory detector (C008).
//!
//! Queries the Linux kernel directly via Generic Netlink (`AF_NETLINK`, `NETLINK_GENERIC`) using
//! `rustix::net` — no runtime dependency on `iw` or text scraping. Enriches results with read-only
//! `/sys/class/ieee80211` and `/sys/class/net` metadata for driver, PCI ID, and wired uplink detection.
//!
//! Regulatory safety:
//! - Never modifies country codes, bypasses Intel LAR, enables disabled channels, or ignores DFS.
//! - Distinguishes `NO_IR` from `IR_CONCURRENT` (conditional concurrent permission evaluated from
//!   `NL80211_CMD_GET_REG` and per-wiphy self-managed regulatory rules).
//! - Distinguishes `STA + P2P-GO` / `STA + P2P-client` from `STA + AP` interface combinations.

use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{
    bind, recv, send, socket_with, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

// Linux netlink / generic netlink / nl80211 ABI constants (from <linux/nl80211.h>).
const NLMSG_HDR_LEN: usize = 16;
const GENL_HDR_LEN: usize = 4;
const NLA_HDR_LEN: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3fff;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const GENL_ID_CTRL: u16 = 0x10;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x300;

const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const NL80211_CMD_GET_WIPHY: u8 = 1;
const NL80211_CMD_GET_INTERFACE: u8 = 5;
const NL80211_CMD_GET_REG: u8 = 31;

const NL80211_ATTR_WIPHY: u16 = 1;
const NL80211_ATTR_WIPHY_NAME: u16 = 2;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFNAME: u16 = 4;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_ATTR_WIPHY_BANDS: u16 = 22;
const NL80211_ATTR_SUPPORTED_IFTYPES: u16 = 32;
const NL80211_ATTR_REG_ALPHA2: u16 = 33;
const NL80211_ATTR_REG_RULES: u16 = 34;
const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
const NL80211_ATTR_INTERFACE_COMBINATIONS: u16 = 120;
const NL80211_ATTR_CHANNEL_WIDTH: u16 = 159;
const NL80211_ATTR_CENTER_FREQ1: u16 = 160;

const NL80211_BAND_ATTR_FREQS: u16 = 1;
const NL80211_FREQUENCY_ATTR_FREQ: u16 = 1;
const NL80211_FREQUENCY_ATTR_DISABLED: u16 = 2;
const NL80211_FREQUENCY_ATTR_NO_IR: u16 = 3;
const NL80211_FREQUENCY_ATTR_RADAR: u16 = 5;
const NL80211_FREQUENCY_ATTR_MAX_TX_POWER: u16 = 6;
const NL80211_FREQUENCY_ATTR_NO_HT40_MINUS: u16 = 9;
const NL80211_FREQUENCY_ATTR_NO_HT40_PLUS: u16 = 10;
const NL80211_FREQUENCY_ATTR_NO_80MHZ: u16 = 11;
const NL80211_FREQUENCY_ATTR_NO_160MHZ: u16 = 12;
const NL80211_FREQUENCY_ATTR_IR_CONCURRENT: u16 = 15;

const NL80211_ATTR_REG_RULE_FLAGS: u16 = 1;
const NL80211_ATTR_FREQ_RANGE_START: u16 = 2;
const NL80211_ATTR_FREQ_RANGE_END: u16 = 3;
const NL80211_ATTR_FREQ_RANGE_MAX_BW: u16 = 4;

const NL80211_RRF_NO_OUTDOOR: u32 = 1 << 3;
const NL80211_RRF_DFS: u32 = 1 << 4;
const NL80211_RRF_NO_IR: u32 = 1 << 7;
const NL80211_RRF_IR_CONCURRENT: u32 = 1 << 12;
const NL80211_RRF_NO_HT40MINUS: u32 = 1 << 13;
const NL80211_RRF_NO_HT40PLUS: u32 = 1 << 14;
const NL80211_RRF_NO_80MHZ: u32 = 1 << 15;
const NL80211_RRF_NO_160MHZ: u32 = 1 << 16;

const NL80211_IFACE_COMB_LIMITS: u16 = 1;
const NL80211_IFACE_COMB_MAXNUM: u16 = 2;
const NL80211_IFACE_COMB_NUM_CHANNELS: u16 = 4;
const NL80211_IFACE_LIMIT_MAX: u16 = 1;
const NL80211_IFACE_LIMIT_TYPES: u16 = 2;

const NL80211_IFTYPE_STATION: u16 = 2;
const NL80211_IFTYPE_AP: u16 = 3;
const NL80211_IFTYPE_P2P_CLIENT: u16 = 8;
const NL80211_IFTYPE_P2P_GO: u16 = 9;
const NL80211_IFTYPE_P2P_DEVICE: u16 = 10;

/// Non-DFS 2.4 GHz channels 1..=13 (MHz).
pub const ALLOWED_2G_FREQS_MHZ: &[u32] = &[
    2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472,
];

/// Non-DFS 5 GHz UNII-1 (36–48) and UNII-3 (149–165) frequencies (MHz).
pub const ALLOWED_5G_NON_DFS_FREQS_MHZ: &[u32] =
    &[5180, 5200, 5220, 5240, 5745, 5765, 5785, 5805, 5825];

/// Wi-Fi frequency band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WifiBand {
    /// 2.4 GHz band (channels 1–13).
    Ghz2_4,
    /// 5 GHz band (UNII-1 / UNII-3 non-DFS channels eligible for P2P).
    Ghz5,
}

impl WifiBand {
    /// Classifies a center frequency in MHz.
    pub fn from_freq_mhz(freq_mhz: u32) -> Option<Self> {
        match freq_mhz {
            2412..=2484 => Some(Self::Ghz2_4),
            5150..=5905 => Some(Self::Ghz5),
            _ => None,
        }
    }

    /// Short human-readable band label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ghz2_4 => "2.4 GHz",
            Self::Ghz5 => "5 GHz",
        }
    }
}

/// Converts a standard IEEE 802.11 center frequency (MHz) to its channel number.
pub fn freq_to_channel(freq_mhz: u32) -> Option<u32> {
    match freq_mhz {
        2412..=2472 => {
            let offset = freq_mhz - 2407;
            (offset % 5 == 0).then_some(offset / 5)
        }
        2484 => Some(14),
        5000..=5905 => {
            let offset = freq_mhz - 5000;
            (offset % 5 == 0).then_some(offset / 5)
        }
        _ => None,
    }
}

/// Converts an `nl80211_chan_width` enum value into MHz.
pub fn chan_width_to_mhz(raw: u32) -> Option<u32> {
    match raw {
        0 | 1 => Some(20),
        2 => Some(40),
        3 => Some(80),
        4 | 5 => Some(160),
        13 => Some(320),
        _ => None,
    }
}

/// Returns whether a frequency is in the safe non-DFS whitelist for P2P-GO creation.
pub fn is_allowed_p2p_go_freq(freq_mhz: u32) -> bool {
    ALLOWED_2G_FREQS_MHZ.contains(&freq_mhz) || ALLOWED_5G_NON_DFS_FREQS_MHZ.contains(&freq_mhz)
}

/// Parsed regulatory rule covering `[start_mhz, end_mhz]` (converted from kHz).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegRuleInfo {
    /// Range start in MHz.
    pub start_mhz: u32,
    /// Range end in MHz.
    pub end_mhz: u32,
    /// Maximum allowed bandwidth in MHz.
    pub max_bw_mhz: u32,
    /// Raw `NL80211_RRF_*` bitmask.
    pub flags: u32,
    /// `NL80211_RRF_NO_IR`.
    pub no_ir: bool,
    /// `NL80211_RRF_IR_CONCURRENT`.
    pub ir_concurrent: bool,
    /// `NL80211_RRF_DFS`.
    pub dfs: bool,
    /// `NL80211_RRF_NO_OUTDOOR`.
    pub no_outdoor: bool,
}

impl RegRuleInfo {
    /// Returns whether this rule covers `freq_mhz`.
    pub fn covers(&self, freq_mhz: u32) -> bool {
        freq_mhz >= self.start_mhz && freq_mhz <= self.end_mhz
    }
}

/// Eligibility classification for one channel frequency under current driver & regulatory rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInfo {
    /// Frequency in MHz.
    pub frequency_mhz: u32,
    /// IEEE channel number.
    pub channel: u32,
    /// Band (`ghz2_4` / `ghz5`).
    pub band: WifiBand,
    /// Disabled by regulatory domain or hardware.
    pub disabled: bool,
    /// Passive / no-initiate-radiation flag (`NO_IR`).
    pub no_ir: bool,
    /// Conditional concurrent IR permission (`IR_CONCURRENT` / `GO_CONCURRENT`).
    pub ir_concurrent: bool,
    /// Radar detection / DFS required.
    pub dfs: bool,
    /// Maximum TX power in dBm (if reported).
    pub max_tx_power_dbm: Option<i32>,
    /// Maximum allowed channel width in MHz based on regulatory flags.
    pub max_bw_mhz: u32,
    /// Whether this channel may be attempted for active P2P-GO startup without bypassing regulations.
    pub go_candidate: bool,
    /// True when `go_candidate` relies on `IR_CONCURRENT` (must be confirmed by actual driver).
    pub conditional_ir_concurrent: bool,
    /// Human-readable eligibility reason.
    pub reason: String,
}

/// Parsed `nl80211` interface combination entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfaceCombination {
    /// Total maximum concurrent interfaces.
    pub max_total: u32,
    /// Maximum concurrent distinct channels (`1` = SCC only, `>= 2` = MCC).
    pub num_channels: u32,
    /// Maximum `managed` (STA) interfaces allowed in this combination.
    pub max_managed: u32,
    /// Maximum `AP` interfaces allowed (tracked separately from `P2P-GO`).
    pub max_ap: u32,
    /// Maximum `P2P-client` interfaces allowed.
    pub max_p2p_client: u32,
    /// Maximum `P2P-GO` interfaces allowed.
    pub max_p2p_go: u32,
    /// Maximum `P2P-device` interfaces allowed.
    pub max_p2p_device: u32,
    /// Whether `AP` shares the same limit bucket as `P2P-GO` / `P2P-client`.
    pub shared_ap_p2p_limit: bool,
}

/// Active or virtual wireless interface reported by `nl80211`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirelessIfaceInfo {
    /// Kernel interface index.
    pub ifindex: u32,
    /// Interface name (`wlp0s20f3`, `p2p-wlp0s20-0`, or unnamed P2P-device placeholder).
    pub ifname: Option<String>,
    /// Owning wiphy index.
    pub wiphy: u32,
    /// `nl80211_iftype` numeric value.
    pub iftype: u32,
    /// Role label (`managed`, `AP`, `P2P-client`, `P2P-GO`, `P2P-device`, etc.).
    pub role: String,
    /// Operating frequency in MHz (when associated / beaconing).
    pub frequency_mhz: Option<u32>,
    /// IEEE channel number.
    pub channel: Option<u32>,
    /// Channel width in MHz (`20`, `40`, `80`, `160`).
    pub width_mhz: Option<u32>,
    /// Center frequency 1 in MHz (for 40/80/160 MHz links).
    pub center_freq1_mhz: Option<u32>,
}

/// Full capability snapshot for one wireless PHY.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WiphyCapabilities {
    /// Kernel wiphy index.
    pub wiphy: u32,
    /// Name (e.g. `phy0`).
    pub name: String,
    /// Kernel driver name (from sysfs).
    pub driver: Option<String>,
    /// PCI ID (`8086:7e40`, from sysfs).
    pub pci_id: Option<String>,
    /// Firmware version (if readable without root).
    pub firmware_hint: Option<String>,
    /// Supported `iftype` names.
    pub supported_iftypes: Vec<String>,
    /// Regulatory country code reported for this PHY (or global fallback).
    pub reg_alpha2: Option<String>,
    /// Interface combinations declared by driver.
    pub combinations: Vec<IfaceCombination>,
    /// Whether `STA + P2P-GO` concurrent combination exists (distinct from `STA + AP`).
    pub supports_sta_p2p_go: bool,
    /// Whether `STA + P2P-client` concurrent combination exists.
    pub supports_sta_p2p_client: bool,
    /// Whether `STA + P2P` supports at least 2 distinct channels (MCC).
    pub supports_p2p_mcc: bool,
    /// Maximum channels allowed when running `STA + P2P`.
    pub p2p_max_channels: u32,
    /// Maximum channels allowed when running `STA + AP`.
    pub ap_max_channels: u32,
    /// Regulatory rules applied to this PHY.
    pub reg_rules: Vec<RegRuleInfo>,
    /// Evaluated channel inventory (2.4 GHz and 5 GHz).
    pub channels: Vec<ChannelInfo>,
}

/// System-wide wireless + wired capability snapshot returned by pure-Rust `nl80211`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemWirelessCaps {
    /// True when queried via native `nl80211` netlink socket.
    pub nl80211_available: bool,
    /// Global regulatory domain alpha2.
    pub global_reg_alpha2: Option<String>,
    /// Whether any non-wireless Ethernet uplink is currently carrier-up (`operstate == up`).
    pub wired_uplink_active: bool,
    /// Active wired Ethernet interface names.
    pub wired_interfaces: Vec<String>,
    /// All detected PHYs.
    pub phys: Vec<WiphyCapabilities>,
    /// All detected wireless interfaces.
    pub interfaces: Vec<WirelessIfaceInfo>,
    /// Error detail if `nl80211` query failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SystemWirelessCaps {
    /// Returns the currently associated primary STA interface (if any).
    pub fn primary_sta(&self) -> Option<&WirelessIfaceInfo> {
        self.interfaces
            .iter()
            .find(|i| i.iftype == u32::from(NL80211_IFTYPE_STATION) && i.frequency_mhz.is_some())
            .or_else(|| {
                self.interfaces
                    .iter()
                    .find(|i| i.iftype == u32::from(NL80211_IFTYPE_STATION))
            })
    }

    /// Returns idle secondary wireless PHYs (no associated STA on that PHY).
    pub fn idle_secondary_phys(&self) -> Vec<&WiphyCapabilities> {
        self.phys
            .iter()
            .filter(|phy| {
                !self.interfaces.iter().any(|iface| {
                    iface.wiphy == phy.wiphy
                        && iface.iftype == u32::from(NL80211_IFTYPE_STATION)
                        && iface.frequency_mhz.is_some()
                })
            })
            .collect()
    }

    /// Returns the live operating frequency and width of a named interface (e.g. `p2p-wlp0s20-0`).
    pub fn iface_radio(&self, ifname: &str) -> Option<(u32, Option<u32>)> {
        self.interfaces
            .iter()
            .find(|i| i.ifname.as_deref() == Some(ifname))
            .and_then(|i| i.frequency_mhz.map(|f| (f, i.width_mhz)))
    }
}

struct CachedCaps {
    captured_at: Instant,
    caps: SystemWirelessCaps,
}

const CAPS_CACHE_TTL: Duration = Duration::from_secs(10);

fn caps_cache() -> &'static Mutex<Option<CachedCaps>> {
    static CACHE: OnceLock<Mutex<Option<CachedCaps>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Invalidates the cached wireless capabilities (call on interface/STA/regdom changes).
pub fn invalidate_wireless_caps_cache() {
    if let Ok(mut guard) = caps_cache().lock() {
        *guard = None;
    }
}

/// Queries live wireless capabilities with a short TTL cache invalidated on state change.
pub fn probe_wireless_caps_cached() -> SystemWirelessCaps {
    if let Ok(guard) = caps_cache().lock() {
        if let Some(ref entry) = *guard {
            if entry.captured_at.elapsed() < CAPS_CACHE_TTL {
                return entry.caps.clone();
            }
        }
    }
    let fresh = probe_wireless_caps();
    if let Ok(mut guard) = caps_cache().lock() {
        *guard = Some(CachedCaps {
            captured_at: Instant::now(),
            caps: fresh.clone(),
        });
    }
    fresh
}

/// Queries live `nl80211` capabilities directly from the Linux kernel (zero external commands).
pub fn probe_wireless_caps() -> SystemWirelessCaps {
    let wired_interfaces = list_active_wired_ifaces();
    let wired_uplink_active = !wired_interfaces.is_empty();
    let mut caps = SystemWirelessCaps {
        nl80211_available: false,
        global_reg_alpha2: None,
        wired_uplink_active,
        wired_interfaces,
        phys: Vec::new(),
        interfaces: Vec::new(),
        error: None,
    };

    let sock = match socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::GENERIC),
    ) {
        Ok(fd) => fd,
        Err(err) => {
            caps.error = Some(format!("cannot open NETLINK_GENERIC socket: {err}"));
            return caps;
        }
    };
    let _ = rustix::net::sockopt::set_socket_timeout(
        &sock,
        rustix::net::sockopt::Timeout::Recv,
        Some(Duration::from_secs(3)),
    );
    if let Err(err) = bind(&sock, &SocketAddrNetlink::new(0, 0)) {
        caps.error = Some(format!("cannot bind netlink socket: {err}"));
        return caps;
    }

    let family_id = match query_nl80211_family_id(&sock) {
        Ok(id) => id,
        Err(err) => {
            caps.error = Some(err);
            return caps;
        }
    };
    caps.nl80211_available = true;

    let mut global_rules = Vec::new();
    if let Ok(msgs) = nl_request(&sock, family_id, NL80211_CMD_GET_REG, NLM_F_REQUEST, &[]) {
        for payload in msgs {
            let (alpha2, rules) = parse_reg_msg(&payload);
            if caps.global_reg_alpha2.is_none() {
                caps.global_reg_alpha2 = alpha2;
            }
            if !rules.is_empty() {
                global_rules = rules;
            }
        }
    }

    let mut phy_map: BTreeMap<u32, WiphyCapabilities> = BTreeMap::new();
    if let Ok(msgs) = nl_request(
        &sock,
        family_id,
        NL80211_CMD_GET_WIPHY,
        NLM_F_REQUEST | NLM_F_DUMP,
        &[],
    ) {
        for payload in msgs {
            if let Some(mut wiphy) = parse_wiphy_msg(&payload) {
                let entry = phy_map.entry(wiphy.wiphy).or_insert_with(|| {
                    let mut blank = wiphy.clone();
                    blank.supported_iftypes.clear();
                    blank.combinations.clear();
                    blank.channels.clear();
                    blank
                });
                if !wiphy.name.is_empty() {
                    entry.name = wiphy.name;
                }
                for t in wiphy.supported_iftypes.drain(..) {
                    if !entry.supported_iftypes.contains(&t) {
                        entry.supported_iftypes.push(t);
                    }
                }
                if !wiphy.combinations.is_empty() {
                    entry.combinations = wiphy.combinations;
                }
                for ch in wiphy.channels.drain(..) {
                    if let Some(existing) = entry
                        .channels
                        .iter_mut()
                        .find(|c| c.frequency_mhz == ch.frequency_mhz)
                    {
                        *existing = ch;
                    } else {
                        entry.channels.push(ch);
                    }
                }
            }
        }
    }

    for phy in phy_map.values_mut() {
        let mut attr = Vec::new();
        push_nla_u32(&mut attr, NL80211_ATTR_WIPHY, phy.wiphy);
        let mut phy_rules = global_rules.clone();
        phy.reg_alpha2 = caps.global_reg_alpha2.clone();
        if let Ok(msgs) = nl_request(&sock, family_id, NL80211_CMD_GET_REG, NLM_F_REQUEST, &attr) {
            for payload in msgs {
                let (alpha2, rules) = parse_reg_msg(&payload);
                if alpha2.is_some() {
                    phy.reg_alpha2 = alpha2;
                }
                if !rules.is_empty() {
                    phy_rules = rules;
                }
            }
        }
        phy.reg_rules = phy_rules;
        enrich_phy_from_sysfs(phy);
        evaluate_phy_combinations(phy);
        evaluate_phy_channels(phy);
    }
    caps.phys = phy_map.into_values().collect();

    if let Ok(msgs) = nl_request(
        &sock,
        family_id,
        NL80211_CMD_GET_INTERFACE,
        NLM_F_REQUEST | NLM_F_DUMP,
        &[],
    ) {
        for payload in msgs {
            if let Some(iface) = parse_interface_msg(&payload) {
                caps.interfaces.push(iface);
            }
        }
    }
    caps
}

/// Evaluates `STA + P2P-GO`, `STA + P2P-client`, and max channels from parsed `interface_combinations`.
pub fn evaluate_phy_combinations(phy: &mut WiphyCapabilities) {
    let mut supports_go = false;
    let mut supports_client = false;
    let mut p2p_max_ch = 0u32;
    let mut ap_max_ch = 0u32;

    for comb in &phy.combinations {
        if comb.max_total < 2 {
            continue;
        }
        let shared_managed_p2p =
            comb.max_managed == 1 && (comb.max_p2p_go == 1 || comb.max_p2p_client == 1);
        let _ = shared_managed_p2p;
        if comb.max_managed >= 1 && comb.max_p2p_go >= 1 {
            supports_go = true;
            p2p_max_ch = p2p_max_ch.max(comb.num_channels);
        }
        if comb.max_managed >= 1 && comb.max_p2p_client >= 1 {
            supports_client = true;
            p2p_max_ch = p2p_max_ch.max(comb.num_channels);
        }
        if comb.max_managed >= 1 && comb.max_ap >= 1 {
            ap_max_ch = ap_max_ch.max(comb.num_channels);
        }
    }

    phy.supports_sta_p2p_go = supports_go;
    phy.supports_sta_p2p_client = supports_client;
    phy.p2p_max_channels = p2p_max_ch;
    phy.ap_max_channels = ap_max_ch;
    phy.supports_p2p_mcc = p2p_max_ch >= 2;
}

/// Evaluates regulatory eligibility for every channel on `phy` using both wiphy band flags
/// and `NL80211_CMD_GET_REG` rules (preserving the `IR_CONCURRENT` distinction).
pub fn evaluate_phy_channels(phy: &mut WiphyCapabilities) {
    phy.channels.sort_by_key(|c| c.frequency_mhz);
    for ch in &mut phy.channels {
        let mut ir_concurrent = ch.ir_concurrent;
        let mut dfs = ch.dfs;
        let mut max_bw = ch.max_bw_mhz;
        if let Some(rule) = phy.reg_rules.iter().find(|r| r.covers(ch.frequency_mhz)) {
            ch.no_ir |= rule.no_ir;
            ir_concurrent |= rule.ir_concurrent;
            dfs |= rule.dfs;
            if rule.max_bw_mhz > 0 {
                max_bw = max_bw.min(rule.max_bw_mhz);
            }
            if rule.flags & NL80211_RRF_NO_160MHZ != 0 && max_bw > 80 {
                max_bw = 80;
            }
            if rule.flags & NL80211_RRF_NO_80MHZ != 0 && max_bw > 40 {
                max_bw = 40;
            }
            if (rule.flags & NL80211_RRF_NO_HT40MINUS != 0)
                && (rule.flags & NL80211_RRF_NO_HT40PLUS != 0)
                && max_bw > 20
            {
                max_bw = 20;
            }
        }
        ch.ir_concurrent = ir_concurrent;
        ch.dfs = dfs;
        ch.max_bw_mhz = max_bw;

        if ch.disabled {
            ch.go_candidate = false;
            ch.conditional_ir_concurrent = false;
            ch.reason = "disabled by regulatory domain or hardware".into();
        } else if ch.dfs {
            ch.go_candidate = false;
            ch.conditional_ir_concurrent = false;
            ch.reason = "DFS/radar detection required (skipped for active P2P-GO)".into();
        } else if !is_allowed_p2p_go_freq(ch.frequency_mhz) {
            ch.go_candidate = false;
            ch.conditional_ir_concurrent = false;
            ch.reason = "outside allowed non-DFS 2.4/5 GHz P2P channel set".into();
        } else if ch.no_ir && !ch.ir_concurrent {
            ch.go_candidate = false;
            ch.conditional_ir_concurrent = false;
            ch.reason = "NO_IR without IR_CONCURRENT permission".into();
        } else if ch.no_ir && ch.ir_concurrent {
            ch.go_candidate = true;
            ch.conditional_ir_concurrent = true;
            ch.reason =
                "eligible conditionally via IR_CONCURRENT (driver decides at runtime)".into();
        } else {
            ch.go_candidate = true;
            ch.conditional_ir_concurrent = false;
            ch.reason = "unrestricted active radiation allowed".into();
        }
    }
}

fn query_nl80211_family_id(sock: &rustix::fd::OwnedFd) -> Result<u16, String> {
    let mut attrs = Vec::new();
    let name = b"nl80211\0";
    push_nla(&mut attrs, CTRL_ATTR_FAMILY_NAME, name);
    let msgs = nl_request(
        sock,
        GENL_ID_CTRL,
        CTRL_CMD_GETFAMILY,
        NLM_F_REQUEST,
        &attrs,
    )?;
    for payload in msgs {
        for (nla_type, val) in parse_nlas(&payload) {
            if nla_type == CTRL_ATTR_FAMILY_ID && val.len() >= 2 {
                return Ok(u16::from_ne_bytes([val[0], val[1]]));
            }
        }
    }
    Err("nl80211 generic netlink family not found".into())
}

fn nl_request(
    sock: &rustix::fd::OwnedFd,
    nlmsg_type: u16,
    cmd: u8,
    flags: u16,
    attrs: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
    static SEQ: OnceLock<Mutex<u32>> = OnceLock::new();
    let seq = {
        let m = SEQ.get_or_init(|| Mutex::new(1));
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        let current = *g;
        *g = g.wrapping_add(1).max(1);
        current
    };

    let total_len = NLMSG_HDR_LEN + GENL_HDR_LEN + attrs.len();
    let mut msg = Vec::with_capacity(total_len);
    msg.extend_from_slice(&(total_len as u32).to_ne_bytes());
    msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid = kernel
    msg.push(cmd);
    msg.push(1); // genl version
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(attrs);

    send(sock, &msg, SendFlags::empty()).map_err(|e| format!("netlink send failed: {e}"))?;

    let is_dump = (flags & NLM_F_DUMP) == NLM_F_DUMP;
    let mut buf = vec![0u8; 65536];
    let mut payloads = Vec::new();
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
                        return Err(format!("nl80211 error {err_code}"));
                    }
                }
                done = true;
                break;
            }
            if body.len() >= GENL_HDR_LEN {
                payloads.push(body[GENL_HDR_LEN..].to_vec());
            }
            offset += align4(nl_len);
        }
        if done || !is_dump {
            break;
        }
    }
    Ok(payloads)
}

fn parse_reg_msg(payload: &[u8]) -> (Option<String>, Vec<RegRuleInfo>) {
    let mut alpha2 = None;
    let mut rules = Vec::new();
    for (nla_type, val) in parse_nlas(payload) {
        match nla_type {
            NL80211_ATTR_REG_ALPHA2 => {
                if let Some(s) = parse_cstr(val) {
                    alpha2 = Some(s);
                }
            }
            NL80211_ATTR_REG_RULES => {
                for (_, rule_bytes) in parse_nlas(val) {
                    let mut flags = 0u32;
                    let mut start_khz = 0u32;
                    let mut end_khz = 0u32;
                    let mut max_bw_khz = 0u32;
                    for (rt, rv) in parse_nlas(rule_bytes) {
                        if rv.len() >= 4 {
                            match rt {
                                NL80211_ATTR_REG_RULE_FLAGS => flags = read_u32(rv),
                                NL80211_ATTR_FREQ_RANGE_START => start_khz = read_u32(rv),
                                NL80211_ATTR_FREQ_RANGE_END => end_khz = read_u32(rv),
                                NL80211_ATTR_FREQ_RANGE_MAX_BW => max_bw_khz = read_u32(rv),
                                _ => {}
                            }
                        }
                    }
                    if end_khz > start_khz {
                        rules.push(RegRuleInfo {
                            start_mhz: start_khz / 1000,
                            end_mhz: end_khz / 1000,
                            max_bw_mhz: max_bw_khz / 1000,
                            flags,
                            no_ir: (flags & NL80211_RRF_NO_IR) != 0,
                            ir_concurrent: (flags & NL80211_RRF_IR_CONCURRENT) != 0,
                            dfs: (flags & NL80211_RRF_DFS) != 0,
                            no_outdoor: (flags & NL80211_RRF_NO_OUTDOOR) != 0,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    (alpha2, rules)
}

fn parse_wiphy_msg(payload: &[u8]) -> Option<WiphyCapabilities> {
    let mut wiphy = None;
    let mut name = String::new();
    let mut supported_iftypes = Vec::new();
    let mut combinations = Vec::new();
    let mut channels = Vec::new();

    for (nla_type, val) in parse_nlas(payload) {
        match nla_type {
            NL80211_ATTR_WIPHY if val.len() >= 4 => wiphy = Some(read_u32(val)),
            NL80211_ATTR_WIPHY_NAME => {
                if let Some(s) = parse_cstr(val) {
                    name = s;
                }
            }
            NL80211_ATTR_SUPPORTED_IFTYPES => {
                for (it, _) in parse_nlas(val) {
                    supported_iftypes.push(iftype_label(u32::from(it)).to_string());
                }
            }
            NL80211_ATTR_INTERFACE_COMBINATIONS => {
                for (_, comb_bytes) in parse_nlas(val) {
                    if let Some(comb) = parse_iface_combination(comb_bytes) {
                        combinations.push(comb);
                    }
                }
            }
            NL80211_ATTR_WIPHY_BANDS => {
                for (_, band_bytes) in parse_nlas(val) {
                    for (bt, bv) in parse_nlas(band_bytes) {
                        if bt == NL80211_BAND_ATTR_FREQS {
                            for (_, freq_bytes) in parse_nlas(bv) {
                                if let Some(ch) = parse_channel(freq_bytes) {
                                    channels.push(ch);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let wiphy = wiphy?;
    Some(WiphyCapabilities {
        wiphy,
        name: if name.is_empty() {
            format!("phy{wiphy}")
        } else {
            name
        },
        driver: None,
        pci_id: None,
        firmware_hint: None,
        supported_iftypes,
        reg_alpha2: None,
        combinations,
        supports_sta_p2p_go: false,
        supports_sta_p2p_client: false,
        supports_p2p_mcc: false,
        p2p_max_channels: 0,
        ap_max_channels: 0,
        reg_rules: Vec::new(),
        channels,
    })
}

fn parse_iface_combination(bytes: &[u8]) -> Option<IfaceCombination> {
    let mut max_total = 0u32;
    let mut num_channels = 0u32;
    let mut max_managed = 0u32;
    let mut max_ap = 0u32;
    let mut max_p2p_client = 0u32;
    let mut max_p2p_go = 0u32;
    let mut max_p2p_device = 0u32;
    let mut shared_ap_p2p_limit = false;

    for (t, v) in parse_nlas(bytes) {
        match t {
            NL80211_IFACE_COMB_MAXNUM if v.len() >= 4 => max_total = read_u32(v),
            NL80211_IFACE_COMB_NUM_CHANNELS if v.len() >= 4 => num_channels = read_u32(v),
            NL80211_IFACE_COMB_LIMITS => {
                for (_, lim_bytes) in parse_nlas(v) {
                    let mut lim_max = 0u32;
                    let mut types = BTreeSet::new();
                    for (lt, lv) in parse_nlas(lim_bytes) {
                        match lt {
                            NL80211_IFACE_LIMIT_MAX if lv.len() >= 4 => lim_max = read_u32(lv),
                            NL80211_IFACE_LIMIT_TYPES => {
                                for (it, _) in parse_nlas(lv) {
                                    types.insert(it);
                                }
                            }
                            _ => {}
                        }
                    }
                    if types.contains(&NL80211_IFTYPE_STATION) {
                        max_managed = max_managed.max(lim_max);
                    }
                    let has_sta = types.contains(&NL80211_IFTYPE_STATION);
                    let has_ap = types.contains(&NL80211_IFTYPE_AP);
                    let has_p2p_go = types.contains(&NL80211_IFTYPE_P2P_GO);
                    let has_p2p_cli = types.contains(&NL80211_IFTYPE_P2P_CLIENT);
                    if has_sta && (has_p2p_go || has_p2p_cli) && lim_max < 2 {
                        // Mutually exclusive bucket (e.g. max=1 for {managed, P2P-GO}).
                        continue;
                    }
                    if has_ap {
                        max_ap = max_ap.max(lim_max);
                    }
                    if has_p2p_go {
                        max_p2p_go = max_p2p_go.max(lim_max);
                    }
                    if has_p2p_cli {
                        max_p2p_client = max_p2p_client.max(lim_max);
                    }
                    if has_ap && (has_p2p_go || has_p2p_cli) {
                        shared_ap_p2p_limit = true;
                    }
                    if types.contains(&NL80211_IFTYPE_P2P_DEVICE) {
                        max_p2p_device = max_p2p_device.max(lim_max);
                    }
                }
            }
            _ => {}
        }
    }
    (max_total > 0).then_some(IfaceCombination {
        max_total,
        num_channels,
        max_managed,
        max_ap,
        max_p2p_client,
        max_p2p_go,
        max_p2p_device,
        shared_ap_p2p_limit,
    })
}

fn parse_channel(bytes: &[u8]) -> Option<ChannelInfo> {
    let mut freq = 0u32;
    let mut disabled = false;
    let mut no_ir = false;
    let mut dfs = false;
    let mut ir_concurrent = false;
    let mut no_ht40_minus = false;
    let mut no_ht40_plus = false;
    let mut no_80 = false;
    let mut no_160 = false;
    let mut max_tx_power_dbm = None;

    for (t, v) in parse_nlas(bytes) {
        match t {
            NL80211_FREQUENCY_ATTR_FREQ if v.len() >= 4 => freq = read_u32(v),
            NL80211_FREQUENCY_ATTR_DISABLED => disabled = true,
            NL80211_FREQUENCY_ATTR_NO_IR => no_ir = true,
            NL80211_FREQUENCY_ATTR_RADAR => dfs = true,
            NL80211_FREQUENCY_ATTR_IR_CONCURRENT => ir_concurrent = true,
            NL80211_FREQUENCY_ATTR_NO_HT40_MINUS => no_ht40_minus = true,
            NL80211_FREQUENCY_ATTR_NO_HT40_PLUS => no_ht40_plus = true,
            NL80211_FREQUENCY_ATTR_NO_80MHZ => no_80 = true,
            NL80211_FREQUENCY_ATTR_NO_160MHZ => no_160 = true,
            NL80211_FREQUENCY_ATTR_MAX_TX_POWER if v.len() >= 4 => {
                max_tx_power_dbm = Some(read_u32(v) as i32 / 100);
            }
            _ => {}
        }
    }
    let band = WifiBand::from_freq_mhz(freq)?;
    let channel = freq_to_channel(freq)?;
    let max_bw_mhz = if band == WifiBand::Ghz2_4 {
        if no_ht40_minus && no_ht40_plus {
            20
        } else {
            40
        }
    } else if no_ht40_minus && no_ht40_plus {
        20
    } else if no_80 {
        40
    } else if no_160 {
        80
    } else {
        160
    };
    Some(ChannelInfo {
        frequency_mhz: freq,
        channel,
        band,
        disabled,
        no_ir,
        ir_concurrent,
        dfs,
        max_tx_power_dbm,
        max_bw_mhz,
        go_candidate: false,
        conditional_ir_concurrent: false,
        reason: String::new(),
    })
}

fn parse_interface_msg(payload: &[u8]) -> Option<WirelessIfaceInfo> {
    let mut ifindex = 0u32;
    let mut ifname = None;
    let mut wiphy = 0u32;
    let mut iftype = 0u32;
    let mut freq = None;
    let mut width = None;
    let mut center_freq1 = None;

    for (t, v) in parse_nlas(payload) {
        match t {
            NL80211_ATTR_IFINDEX if v.len() >= 4 => ifindex = read_u32(v),
            NL80211_ATTR_IFNAME => ifname = parse_cstr(v),
            NL80211_ATTR_WIPHY if v.len() >= 4 => wiphy = read_u32(v),
            NL80211_ATTR_IFTYPE if v.len() >= 4 => iftype = read_u32(v),
            NL80211_ATTR_WIPHY_FREQ if v.len() >= 4 => freq = Some(read_u32(v)),
            NL80211_ATTR_CHANNEL_WIDTH if v.len() >= 4 => width = chan_width_to_mhz(read_u32(v)),
            NL80211_ATTR_CENTER_FREQ1 if v.len() >= 4 => center_freq1 = Some(read_u32(v)),
            _ => {}
        }
    }
    Some(WirelessIfaceInfo {
        ifindex,
        ifname,
        wiphy,
        iftype,
        role: iftype_label(iftype).to_string(),
        frequency_mhz: freq,
        channel: freq.and_then(freq_to_channel),
        width_mhz: width,
        center_freq1_mhz: center_freq1,
    })
}

fn iftype_label(iftype: u32) -> &'static str {
    match iftype as u16 {
        NL80211_IFTYPE_STATION => "managed",
        NL80211_IFTYPE_AP => "AP",
        NL80211_IFTYPE_P2P_CLIENT => "P2P-client",
        NL80211_IFTYPE_P2P_GO => "P2P-GO",
        NL80211_IFTYPE_P2P_DEVICE => "P2P-device",
        1 => "IBSS",
        4 => "AP/VLAN",
        6 => "monitor",
        7 => "mesh",
        12 => "NAN",
        _ => "other",
    }
}

fn enrich_phy_from_sysfs(phy: &mut WiphyCapabilities) {
    let base = Path::new("/sys/class/ieee80211")
        .join(&phy.name)
        .join("device");
    if let Ok(target) = fs::read_link(base.join("driver")) {
        phy.driver = target
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string);
    }
    if let Ok(uevent) = fs::read_to_string(base.join("uevent")) {
        for line in uevent.lines() {
            if let Some(id) = line.strip_prefix("PCI_ID=") {
                phy.pci_id = Some(id.to_ascii_lowercase());
            }
        }
    }
}

fn list_active_wired_ifaces() -> Vec<String> {
    let mut wired = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return wired;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo"
            || path.join("wireless").exists()
            || path.join("phy80211").exists()
            || name.starts_with("docker")
            || name.starts_with("br-")
            || name.starts_with("veth")
            || name.starts_with("tun")
            || name.starts_with("tailscale")
            || name.starts_with("virbr")
        {
            continue;
        }
        let is_eth = fs::read_to_string(path.join("type"))
            .ok()
            .is_some_and(|t| t.trim() == "1");
        let is_up = fs::read_to_string(path.join("operstate"))
            .ok()
            .is_some_and(|s| s.trim() == "up");
        if is_eth && is_up {
            wired.push(name);
        }
    }
    wired.sort();
    wired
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
    let pad = align4(value.len()) - value.len();
    buf.resize(buf.len() + pad, 0);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_ir_concurrent_dfs_and_disabled_channels() {
        let mut phy = WiphyCapabilities {
            wiphy: 0,
            name: "phy0".into(),
            driver: Some("iwlwifi".into()),
            pci_id: Some("8086:7e40".into()),
            firmware_hint: None,
            supported_iftypes: vec![],
            reg_alpha2: Some("00".into()),
            combinations: vec![
                IfaceCombination {
                    max_total: 3,
                    num_channels: 2,
                    max_managed: 1,
                    max_ap: 0,
                    max_p2p_client: 1,
                    max_p2p_go: 1,
                    max_p2p_device: 1,
                    shared_ap_p2p_limit: false,
                },
                IfaceCombination {
                    max_total: 3,
                    num_channels: 1,
                    max_managed: 1,
                    max_ap: 1,
                    max_p2p_client: 1,
                    max_p2p_go: 1,
                    max_p2p_device: 1,
                    shared_ap_p2p_limit: true,
                },
            ],
            supports_sta_p2p_go: false,
            supports_sta_p2p_client: false,
            supports_p2p_mcc: false,
            p2p_max_channels: 0,
            ap_max_channels: 0,
            reg_rules: vec![
                RegRuleInfo {
                    start_mhz: 5170,
                    end_mhz: 5250,
                    max_bw_mhz: 160,
                    flags: NL80211_RRF_NO_IR | NL80211_RRF_IR_CONCURRENT | NL80211_RRF_NO_OUTDOOR,
                    no_ir: true,
                    ir_concurrent: true,
                    dfs: false,
                    no_outdoor: true,
                },
                RegRuleInfo {
                    start_mhz: 5250,
                    end_mhz: 5330,
                    max_bw_mhz: 160,
                    flags: NL80211_RRF_NO_IR | NL80211_RRF_DFS,
                    no_ir: true,
                    ir_concurrent: false,
                    dfs: true,
                    no_outdoor: false,
                },
            ],
            channels: vec![
                ChannelInfo {
                    frequency_mhz: 5180,
                    channel: 36,
                    band: WifiBand::Ghz5,
                    disabled: false,
                    no_ir: true,
                    ir_concurrent: false,
                    dfs: false,
                    max_tx_power_dbm: Some(22),
                    max_bw_mhz: 160,
                    go_candidate: false,
                    conditional_ir_concurrent: false,
                    reason: String::new(),
                },
                ChannelInfo {
                    frequency_mhz: 5260,
                    channel: 52,
                    band: WifiBand::Ghz5,
                    disabled: false,
                    no_ir: true,
                    ir_concurrent: false,
                    dfs: true,
                    max_tx_power_dbm: Some(22),
                    max_bw_mhz: 160,
                    go_candidate: false,
                    conditional_ir_concurrent: false,
                    reason: String::new(),
                },
                ChannelInfo {
                    frequency_mhz: 2437,
                    channel: 6,
                    band: WifiBand::Ghz2_4,
                    disabled: false,
                    no_ir: false,
                    ir_concurrent: false,
                    dfs: false,
                    max_tx_power_dbm: Some(22),
                    max_bw_mhz: 40,
                    go_candidate: false,
                    conditional_ir_concurrent: false,
                    reason: String::new(),
                },
            ],
        };

        evaluate_phy_combinations(&mut phy);
        assert!(phy.supports_sta_p2p_go);
        assert!(phy.supports_sta_p2p_client);
        assert!(phy.supports_p2p_mcc);
        assert_eq!(phy.p2p_max_channels, 2);
        assert_eq!(phy.ap_max_channels, 1);

        evaluate_phy_channels(&mut phy);
        let ch36 = &phy.channels[1];
        assert_eq!(ch36.frequency_mhz, 5180);
        assert!(ch36.go_candidate && ch36.conditional_ir_concurrent);
        let ch52 = &phy.channels[2];
        assert_eq!(ch52.frequency_mhz, 5260);
        assert!(!ch52.go_candidate);
        let ch6 = &phy.channels[0];
        assert!(ch6.go_candidate && !ch6.conditional_ir_concurrent);
    }

    #[test]
    fn validates_freq_helpers() {
        assert_eq!(freq_to_channel(2437), Some(6));
        assert_eq!(freq_to_channel(5180), Some(36));
        assert_eq!(freq_to_channel(5745), Some(149));
        assert!(is_allowed_p2p_go_freq(5180));
        assert!(is_allowed_p2p_go_freq(5745));
        assert!(is_allowed_p2p_go_freq(2437));
        assert!(!is_allowed_p2p_go_freq(5260)); // DFS
        assert!(!is_allowed_p2p_go_freq(2484)); // ch 14
    }
}
