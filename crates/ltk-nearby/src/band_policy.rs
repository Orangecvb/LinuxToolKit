//! Unified adaptive band selection and TTL peer band memory (C008).
//!
//! Used identically by sending and receiving paths:
//! 1. Independent secondary wireless NIC (when present and allowed by policy).
//! 2. Same-channel 5 GHz keep-network (e.g. STA on 5180 MHz Ch 36).
//! 3. Different-channel non-DFS 5 GHz keep-network (when `#channels >= 2`).
//! 4. 2.4 GHz keep-network compatibility fallback.
//! 5. Temporary Wi-Fi disconnect ONLY when explicitly authorized by policy AND session consent.

use crate::error::{NearbyError, Result};
use crate::wifi_caps::{freq_to_channel, SystemWirelessCaps, WifiBand, WiphyCapabilities};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use ltk_core::{
    read_file_bounded_nofollow, write_atomic_private, IndependentNicPreference, TransferPolicyMode,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MAX_HISTORY_BYTES: u64 = 128 * 1024;
const SUCCESS_TTL_DAYS: i64 = 7;
const FAILURE_TTL_HOURS: i64 = 24;

/// Transfer role for band selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P2pRole {
    /// Host creates P2P-GO (typical Linux → phone send).
    P2pGo,
    /// Host joins peer's P2P-GO as P2P-client (typical phone → Linux receive).
    P2pClient,
}

/// How the planned transfer relates to the host's active internet connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConcurrencyKind {
    /// Uses a secondary wireless adapter not carrying the active STA uplink.
    IndependentNic,
    /// Wired Ethernet carries internet; wireless interface is free for P2P.
    WiredUplink,
    /// STA + P2P share the same frequency on one radio (SCC).
    SameChannel,
    /// STA + P2P operate on different frequencies on one radio (MCC).
    MultiChannel,
    /// No STA is currently connected on this host.
    Standalone,
    /// Requires temporarily disconnecting the active STA (explicit consent required).
    DisconnectRequired,
}

/// Ordered candidate attempt emitted by [`plan_band_candidates`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandCandidate {
    /// Target PHY index.
    pub wiphy: u32,
    /// Target PHY name (e.g. `phy0`).
    pub phy_name: String,
    /// Planned frequency in MHz (`None` for P2P-client following phone GO freq).
    pub frequency_mhz: Option<u32>,
    /// IEEE channel number.
    pub channel: Option<u32>,
    /// Frequency band.
    pub band: WifiBand,
    /// Whether this candidate preserves the host's existing network connection.
    pub keep_network: bool,
    /// Concurrency relationship with the host's internet uplink.
    pub concurrency_kind: ConcurrencyKind,
    /// True when eligibility relies on `IR_CONCURRENT`.
    pub conditional_ir_concurrent: bool,
    /// Human-readable rationale.
    pub reason: String,
}

/// Input parameters for unified band selection.
#[derive(Debug, Clone)]
pub struct BandPlanRequest {
    /// Role (`P2pGo` for hosting, `P2pClient` for joining).
    pub role: P2pRole,
    /// Policy mode from `[nearby].transfer_policy`.
    pub policy: TransferPolicyMode,
    /// Whether automatic fallback (e.g. 5 GHz → 2.4 GHz) is allowed.
    pub allow_band_fallback: bool,
    /// Whether temporary disconnect fallback is permitted (config + consent).
    pub allow_temp_disconnect: bool,
    /// Independent secondary NIC preference.
    pub prefer_independent_nic: IndependentNicPreference,
    /// Explicit CLI override frequency (e.g. `--hotspot-band 5` or `--hotspot-band 2.4`).
    pub forced_band: Option<WifiBand>,
    /// Whether the remote peer advertises 5 GHz support (None = unknown, still try).
    pub peer_supports_5ghz: Option<bool>,
    /// Frequency announced by a peer GO in `CHAR_P2P` (for `P2pClient` role).
    pub peer_go_freq_mhz: Option<u32>,
    /// Optional peer history entry (for `KeepNetworkFirst` / adaptive ordering).
    pub peer_history: Option<PeerBandRecord>,
}

/// Builds an ordered, bounded, regulation-safe list of transfer candidates.
///
/// Returns `Err` when the policy strictly prohibits all eligible options (for example,
/// `Band5Only` on hardware without any eligible 5 GHz channel, or when no disconnect is allowed).
pub fn plan_band_candidates(
    caps: &SystemWirelessCaps,
    req: &BandPlanRequest,
) -> Result<Vec<BandCandidate>> {
    if caps.phys.is_empty() {
        return Err(NearbyError::Unavailable(
            "no wireless adapter detected via nl80211".into(),
        ));
    }

    let sta = caps.primary_sta();
    let sta_freq = sta.and_then(|s| s.frequency_mhz);
    let sta_wiphy = sta.map(|s| s.wiphy);

    let effective_policy = match req.forced_band {
        Some(WifiBand::Ghz5) => TransferPolicyMode::Band5Only,
        Some(WifiBand::Ghz2_4) => TransferPolicyMode::Band24Only,
        None => req.policy,
    };

    let mut out = Vec::new();
    let peer_allows_5g = req.peer_supports_5ghz != Some(false);
    let allow_5g = peer_allows_5g && effective_policy != TransferPolicyMode::Band24Only;
    let allow_24g = effective_policy != TransferPolicyMode::Band5Only
        && (req.allow_band_fallback
            || effective_policy == TransferPolicyMode::Band24Only
            || !allow_5g);

    // For P2P-client (receiving from phone GO), the phone decides the operating frequency.
    if req.role == P2pRole::P2pClient {
        let go_freq = req.peer_go_freq_mhz;
        let required_band = match effective_policy {
            TransferPolicyMode::Band24Only => Some(WifiBand::Ghz2_4),
            TransferPolicyMode::Band5Only => Some(WifiBand::Ghz5),
            _ => None,
        };
        let reported_band = go_freq.and_then(WifiBand::from_freq_mhz);
        if let (Some(required), Some(frequency)) = (required_band, go_freq) {
            if reported_band != Some(required) {
                return Err(NearbyError::Network(format!(
                    "receive policy requires {}, but the peer reported {frequency} MHz",
                    required.label()
                )));
            }
        }
        // For an omitted hint, the receive path verifies the actual frequency after joining.
        let go_band = reported_band.or(required_band).unwrap_or(WifiBand::Ghz5);

        let ordered_phys = order_phys_for_role(caps, sta_wiphy, req.prefer_independent_nic);
        for phy in ordered_phys {
            let is_independent = sta_wiphy.is_some_and(|w| w != phy.wiphy);
            let concurrency = if caps.wired_uplink_active && sta_wiphy.is_none() {
                ConcurrencyKind::WiredUplink
            } else if is_independent {
                ConcurrencyKind::IndependentNic
            } else if sta_freq.is_none() {
                ConcurrencyKind::Standalone
            } else if go_freq.is_some() && go_freq == sta_freq {
                ConcurrencyKind::SameChannel
            } else {
                ConcurrencyKind::MultiChannel
            };
            let keep_ok = is_independent
                || sta_freq.is_none()
                || phy.supports_sta_p2p_client
                    && (concurrency == ConcurrencyKind::SameChannel || phy.supports_p2p_mcc);
            if keep_ok {
                out.push(BandCandidate {
                    wiphy: phy.wiphy,
                    phy_name: phy.name.clone(),
                    frequency_mhz: go_freq,
                    channel: go_freq.and_then(freq_to_channel),
                    band: go_band,
                    keep_network: true,
                    concurrency_kind: concurrency,
                    conditional_ir_concurrent: false,
                    reason: format!("keep-network P2P-client on {} ({concurrency:?})", phy.name),
                });
            }
        }
        if req.allow_temp_disconnect
            && (out.is_empty() || effective_policy == TransferPolicyMode::HighSpeedFirst)
        {
            if let Some(phy) = caps.phys.first() {
                out.push(BandCandidate {
                    wiphy: phy.wiphy,
                    phy_name: phy.name.clone(),
                    frequency_mhz: go_freq,
                    channel: go_freq.and_then(freq_to_channel),
                    band: go_band,
                    keep_network: false,
                    concurrency_kind: ConcurrencyKind::DisconnectRequired,
                    conditional_ir_concurrent: false,
                    reason: "explicitly authorized temporary Wi-Fi switch fallback".into(),
                });
            }
        }
        if out.is_empty() {
            return Err(NearbyError::Network(
                "adapter does not advertise concurrent STA + P2P-client support and temporary disconnect is not authorized"
                    .into(),
            ));
        }
        return Ok(out);
    }

    // P2P-GO role (hosting group for phone to join).
    let ordered_phys = order_phys_for_role(caps, sta_wiphy, req.prefer_independent_nic);
    let mut five_same = Vec::new();
    let mut five_other = Vec::new();
    let mut two_four = Vec::new();

    for phy in ordered_phys {
        let is_independent = sta_wiphy.is_some_and(|w| w != phy.wiphy);
        let no_sta_on_phy = is_independent || sta_freq.is_none();
        let can_keep_scc = no_sta_on_phy || phy.supports_sta_p2p_go;
        let can_keep_mcc = no_sta_on_phy || (phy.supports_sta_p2p_go && phy.supports_p2p_mcc);

        if allow_5g && can_keep_scc {
            // Priority 1: Same-channel 5 GHz (matches active STA freq when legal & non-DFS).
            if let Some(sf) =
                sta_freq.filter(|&f| WifiBand::from_freq_mhz(f) == Some(WifiBand::Ghz5))
            {
                if let Some(ch) = phy
                    .channels
                    .iter()
                    .find(|c| c.frequency_mhz == sf && c.go_candidate)
                {
                    five_same.push(BandCandidate {
                        wiphy: phy.wiphy,
                        phy_name: phy.name.clone(),
                        frequency_mhz: Some(ch.frequency_mhz),
                        channel: Some(ch.channel),
                        band: WifiBand::Ghz5,
                        keep_network: true,
                        concurrency_kind: if is_independent {
                            ConcurrencyKind::IndependentNic
                        } else {
                            ConcurrencyKind::SameChannel
                        },
                        conditional_ir_concurrent: ch.conditional_ir_concurrent,
                        reason: format!("same-channel 5 GHz (Ch {}) — {}", ch.channel, ch.reason),
                    });
                }
            }
            // Priority 2: Other legal non-DFS 5 GHz channels (UNII-1 36-48, then UNII-3 149-165).
            if can_keep_mcc {
                let mut phy_alt = Vec::new();
                for pref_freq in [5180u32, 5200, 5745, 5765, 5785, 5805] {
                    if Some(pref_freq) == sta_freq && !is_independent {
                        continue;
                    }
                    if let Some(ch) = phy
                        .channels
                        .iter()
                        .find(|c| c.frequency_mhz == pref_freq && c.go_candidate)
                    {
                        let kind = if caps.wired_uplink_active && sta_wiphy.is_none() {
                            ConcurrencyKind::WiredUplink
                        } else if is_independent {
                            ConcurrencyKind::IndependentNic
                        } else if sta_freq.is_none() {
                            ConcurrencyKind::Standalone
                        } else {
                            ConcurrencyKind::MultiChannel
                        };
                        phy_alt.push(BandCandidate {
                            wiphy: phy.wiphy,
                            phy_name: phy.name.clone(),
                            frequency_mhz: Some(ch.frequency_mhz),
                            channel: Some(ch.channel),
                            band: WifiBand::Ghz5,
                            keep_network: true,
                            concurrency_kind: kind,
                            conditional_ir_concurrent: ch.conditional_ir_concurrent,
                            reason: format!(
                                "non-DFS 5 GHz (Ch {}, {kind:?}) — {}",
                                ch.channel, ch.reason
                            ),
                        });
                    }
                }
                // Keep attempt list compact: at most 2 distinct alternate 5 GHz channels per PHY.
                phy_alt.truncate(2);
                five_other.extend(phy_alt);
            }
        }

        if allow_24g && (can_keep_mcc || can_keep_scc) {
            for pref_freq in [2437u32, 2412, 2462] {
                if !can_keep_mcc && sta_freq != Some(pref_freq) {
                    continue;
                }
                if let Some(ch) = phy
                    .channels
                    .iter()
                    .find(|c| c.frequency_mhz == pref_freq && c.go_candidate)
                {
                    let kind = if caps.wired_uplink_active && sta_wiphy.is_none() {
                        ConcurrencyKind::WiredUplink
                    } else if is_independent {
                        ConcurrencyKind::IndependentNic
                    } else if sta_freq.is_none() {
                        ConcurrencyKind::Standalone
                    } else if sta_freq == Some(pref_freq) {
                        ConcurrencyKind::SameChannel
                    } else {
                        ConcurrencyKind::MultiChannel
                    };
                    two_four.push(BandCandidate {
                        wiphy: phy.wiphy,
                        phy_name: phy.name.clone(),
                        frequency_mhz: Some(ch.frequency_mhz),
                        channel: Some(ch.channel),
                        band: WifiBand::Ghz2_4,
                        keep_network: true,
                        concurrency_kind: kind,
                        conditional_ir_concurrent: ch.conditional_ir_concurrent,
                        reason: format!("2.4 GHz keep-network compatibility (Ch {})", ch.channel),
                    });
                    // One primary 2.4 GHz candidate per PHY avoids wasteful retries.
                    break;
                }
            }
        }
    }

    // Order candidates according to policy + non-expired peer history.
    let prefer_reliable_24g = effective_policy == TransferPolicyMode::KeepNetworkFirst
        && req.peer_history.as_ref().is_some_and(|h| {
            !h.is_expired(Utc::now())
                && h.last_success_freq.is_some_and(|f| f < 5000)
                && h.recent_5g_failures >= 2
        });

    if prefer_reliable_24g {
        out.extend(two_four);
        out.extend(five_same);
        out.extend(five_other);
    } else {
        out.extend(five_same);
        out.extend(five_other);
        out.extend(two_four);
    }

    // Priority 4: explicit temp-disconnect fallback (NEVER added silently!).
    if req.allow_temp_disconnect
        && effective_policy != TransferPolicyMode::KeepNetworkFirst
        && (out.is_empty() || effective_policy == TransferPolicyMode::HighSpeedFirst)
    {
        if let Some(phy) = caps.phys.first() {
            let fallback_band = if effective_policy == TransferPolicyMode::Band5Only {
                WifiBand::Ghz5
            } else {
                WifiBand::Ghz2_4
            };
            let fallback_freq = match fallback_band {
                WifiBand::Ghz5 => 5180,
                WifiBand::Ghz2_4 => 2437,
            };
            out.push(BandCandidate {
                wiphy: phy.wiphy,
                phy_name: phy.name.clone(),
                frequency_mhz: Some(fallback_freq),
                channel: freq_to_channel(fallback_freq),
                band: fallback_band,
                keep_network: false,
                concurrency_kind: ConcurrencyKind::DisconnectRequired,
                conditional_ir_concurrent: false,
                reason: "explicitly authorized temporary Wi-Fi disconnect fallback".into(),
            });
        }
    }

    if out.is_empty() {
        let msg = if effective_policy == TransferPolicyMode::Band5Only {
            "5 GHz-only policy selected, but no non-DFS 5 GHz channel is legally eligible or peer does not advertise 5 GHz support"
        } else {
            "no eligible keep-network Wi-Fi Direct channel found and temporary disconnect is not authorized"
        };
        return Err(NearbyError::Network(msg.into()));
    }
    Ok(out)
}

fn order_phys_for_role(
    caps: &SystemWirelessCaps,
    sta_wiphy: Option<u32>,
    pref: IndependentNicPreference,
) -> Vec<&WiphyCapabilities> {
    let mut phys: Vec<&WiphyCapabilities> = caps.phys.iter().collect();
    if pref != IndependentNicPreference::Off {
        phys.sort_by_key(|p| match sta_wiphy {
            Some(sw) if p.wiphy != sw => 0u8,
            _ => 1u8,
        });
    }
    phys
}

/// TTL-expiring per-peer historical band success/failure record (redacted peer key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerBandRecord {
    /// Last frequency (MHz) that successfully transferred files.
    pub last_success_freq: Option<u32>,
    /// Average observed throughput (bytes/s) on 5 GHz.
    pub avg_5g_bps: Option<u64>,
    /// Average observed throughput (bytes/s) on 2.4 GHz.
    pub avg_24g_bps: Option<u64>,
    /// Consecutive recent 5 GHz failures (expires after 24h so 5 GHz is retried automatically).
    pub recent_5g_failures: u32,
    /// RFC 3339 timestamp of the last recorded outcome.
    pub updated_at: String,
    /// RFC 3339 expiry timestamp (never permanently blocks 5 GHz).
    pub expires_at: String,
}

impl PeerBandRecord {
    /// Returns whether this record has expired relative to `now`.
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|dt| dt.with_timezone(&Utc) <= now)
            .unwrap_or(true)
    }
}

/// Persistent atomic store for TTL-expiring peer band records.
#[derive(Debug, Clone)]
pub struct PeerBandHistory {
    path: PathBuf,
}

impl PeerBandHistory {
    /// Targets `state_dir/nearby/peer_band_history.json` (`0o600`).
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join("nearby").join("peer_band_history.json"),
        }
    }

    fn load_map(&self) -> BTreeMap<String, PeerBandRecord> {
        let Ok(Some(bytes)) = read_file_bounded_nofollow(&self.path, MAX_HISTORY_BYTES) else {
            return BTreeMap::new();
        };
        let mut map: BTreeMap<String, PeerBandRecord> =
            serde_json::from_slice(&bytes).unwrap_or_default();
        let now = Utc::now();
        map.retain(|_, v| !v.is_expired(now));
        map
    }

    /// Reads the non-expired record for a peer key (e.g. `sender_id` or redacted `peer_id`).
    pub fn get(&self, key: &str) -> Option<PeerBandRecord> {
        self.load_map().remove(key)
    }

    /// Records a successful transfer on `freq_mhz` with optional measured throughput.
    pub fn record_success(&self, key: &str, freq_mhz: u32, bytes_per_sec: Option<u64>) {
        let mut map = self.load_map();
        let now = Utc::now();
        let entry = map.entry(key.to_string()).or_insert(PeerBandRecord {
            last_success_freq: None,
            avg_5g_bps: None,
            avg_24g_bps: None,
            recent_5g_failures: 0,
            updated_at: now.to_rfc3339(),
            expires_at: (now + ChronoDuration::days(SUCCESS_TTL_DAYS)).to_rfc3339(),
        });
        entry.last_success_freq = Some(freq_mhz);
        if WifiBand::from_freq_mhz(freq_mhz) == Some(WifiBand::Ghz5) {
            entry.recent_5g_failures = 0;
            if let Some(bps) = bytes_per_sec {
                entry.avg_5g_bps = Some(entry.avg_5g_bps.map_or(bps, |old| (old + bps) / 2));
            }
        } else if let Some(bps) = bytes_per_sec {
            entry.avg_24g_bps = Some(entry.avg_24g_bps.map_or(bps, |old| (old + bps) / 2));
        }
        entry.updated_at = now.to_rfc3339();
        entry.expires_at = (now + ChronoDuration::days(SUCCESS_TTL_DAYS)).to_rfc3339();
        self.save_map(&map);
    }

    /// Records a failure on `freq_mhz` (5 GHz failures expire after 24 hours).
    pub fn record_failure(&self, key: &str, freq_mhz: u32) {
        let mut map = self.load_map();
        let now = Utc::now();
        let entry = map.entry(key.to_string()).or_insert(PeerBandRecord {
            last_success_freq: None,
            avg_5g_bps: None,
            avg_24g_bps: None,
            recent_5g_failures: 0,
            updated_at: now.to_rfc3339(),
            expires_at: (now + ChronoDuration::hours(FAILURE_TTL_HOURS)).to_rfc3339(),
        });
        if WifiBand::from_freq_mhz(freq_mhz) == Some(WifiBand::Ghz5) {
            entry.recent_5g_failures = entry.recent_5g_failures.saturating_add(1);
        }
        entry.updated_at = now.to_rfc3339();
        entry.expires_at = (now + ChronoDuration::hours(FAILURE_TTL_HOURS)).to_rfc3339();
        self.save_map(&map);
    }

    fn save_map(&self, map: &BTreeMap<String, PeerBandRecord>) {
        if let Ok(json) = serde_json::to_vec_pretty(map) {
            let _ = write_atomic_private(&self.path, &json);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wifi_caps::{ChannelInfo, WirelessIfaceInfo};

    fn ax201_like_caps(sta_freq: Option<u32>) -> SystemWirelessCaps {
        let ch = |f: u32, c: u32, b: WifiBand, cond: bool| ChannelInfo {
            frequency_mhz: f,
            channel: c,
            band: b,
            disabled: false,
            no_ir: cond,
            ir_concurrent: cond,
            dfs: false,
            max_tx_power_dbm: Some(22),
            max_bw_mhz: 80,
            go_candidate: true,
            conditional_ir_concurrent: cond,
            reason: "test".into(),
        };
        SystemWirelessCaps {
            nl80211_available: true,
            global_reg_alpha2: Some("00".into()),
            wired_uplink_active: false,
            wired_interfaces: vec![],
            phys: vec![WiphyCapabilities {
                wiphy: 0,
                name: "phy0".into(),
                driver: Some("iwlwifi".into()),
                pci_id: Some("8086:7e40".into()),
                firmware_hint: None,
                supported_iftypes: vec!["managed".into(), "P2P-GO".into(), "P2P-client".into()],
                reg_alpha2: Some("00".into()),
                combinations: vec![],
                supports_sta_p2p_go: true,
                supports_sta_p2p_client: true,
                supports_p2p_mcc: true,
                p2p_max_channels: 2,
                ap_max_channels: 1,
                reg_rules: vec![],
                channels: vec![
                    ch(2437, 6, WifiBand::Ghz2_4, false),
                    ch(5180, 36, WifiBand::Ghz5, true),
                    ch(5200, 40, WifiBand::Ghz5, true),
                    ch(5745, 149, WifiBand::Ghz5, true),
                ],
            }],
            interfaces: vec![WirelessIfaceInfo {
                ifindex: 2,
                ifname: Some("wlp0s20f3".into()),
                wiphy: 0,
                iftype: 2,
                role: "managed".into(),
                frequency_mhz: sta_freq,
                channel: sta_freq.and_then(freq_to_channel),
                width_mhz: Some(40),
                center_freq1_mhz: None,
            }],
            error: None,
        }
    }

    #[test]
    fn smart_policy_prefers_same_channel_5g_then_other_5g_then_24g_no_disconnect() -> Result<()> {
        let caps = ax201_like_caps(Some(5180));
        let plan = plan_band_candidates(
            &caps,
            &BandPlanRequest {
                role: P2pRole::P2pGo,
                policy: TransferPolicyMode::Smart,
                allow_band_fallback: true,
                allow_temp_disconnect: false,
                prefer_independent_nic: IndependentNicPreference::Auto,
                forced_band: None,
                peer_supports_5ghz: Some(true),
                peer_go_freq_mhz: None,
                peer_history: None,
            },
        )?;
        assert_eq!(plan[0].frequency_mhz, Some(5180));
        assert_eq!(plan[0].concurrency_kind, ConcurrencyKind::SameChannel);
        assert!(plan[0].keep_network);
        assert_eq!(plan[1].band, WifiBand::Ghz5);
        assert!(plan[1].keep_network);
        let last = match plan.last() {
            Some(c) => c,
            None => return Err(NearbyError::Protocol("missing 2.4G fallback".into())),
        };
        assert_eq!(last.frequency_mhz, Some(2437));
        assert!(last.keep_network);
        assert!(plan.iter().all(|c| c.keep_network));
        Ok(())
    }

    #[test]
    fn band5_only_never_silently_adds_24g() -> Result<()> {
        let caps = ax201_like_caps(Some(5180));
        let plan = plan_band_candidates(
            &caps,
            &BandPlanRequest {
                role: P2pRole::P2pGo,
                policy: TransferPolicyMode::Band5Only,
                allow_band_fallback: true,
                allow_temp_disconnect: false,
                prefer_independent_nic: IndependentNicPreference::Auto,
                forced_band: None,
                peer_supports_5ghz: Some(true),
                peer_go_freq_mhz: None,
                peer_history: None,
            },
        )?;
        assert!(plan.iter().all(|c| c.band == WifiBand::Ghz5));
        assert!(plan.iter().all(|c| c.keep_network));

        // Peer without 5 GHz support under Band5Only must fail explicitly.
        assert!(plan_band_candidates(
            &caps,
            &BandPlanRequest {
                role: P2pRole::P2pGo,
                policy: TransferPolicyMode::Band5Only,
                allow_band_fallback: true,
                allow_temp_disconnect: false,
                prefer_independent_nic: IndependentNicPreference::Auto,
                forced_band: None,
                peer_supports_5ghz: Some(false),
                peer_go_freq_mhz: None,
                peer_history: None,
            },
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn receive_client_keeps_network_by_default() -> Result<()> {
        let caps = ax201_like_caps(Some(5180));
        let plan = plan_band_candidates(
            &caps,
            &BandPlanRequest {
                role: P2pRole::P2pClient,
                policy: TransferPolicyMode::Smart,
                allow_band_fallback: true,
                allow_temp_disconnect: false,
                prefer_independent_nic: IndependentNicPreference::Auto,
                forced_band: None,
                peer_supports_5ghz: Some(true),
                peer_go_freq_mhz: Some(5180),
                peer_history: None,
            },
        )?;
        assert_eq!(plan.len(), 1);
        assert!(plan[0].keep_network);
        assert_eq!(plan[0].concurrency_kind, ConcurrencyKind::SameChannel);
        assert_eq!(plan[0].frequency_mhz, Some(5180));
        Ok(())
    }

    #[test]
    fn strict_receive_accepts_omitted_hint_and_rejects_other_band() -> Result<()> {
        let caps = ax201_like_caps(Some(5180));
        let mut req = BandPlanRequest {
            role: P2pRole::P2pClient,
            policy: TransferPolicyMode::Band24Only,
            allow_band_fallback: true,
            allow_temp_disconnect: false,
            prefer_independent_nic: IndependentNicPreference::Auto,
            forced_band: None,
            peer_supports_5ghz: None,
            peer_go_freq_mhz: None,
            peer_history: None,
        };
        let plan = plan_band_candidates(&caps, &req)?;
        assert_eq!(plan[0].band, WifiBand::Ghz2_4);
        assert_eq!(plan[0].frequency_mhz, None);
        req.peer_go_freq_mhz = Some(5180);
        assert!(plan_band_candidates(&caps, &req).is_err());
        Ok(())
    }

    #[test]
    fn peer_band_history_expires_and_respects_keep_network_first() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "ltk-band-hist-{}-{}",
            std::process::id(),
            ltk_core::random_hex_id()?
        ));
        let store = PeerBandHistory::new(&dir);
        store.record_success("7d2b", 2437, Some(4_500_000));
        store.record_failure("7d2b", 5180);
        store.record_failure("7d2b", 5180);
        let rec = match store.get("7d2b") {
            Some(r) => r,
            None => return Err(NearbyError::Protocol("missing record".into())),
        };
        assert_eq!(rec.recent_5g_failures, 2);

        let caps = ax201_like_caps(Some(5180));
        let plan = plan_band_candidates(
            &caps,
            &BandPlanRequest {
                role: P2pRole::P2pGo,
                policy: TransferPolicyMode::KeepNetworkFirst,
                allow_band_fallback: true,
                allow_temp_disconnect: false,
                prefer_independent_nic: IndependentNicPreference::Auto,
                forced_band: None,
                peer_supports_5ghz: Some(true),
                peer_go_freq_mhz: None,
                peer_history: Some(rec),
            },
        )?;
        assert_eq!(plan[0].band, WifiBand::Ghz2_4);
        assert!(plan.iter().any(|c| c.band == WifiBand::Ghz5));

        // After 5 GHz succeeds, failure counter resets.
        store.record_success("7d2b", 5180, Some(30_000_000));
        let updated = match store.get("7d2b") {
            Some(r) => r,
            None => return Err(NearbyError::Protocol("missing updated record".into())),
        };
        assert_eq!(updated.recent_5g_failures, 0);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
