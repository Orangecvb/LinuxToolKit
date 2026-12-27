//! MTA threat model, session binding, consent gates, and privacy redaction (`P8-T02-R08`).

use crate::error::{NearbyError, Result};
use ltk_core::{sha256_hex, TrustedDevice};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Cryptographic identity verification outcome for a peer session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerIdentityStatus {
    /// Verified peer fingerprint matches a saved trusted device entry.
    VerifiedTrusted {
        /// Opaque trusted device ID.
        device_id: String,
    },
    /// Verified peer fingerprint for this session only (not yet trusted long-term).
    VerifiedOneTime {
        /// Lowercase SHA-256 hex fingerprint.
        fingerprint: String,
    },
    /// Peer only offers legacy unauthenticated primitives (e.g. fixed-IV CTR or unverified self-signed cert).
    UnverifiedLegacy {
        /// Documented threat/interoperability gap.
        reason: String,
    },
    /// Fingerprint differs from the previously pinned trusted device (possible MITM).
    Mismatch {
        /// Expected SHA-256 fingerprint.
        expected: String,
        /// Presented SHA-256 fingerprint.
        actual: String,
    },
}

/// Cryptographic binding tying BLE exchange, P2P credentials, and TLS/transport session together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBinding {
    /// Random BLE discovery/handshake nonce (never reused across sessions).
    pub ble_nonce: [u8; 32],
    /// SHA-256 hash of the ephemeral P2P PSK (plaintext PSK is never persisted or logged).
    pub p2p_psk_hash: String,
    /// Optional peer certificate/public-key SHA-256 fingerprint.
    pub peer_fingerprint: Option<String>,
    /// Derived session transcript tag (SHA-256 over nonce + psk hash + fingerprint).
    pub binding_tag: String,
}

impl SessionBinding {
    /// Computes a bound session tag from an ephemeral BLE nonce, P2P secret (zeroized after hash),
    /// and optional verified peer fingerprint.
    pub fn derive(
        ble_nonce: [u8; 32],
        mut p2p_psk: String,
        peer_fingerprint: Option<String>,
    ) -> Self {
        let p2p_psk_hash = sha256_hex(p2p_psk.as_bytes());
        p2p_psk.zeroize();

        let mut material = Vec::with_capacity(32 + 64 + 64);
        material.extend_from_slice(&ble_nonce);
        material.extend_from_slice(p2p_psk_hash.as_bytes());
        if let Some(ref fp) = peer_fingerprint {
            material.extend_from_slice(fp.to_ascii_lowercase().as_bytes());
        } else {
            material.extend_from_slice(b"unverified-no-peer-fp");
        }
        let binding_tag = sha256_hex(&material);
        material.zeroize();

        Self {
            ble_nonce,
            p2p_psk_hash,
            peer_fingerprint: peer_fingerprint.map(|fp| fp.to_ascii_lowercase()),
            binding_tag,
        }
    }
}

/// Explicit per-session policy decision controlling whether an incoming/outgoing session may proceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionSecurityPolicy {
    /// Global master toggle for auto-accept (still requires `VerifiedTrusted` + per-device flag).
    pub global_auto_accept: bool,
    /// Whether config permits offering restricted legacy compatibility mode.
    pub config_allows_legacy_compat: bool,
    /// Explicit per-session user consent for legacy unverified compatibility mode.
    pub session_legacy_compat_approved: bool,
}

/// Evaluates peer identity against the trusted device store and enforces default-deny rules.
pub fn evaluate_peer_identity(
    peer_id: Option<&str>,
    peer_fingerprint: Option<&str>,
    legacy_issue: Option<&str>,
    trusted_devices: &[TrustedDevice],
) -> PeerIdentityStatus {
    if let Some(issue) = legacy_issue {
        return PeerIdentityStatus::UnverifiedLegacy {
            reason: issue.to_string(),
        };
    }
    let Some(fp) = peer_fingerprint.filter(|s| is_valid_sha256_hex(s)) else {
        return PeerIdentityStatus::UnverifiedLegacy {
            reason: "peer did not present a verifiable SHA-256 identity fingerprint".to_string(),
        };
    };
    let fp_lower = fp.to_ascii_lowercase();

    if let Some(pid) = peer_id {
        if let Some(saved) = trusted_devices.iter().find(|d| d.device_id == pid) {
            if saved.identity_fingerprint.to_ascii_lowercase() == fp_lower
                && saved.verified_identity
            {
                return PeerIdentityStatus::VerifiedTrusted {
                    device_id: saved.device_id.clone(),
                };
            }
            return PeerIdentityStatus::Mismatch {
                expected: saved.identity_fingerprint.to_ascii_lowercase(),
                actual: fp_lower,
            };
        }
    }

    if let Some(saved) = trusted_devices
        .iter()
        .find(|d| d.verified_identity && d.identity_fingerprint.to_ascii_lowercase() == fp_lower)
    {
        return PeerIdentityStatus::VerifiedTrusted {
            device_id: saved.device_id.clone(),
        };
    }

    PeerIdentityStatus::VerifiedOneTime {
        fingerprint: fp_lower,
    }
}

/// Checks whether a session may proceed without blocking for a security exception.
///
/// - `Mismatch` is ALWAYS rejected (possible MITM).
/// - `UnverifiedLegacy` is rejected unless BOTH config and per-session explicit consent are true.
/// - Returns `true` if auto-accept is allowed (strictly `VerifiedTrusted` + global & per-device flag).
pub fn authorize_session_start(
    identity: &PeerIdentityStatus,
    policy: SessionSecurityPolicy,
    trusted_devices: &[TrustedDevice],
) -> Result<bool> {
    match identity {
        PeerIdentityStatus::Mismatch { .. } => Err(NearbyError::Security(
            "peer identity fingerprint mismatch against trusted device pin (possible MITM)".into(),
        )),
        PeerIdentityStatus::UnverifiedLegacy { reason } => {
            if !(policy.config_allows_legacy_compat && policy.session_legacy_compat_approved) {
                return Err(NearbyError::Security(format!(
                    "blocked unverified legacy peer by default: {reason}"
                )));
            }
            // Legacy unverified peers can NEVER auto-accept.
            Ok(false)
        }
        PeerIdentityStatus::VerifiedOneTime { .. } => Ok(false),
        PeerIdentityStatus::VerifiedTrusted { device_id } => {
            let device_ok = trusted_devices
                .iter()
                .any(|d| d.device_id == *device_id && d.verified_identity && d.auto_accept);
            Ok(policy.global_auto_accept && device_ok)
        }
    }
}

/// Checks whether a peer identity may be cached as a long-term trusted device.
pub fn can_cache_as_trusted(identity: &PeerIdentityStatus) -> bool {
    matches!(
        identity,
        PeerIdentityStatus::VerifiedTrusted { .. } | PeerIdentityStatus::VerifiedOneTime { .. }
    )
}

/// Returns `true` when `value` is a 64-character hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Redacts a Bluetooth or Wi-Fi MAC address to an opaque session-independent hash prefix.
pub fn redact_mac(mac: &str) -> String {
    let short: String = sha256_hex(mac.trim().to_ascii_lowercase().as_bytes())
        .chars()
        .take(8)
        .collect();
    format!("peer-{short}")
}

/// Strips directory prefixes from a local path before recording in history/logs.
pub fn redact_path_for_history(path: &std::path::Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("<unnamed>")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted_entry(fp: &str, auto_accept: bool) -> TrustedDevice {
        TrustedDevice {
            device_id: "vivo-x100s-1".into(),
            display_name: "vivo X100s".into(),
            vendor: "vivo".into(),
            identity_fingerprint: fp.into(),
            verified_identity: true,
            auto_accept,
            added_at: "2026-12-27T08:00:00Z".into(),
        }
    }

    #[test]
    fn enforces_default_deny_for_unverified_and_mismatch_peers() {
        let fp = "a".repeat(64);
        let fp_other = "b".repeat(64);
        let trusted = vec![trusted_entry(&fp, true)];

        let legacy = evaluate_peer_identity(None, None, Some("fixed-iv ctr"), &trusted);
        assert!(!can_cache_as_trusted(&legacy));
        assert!(authorize_session_start(
            &legacy,
            SessionSecurityPolicy {
                global_auto_accept: true,
                config_allows_legacy_compat: false,
                session_legacy_compat_approved: false,
            },
            &trusted
        )
        .is_err());

        let legacy_consented = authorize_session_start(
            &legacy,
            SessionSecurityPolicy {
                global_auto_accept: true,
                config_allows_legacy_compat: true,
                session_legacy_compat_approved: true,
            },
            &trusted,
        );
        assert!(matches!(legacy_consented, Ok(false)));

        let mismatch =
            evaluate_peer_identity(Some("vivo-x100s-1"), Some(&fp_other), None, &trusted);
        assert!(matches!(mismatch, PeerIdentityStatus::Mismatch { .. }));
        assert!(
            authorize_session_start(&mismatch, SessionSecurityPolicy::default(), &trusted).is_err()
        );

        let verified = evaluate_peer_identity(Some("vivo-x100s-1"), Some(&fp), None, &trusted);
        assert!(can_cache_as_trusted(&verified));
        assert!(matches!(
            authorize_session_start(
                &verified,
                SessionSecurityPolicy {
                    global_auto_accept: true,
                    ..SessionSecurityPolicy::default()
                },
                &trusted
            ),
            Ok(true)
        ));
    }

    #[test]
    fn redacts_mac_and_binds_session() {
        let redacted = redact_mac("AA:BB:CC:DD:EE:FF");
        assert!(redacted.starts_with("peer-"));
        assert!(!redacted.contains("AA:BB"));
        let b1 = SessionBinding::derive([1u8; 32], "secret-psk".into(), Some("c".repeat(64)));
        let b2 = SessionBinding::derive([2u8; 32], "secret-psk".into(), Some("c".repeat(64)));
        assert_ne!(b1.binding_tag, b2.binding_tag);
    }
}
