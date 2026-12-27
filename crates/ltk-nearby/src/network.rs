//! Idempotent transactional Wi-Fi Direct / NetworkManager recovery journal (`P8-T02-R05` / `R06`).
//!
//! Never stores plaintext PSKs, never guesses or wildcard-deletes user connections, and refuses
//! single-NIC disconnect unless the user explicitly approved the risk for the current session.

use crate::error::{NearbyError, Result};
use chrono::Utc;
use ltk_core::{read_file_bounded_nofollow, write_atomic_private};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Maximum size of the network recovery journal (256 KiB).
const MAX_JOURNAL_BYTES: u64 = 256 * 1024;

/// Lifecycle state of a single P2P network transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxState {
    /// Baseline captured; no system network mutations executed yet.
    Planned,
    /// Temporary P2P connection or group created and owned by this session.
    Created,
    /// Session connection active and verified.
    Activated,
    /// Cleanup/rollback currently in progress.
    Restoring,
    /// Session resources removed and baseline verified.
    Restored,
    /// Automatic rollback failed or baseline degraded; manual intervention needed.
    NeedsManualRecovery,
}

/// Captured pre-session network baseline (no credentials or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkBaseline {
    /// Primary Wi-Fi interface name (e.g. `wlp0s20f3`).
    pub wifi_interface: Option<String>,
    /// Previous NetworkManager active connection UUID (if any).
    pub active_connection_uuid: Option<String>,
    /// Previous NetworkManager active connection D-Bus object path.
    pub active_connection_path: Option<String>,
    /// Previous connection name (informational only; cleanup strictly uses UUID/object path).
    pub active_connection_name: Option<String>,
    /// Whether the adapter advertises concurrent STA + P2P support.
    pub supports_concurrent_p2p: bool,
    /// Whether a default route was present before the transaction.
    pub had_default_route: bool,
    /// Snapshot timestamp (RFC 3339).
    pub captured_at: String,
}

/// Ephemeral network resource created and strictly owned by this session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedResource {
    /// Resource type (`nm_connection` or `p2p_group`).
    pub kind: String,
    /// Exact NetworkManager connection UUID (never a wildcard or name guess).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// Exact D-Bus object path created for this session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dbus_path: Option<String>,
}

/// Persistent recovery journal written before every network side effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTransactionJournal {
    /// Journal schema version.
    pub schema_version: u32,
    /// Session ID owning this transaction.
    pub session_id: String,
    /// Current transaction state.
    pub state: TxState,
    /// Pre-session baseline snapshot.
    pub baseline: NetworkBaseline,
    /// Exact session-owned resources created so far.
    pub owned_resources: Vec<OwnedResource>,
    /// Last updated RFC 3339 timestamp.
    pub updated_at: String,
    /// Kernel boot ID at transaction start (prevents rebooting into stale baseline restores).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    /// Real UID that started the transaction (informational ownership record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_uid: Option<u32>,
    /// Diagnostic or recovery failure message (redacted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn current_boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
}

fn current_real_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|uid| uid.parse::<u32>().ok())
}

/// Trait implemented by real NetworkManager/D-Bus rollback executors and unit-test mocks.
pub trait NetworkRollbackExecutor {
    /// Deletes a single session-owned resource strictly identified by UUID or D-Bus object path.
    fn remove_owned(&mut self, resource: &OwnedResource) -> Result<()>;
    /// Verifies whether baseline connectivity (original connection UUID + default route) holds.
    fn verify_baseline(&mut self, baseline: &NetworkBaseline) -> Result<bool>;
}

/// Enforces the single-NIC disconnect guard prior to touching any network interface.
pub fn ensure_network_risk_approved(
    baseline: &NetworkBaseline,
    config_allows_disconnect: bool,
    session_user_consent: bool,
) -> Result<()> {
    if baseline.supports_concurrent_p2p {
        return Ok(());
    }
    if baseline.active_connection_uuid.is_none() {
        return Ok(());
    }
    if config_allows_disconnect && session_user_consent {
        return Ok(());
    }
    Err(NearbyError::Network(
        "refusing Wi-Fi Direct activation: single-NIC concurrency is unverified/unavailable and user has not explicitly approved disconnecting the primary Wi-Fi connection".into(),
    ))
}

/// Persistent manager for transactional P2P network recovery journals.
#[derive(Debug, Clone)]
pub struct JournalStore {
    path: PathBuf,
}

impl JournalStore {
    /// Creates a journal store targeting `state_dir/nearby/network_journal.json`.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join("nearby").join("network_journal.json"),
        }
    }

    /// Returns the journal file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the existing journal if present (with `O_NOFOLLOW` and bounded size).
    pub fn load(&self) -> Result<Option<NetworkTransactionJournal>> {
        let Some(bytes) = read_file_bounded_nofollow(&self.path, MAX_JOURNAL_BYTES)? else {
            return Ok(None);
        };
        let journal: NetworkTransactionJournal = serde_json::from_slice(&bytes)
            .map_err(|err| NearbyError::Network(format!("corrupt network journal: {err}")))?;
        Ok(Some(journal))
    }

    /// Atomically persists `journal` (`0o600`).
    pub fn save(&self, journal: &NetworkTransactionJournal) -> Result<()> {
        let json = serde_json::to_vec_pretty(journal)
            .map_err(|err| NearbyError::Network(err.to_string()))?;
        write_atomic_private(&self.path, &json)?;
        Ok(())
    }

    /// Records a planned transaction prior to any system side effect.
    pub fn begin(
        &self,
        session_id: impl Into<String>,
        baseline: NetworkBaseline,
        config_allows_disconnect: bool,
        session_user_consent: bool,
    ) -> Result<NetworkTransactionJournal> {
        ensure_network_risk_approved(&baseline, config_allows_disconnect, session_user_consent)?;
        if let Some(existing) = self.load()? {
            if !matches!(existing.state, TxState::Restored) {
                return Err(NearbyError::Network(format!(
                    "unfinished network transaction '{}' in state {:?}; run recovery first",
                    existing.session_id, existing.state
                )));
            }
        }
        let journal = NetworkTransactionJournal {
            schema_version: 1,
            session_id: session_id.into(),
            state: TxState::Planned,
            baseline,
            owned_resources: Vec::new(),
            updated_at: Utc::now().to_rfc3339(),
            boot_id: current_boot_id(),
            caller_uid: current_real_uid(),
            note: None,
        };
        self.save(&journal)?;
        Ok(journal)
    }

    /// Records a newly created session-owned resource strictly identified by UUID/D-Bus path.
    pub fn record_owned(
        &self,
        journal: &mut NetworkTransactionJournal,
        resource: OwnedResource,
    ) -> Result<()> {
        if resource.uuid.is_none() && resource.dbus_path.is_none() {
            return Err(NearbyError::Network(
                "refusing to track owned resource without UUID or D-Bus object path".into(),
            ));
        }
        journal.owned_resources.push(resource);
        journal.state = TxState::Created;
        journal.updated_at = Utc::now().to_rfc3339();
        self.save(journal)
    }

    /// Idempotently rolls back only session-owned resources recorded in the journal and checks baseline health.
    pub fn rollback_idempotent(
        &self,
        exec: &mut dyn NetworkRollbackExecutor,
    ) -> Result<Option<NetworkTransactionJournal>> {
        let Some(mut journal) = self.load()? else {
            return Ok(None);
        };
        if journal.state == TxState::Restored {
            return Ok(Some(journal));
        }

        journal.state = TxState::Restoring;
        journal.updated_at = Utc::now().to_rfc3339();
        self.save(&journal)?;

        let mut errors = Vec::new();
        for res in journal.owned_resources.iter().rev() {
            if res.uuid.is_none() && res.dbus_path.is_none() {
                errors.push("skipped untracked resource missing UUID/path".to_string());
                continue;
            }
            if let Err(err) = exec.remove_owned(res) {
                errors.push(err.to_string());
            }
        }

        let same_boot = journal
            .boot_id
            .as_deref()
            .is_none_or(|recorded| current_boot_id().as_deref() == Some(recorded));
        let baseline_ok = if same_boot {
            match exec.verify_baseline(&journal.baseline) {
                Ok(ok) => ok,
                Err(err) => {
                    errors.push(err.to_string());
                    false
                }
            }
        } else {
            // Across a reboot the old baseline connection may no longer be appropriate; only
            // remove transaction-owned resources and never activate a stale connection.
            true
        };

        if errors.is_empty() && baseline_ok {
            journal.state = TxState::Restored;
            journal.owned_resources.clear();
            journal.note = Some(if same_boot {
                "session resources released and baseline verified".into()
            } else {
                "previous-boot session resources released; baseline restore skipped".into()
            });
        } else {
            journal.state = TxState::NeedsManualRecovery;
            journal.note = Some(if errors.is_empty() {
                "baseline network connectivity check failed after cleanup; manual recovery recommended".into()
            } else {
                format!("rollback issues: {}", errors.join("; "))
            });
        }
        journal.updated_at = Utc::now().to_rfc3339();
        self.save(&journal)?;
        Ok(Some(journal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::random_hex_id;

    struct FakeExec {
        removed: Vec<String>,
        baseline_ok: bool,
        baseline_calls: usize,
    }

    impl NetworkRollbackExecutor for FakeExec {
        fn remove_owned(&mut self, resource: &OwnedResource) -> Result<()> {
            if let Some(id) = resource.uuid.as_ref().or(resource.dbus_path.as_ref()) {
                self.removed.push(id.clone());
            }
            Ok(())
        }

        fn verify_baseline(&mut self, _baseline: &NetworkBaseline) -> Result<bool> {
            self.baseline_calls += 1;
            Ok(self.baseline_ok)
        }
    }

    #[test]
    fn guards_single_nic_and_rolls_back_only_owned_uuid_idempotently() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "ltk-nearby-net-{}-{}",
            std::process::id(),
            random_hex_id()?
        ));
        let store = JournalStore::new(&dir);
        let baseline = NetworkBaseline {
            wifi_interface: Some("wlp0s20f3".into()),
            active_connection_uuid: Some("f0d04723-06d1-4e9e-9900-4816d3f8f19a".into()),
            active_connection_path: Some(
                "/org/freedesktop/NetworkManager/ActiveConnection/29".into(),
            ),
            active_connection_name: Some("ahu.dot1x".into()),
            supports_concurrent_p2p: false,
            had_default_route: true,
            captured_at: Utc::now().to_rfc3339(),
        };

        // Single-NIC without explicit consent is refused.
        assert!(store.begin("s1", baseline.clone(), false, false).is_err());

        // With explicit consent, journal is recorded and rollback removes only owned UUID.
        let mut tx = store.begin("s1", baseline, true, true)?;
        store.record_owned(
            &mut tx,
            OwnedResource {
                kind: "nm_connection".into(),
                uuid: Some("11111111-2222-3333-4444-555555555555".into()),
                dbus_path: None,
            },
        )?;
        let mut exec = FakeExec {
            removed: Vec::new(),
            baseline_ok: true,
            baseline_calls: 0,
        };
        let done = store.rollback_idempotent(&mut exec)?;
        assert_eq!(done.as_ref().map(|j| j.state), Some(TxState::Restored));
        assert_eq!(
            exec.removed,
            vec!["11111111-2222-3333-4444-555555555555".to_string()]
        );

        // Second rollback is a safe idempotent no-op.
        let done2 = store.rollback_idempotent(&mut exec)?;
        assert_eq!(done2.as_ref().map(|j| j.state), Some(TxState::Restored));
        assert_eq!(exec.removed.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn previous_boot_journal_never_restores_stale_baseline() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "ltk-nearby-net-boot-{}-{}",
            std::process::id(),
            random_hex_id()?
        ));
        let store = JournalStore::new(&dir);
        let mut journal = NetworkTransactionJournal {
            schema_version: 1,
            session_id: "old-boot-session".into(),
            state: TxState::Created,
            baseline: NetworkBaseline {
                wifi_interface: Some("wlp0s20f3".into()),
                active_connection_uuid: Some("f0d04723-06d1-4e9e-9900-4816d3f8f19a".into()),
                active_connection_path: None,
                active_connection_name: None,
                supports_concurrent_p2p: false,
                had_default_route: true,
                captured_at: Utc::now().to_rfc3339(),
            },
            owned_resources: vec![OwnedResource {
                kind: "nm_connection".into(),
                uuid: Some("11111111-2222-3333-4444-555555555555".into()),
                dbus_path: None,
            }],
            updated_at: Utc::now().to_rfc3339(),
            boot_id: Some("00000000-0000-0000-0000-000000000001".into()),
            caller_uid: Some(1000),
            note: None,
        };
        store.save(&journal)?;
        let mut exec = FakeExec {
            removed: Vec::new(),
            baseline_ok: false,
            baseline_calls: 0,
        };
        let done = store.rollback_idempotent(&mut exec)?;
        assert_eq!(done.as_ref().map(|j| j.state), Some(TxState::Restored));
        assert_eq!(exec.baseline_calls, 0);
        assert_eq!(exec.removed.len(), 1);
        journal.state = TxState::Restored;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
