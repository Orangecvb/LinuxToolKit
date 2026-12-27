//! Bounded, privacy-redacted transfer history storage (`$XDG_DATA_HOME/linuxtoolkit/nearby/history.json`).

use crate::error::{NearbyError, Result};
use crate::protocol::TransferDirection;
use crate::vendor::MtaVendor;
use chrono::Utc;
use ltk_core::{read_file_bounded_nofollow, write_atomic_private};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Maximum history file size (2 MiB).
const MAX_HISTORY_BYTES: u64 = 2 * 1024 * 1024;

/// Single redacted transfer history record (never stores PSK, tokens, MACs, or full local paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    /// Opaque transfer session ID.
    pub session_id: String,
    /// Send or receive.
    pub direction: TransferDirection,
    /// Remote peer redacted label (`peer-<hash8>`).
    pub peer_id: String,
    /// Peer vendor ecosystem.
    pub vendor: MtaVendor,
    /// Base filenames only (directory paths stripped).
    pub file_names: Vec<String>,
    /// Total bytes transferred.
    pub total_bytes: u64,
    /// Terminal outcome (`completed`, `rejected`, `cancelled`, `failed`).
    pub outcome: String,
    /// RFC 3339 completion timestamp.
    pub timestamp: String,
}

/// Persistent history store enforcing `max_entries` cap and `0o600` atomic writes.
#[derive(Debug, Clone)]
pub struct HistoryStore {
    path: PathBuf,
    max_entries: usize,
}

impl HistoryStore {
    /// Creates a store targeting `data_dir/nearby/history.json`.
    pub fn new(data_dir: &Path, max_entries: usize) -> Self {
        Self {
            path: data_dir.join("nearby").join("history.json"),
            max_entries: max_entries.min(2_000),
        }
    }

    /// Loads redacted history entries.
    pub fn list(&self) -> Result<Vec<HistoryEntry>> {
        let Some(bytes) = read_file_bounded_nofollow(&self.path, MAX_HISTORY_BYTES)? else {
            return Ok(Vec::new());
        };
        serde_json::from_slice(&bytes)
            .map_err(|err| NearbyError::Io(format!("corrupt nearby history: {err}")))
    }

    /// Appends one redacted entry while honoring `max_entries`.
    pub fn append(&self, mut entry: HistoryEntry) -> Result<()> {
        if self.max_entries == 0 {
            return Ok(());
        }
        entry.timestamp = Utc::now().to_rfc3339();
        let mut entries = self.list()?;
        entries.push(entry);
        if entries.len() > self.max_entries {
            let drain = entries.len() - self.max_entries;
            entries.drain(0..drain);
        }
        let json =
            serde_json::to_vec_pretty(&entries).map_err(|err| NearbyError::Io(err.to_string()))?;
        write_atomic_private(&self.path, &json)?;
        Ok(())
    }

    /// Clears all stored transfer history.
    pub fn clear(&self) -> Result<()> {
        write_atomic_private(&self.path, b"[]\n")?;
        Ok(())
    }
}
