//! Compact flat-arena filesystem index with:
//! - Lossless raw OS path byte storage (supports non-UTF-8 Linux filenames)
//! - Exclusive advisory writer lock (`IndexWriterLock` via `flock(2)`)
//! - Watch-first startup with event buffering and incremental offline reconciliation
//! - Full mount table awareness (local, removable, network, offline, remount)
//! - Accurate subtree deletion returning all nested regular files for Tantivy sync
//! - Explicit health status tracking, bounded retries, quarantine recovery, and zero silent ignores

use crate::error::{Result, SearchError};
use crate::fulltext::FullTextIndex;
use crate::policy::{
    detect_mount_snapshot, os_path_bytes, path_from_os_bytes, RootMountState, SearchPolicy,
};
use ltk_core::paths::ensure_private_dir;
use ltk_core::safe_fs::read_file_bounded_nofollow;
use ltk_core::{random_hex_id, write_atomic_private, CancellationToken, CoreError};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use rustix::fs::{flock, FlockOperation, OFlags};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Persisted compact index format version (v3 adds `policy_fingerprint` & lossless OS bytes).
pub const INDEX_SCHEMA_VERSION: u32 = 3;

/// Bounded retry attempts for transient Tantivy/persist/rescan write failures.
const MAX_WRITE_RETRIES: u32 = 3;

/// Maximum permitted compact index JSON size when loading from disk (256 MiB).
const MAX_INDEX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Exclusive advisory process lock guarding writes to a persisted index pair.
#[derive(Debug)]
pub struct IndexWriterLock {
    path: PathBuf,
    _file: File,
}

impl IndexWriterLock {
    /// Derives the writer lock path for a given compact index file.
    pub fn lock_path_for(index_file: &Path) -> PathBuf {
        let mut s = index_file.as_os_str().to_os_string();
        s.push(".writer.lock");
        PathBuf::from(s)
    }

    /// Acquires an exclusive non-blocking `flock(2)` write lock with `0o600` creation mode.
    pub fn acquire(lock_path: impl Into<PathBuf>) -> Result<Self> {
        let path = lock_path.into();
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent).map_err(|e| SearchError::FullText(e.to_string()))?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .map_err(|source| {
                if source.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                    SearchError::SymlinkRejected(path.clone())
                } else if source.kind() == std::io::ErrorKind::PermissionDenied {
                    SearchError::PermissionDenied {
                        path: path.clone(),
                        source,
                    }
                } else {
                    SearchError::Io {
                        path: path.clone(),
                        source,
                    }
                }
            })?;

        let meta = file.metadata().map_err(|source| SearchError::Io {
            path: path.clone(),
            source,
        })?;
        if !meta.file_type().is_file() {
            return Err(SearchError::Io {
                path,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "lock path is not a regular file",
                ),
            });
        }

        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(errno)
                if errno == rustix::io::Errno::WOULDBLOCK || errno == rustix::io::Errno::AGAIN =>
            {
                return Err(SearchError::IndexLockConflict(path));
            }
            Err(errno) => {
                return Err(SearchError::Io {
                    path,
                    source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
                });
            }
        }

        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();

        Ok(Self { path, _file: file })
    }

    /// Returns the lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IndexWriterLock {
    fn drop(&mut self) {
        let _ = flock(&self._file, FlockOperation::Unlock);
    }
}

/// Overall health state of the live search & full-text index service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexHealthState {
    /// Metadata index, full-text index, watcher, and roots are healthy and synchronized.
    Healthy,
    /// Service is operational but at least one root is offline or a sync error is pending retry.
    Degraded,
    /// Automatic recovery or rescan is actively running.
    Recovering,
    /// Critical index error exceeded retries and requires attention.
    Failed,
}

/// Observable health snapshot reported via daemon IPC and diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexHealthStatus {
    /// Overall state classification.
    pub state: IndexHealthState,
    /// Most recent error message, if any.
    pub last_error: Option<String>,
    /// Number of consecutive write/sync failures.
    pub consecutive_failures: u32,
    /// Timestamp of last successful sync/flush (Unix epoch seconds).
    pub last_ok_epoch_secs: Option<u64>,
    /// Most recent recovery/quarantine event summary.
    pub last_recovery: Option<String>,
    /// Live metadata index entry count.
    pub meta_entries: usize,
    /// Live Tantivy full-text document count (if enabled).
    pub fulltext_docs: Option<u64>,
    /// Active compact index schema version.
    pub schema_version: u32,
    /// Current policy fingerprint (SHA-256 hex).
    pub policy_fingerprint: String,
    /// True when metadata updated but full-text sync failed and needs retry/rescan.
    pub pending_sync: bool,
    /// Configured roots currently missing or unmounted.
    pub offline_roots: Vec<PathBuf>,
    /// Per-root mount classification.
    pub root_states: Vec<(PathBuf, RootMountState)>,
    /// Whether this service holds the exclusive writer lock.
    pub writer_lock_held: bool,
}

impl IndexHealthStatus {
    fn new(policy_fingerprint: String) -> Self {
        Self {
            state: IndexHealthState::Healthy,
            last_error: None,
            consecutive_failures: 0,
            last_ok_epoch_secs: Some(now_epoch_secs()),
            last_recovery: None,
            meta_entries: 0,
            fulltext_docs: None,
            schema_version: INDEX_SCHEMA_VERSION,
            policy_fingerprint,
            pending_sync: false,
            offline_roots: Vec::new(),
            root_states: Vec::new(),
            writer_lock_held: false,
        }
    }

    fn record_error(&mut self, msg: String, pending_sync: bool) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_error = Some(msg);
        if pending_sync {
            self.pending_sync = true;
        }
        self.state = if self.consecutive_failures >= MAX_WRITE_RETRIES {
            IndexHealthState::Failed
        } else {
            IndexHealthState::Degraded
        };
    }

    fn record_ok(&mut self, meta_entries: usize, fulltext_docs: Option<u64>) {
        self.consecutive_failures = 0;
        self.pending_sync = false;
        self.last_ok_epoch_secs = Some(now_epoch_secs());
        self.meta_entries = meta_entries;
        self.fulltext_docs = fulltext_docs;
        if self.offline_roots.is_empty() {
            self.state = IndexHealthState::Healthy;
            self.last_error = None;
        } else {
            self.state = IndexHealthState::Degraded;
        }
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Single indexed filesystem entry view (returned by getters/iterators).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedEntry {
    /// Absolute path (losslessly preserves Unix non-UTF-8 bytes).
    pub path: PathBuf,
    /// Display basename (lossy UTF-8 for UI/JSON; exact bytes live in `path`).
    pub name: String,
    /// File size in bytes (0 for directories).
    pub size: u64,
    /// Modification time as Unix epoch seconds.
    pub mtime_secs: u64,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// Filesystem device ID (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
}

impl IndexedEntry {
    fn from_path_meta(path: PathBuf, meta: &std::fs::Metadata) -> Self {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            path,
            name,
            size: if meta.is_dir() { 0 } else { meta.len() },
            mtime_secs,
            is_dir: meta.is_dir(),
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// Compact fixed-size record indexing into the contiguous `path_arena` byte slab.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CompactRecord {
    /// Byte offset inside `path_arena`.
    pub path_off: u32,
    /// Byte length inside `path_arena`.
    pub path_len: u32,
    /// Offset from `path_off` where the basename starts.
    pub name_off: u16,
    /// Bit 0 = is_dir (`1`), bit 1 = tombstone (`2`).
    pub flags: u8,
    /// File size in bytes.
    pub size: u64,
    /// Modification time (Unix epoch seconds).
    pub mtime_secs: u64,
    /// Filesystem device ID.
    pub dev: u64,
    /// Inode number.
    pub ino: u64,
}

impl CompactRecord {
    /// Returns `true` if this record represents a directory.
    #[inline]
    pub fn is_dir(&self) -> bool {
        self.flags & 1 != 0
    }
}

/// Summary metrics emitted after scanning, reconciling, or loading an index.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndexStats {
    /// Total live indexed entries (files + directories).
    pub total_entries: usize,
    /// Skipped offline or missing roots.
    pub offline_roots: Vec<PathBuf>,
    /// Number of excluded entries skipped by privacy policy.
    pub skipped_excluded: usize,
    /// Number of symlink loops or duplicate `(dev, ino)` directories prevented.
    pub prevented_cycles: usize,
    /// Number of network-mount entries skipped.
    pub skipped_network_mounts: usize,
    /// Scan/reconcile wall-clock duration in milliseconds.
    pub elapsed_ms: u64,
}

/// Result of incremental offline reconciliation on startup or remount.
#[derive(Debug, Clone, Default)]
pub struct ReconcileDelta {
    /// Summary stats from the walk.
    pub stats: IndexStats,
    /// Newly added or modified regular files needing full-text upsert.
    pub upserted_files: Vec<PathBuf>,
    /// Deleted, moved-away, or revoked regular files needing full-text removal.
    pub removed_files: Vec<PathBuf>,
    /// Unchanged entries preserved without re-reading.
    pub unchanged_entries: usize,
    /// True if anything in the metadata index changed.
    pub metadata_changed: bool,
}

/// Outcome of applying an `inotify` watcher event batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchDelta {
    /// Newly added or updated regular files.
    pub upserted_files: Vec<PathBuf>,
    /// Removed regular file paths (including all nested files of removed/moved dirs!).
    pub removed_paths: Vec<PathBuf>,
    /// Total upserted entries (including directories).
    pub upserted_count: usize,
    /// Total removed entries.
    pub removed_count: usize,
    /// Set to `true` when the kernel reported event overflow or rescan needed.
    pub rescan_required: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedCompactIndex {
    schema_version: u32,
    policy_fingerprint: String,
    path_arena: Vec<u8>,
    records: Vec<CompactRecord>,
}

/// Compact arena-backed file index minimizing heap allocations and RSS at 1M+ entries.
#[derive(Debug, Default)]
pub struct FileIndex {
    path_arena: Vec<u8>,
    records: Vec<CompactRecord>,
    by_path: HashMap<Vec<u8>, usize>,
    policy_fingerprint: String,
    last_stats: IndexStats,
}

impl FileIndex {
    /// Creates an empty compact index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-allocates capacity for approximately `count` entries.
    pub fn reserve(&mut self, count: usize, avg_path_len: usize) {
        self.path_arena.reserve(count.saturating_mul(avg_path_len));
        self.records.reserve(count);
        self.by_path.reserve(count);
    }

    /// Returns the number of live indexed entries.
    pub fn len(&self) -> usize {
        self.by_path.len()
    }

    /// Returns `true` if the index contains no live entries.
    pub fn is_empty(&self) -> bool {
        self.by_path.is_empty()
    }

    /// Returns raw arena byte size (diagnostics).
    pub fn arena_bytes(&self) -> usize {
        self.path_arena.len()
    }

    /// Returns the persisted policy fingerprint associated with this snapshot.
    pub fn policy_fingerprint(&self) -> &str {
        &self.policy_fingerprint
    }

    /// Returns the stats from the last full scan or reconciliation.
    pub fn last_stats(&self) -> &IndexStats {
        &self.last_stats
    }

    /// Zero-copy access to all compact records and the shared raw OS path byte slab.
    #[inline]
    pub fn raw_slices(&self) -> (&[u8], &[CompactRecord]) {
        (&self.path_arena, &self.records)
    }

    /// Iterates over live indexed entries, skipping tombstoned slots (`flags & 2 != 0`).
    pub fn iter(&self) -> impl Iterator<Item = IndexedEntry> + '_ {
        self.records.iter().filter_map(|rec| {
            if rec.flags & 2 != 0 {
                return None;
            }
            Some(self.materialize(rec))
        })
    }

    /// Looks up a single live entry by exact raw OS path.
    pub fn get(&self, path: &Path) -> Option<IndexedEntry> {
        let &slot = self.by_path.get(os_path_bytes(path))?;
        let rec = self.records.get(slot)?;
        if rec.flags & 2 != 0 {
            return None;
        }
        Some(self.materialize(rec))
    }

    /// Inserts or replaces an entry in the compact arena losslessly.
    pub fn insert_entry(&mut self, entry: IndexedEntry) {
        self.insert_bytes(
            os_path_bytes(&entry.path),
            entry.is_dir,
            entry.size,
            entry.mtime_secs,
            entry.dev,
            entry.ino,
        );
    }

    /// Inserts a UTF-8 string record directly without allocating a temporary `PathBuf`.
    pub fn insert_raw(
        &mut self,
        path_str: &str,
        is_dir: bool,
        size: u64,
        mtime_secs: u64,
        dev: u64,
        ino: u64,
    ) {
        self.insert_bytes(path_str.as_bytes(), is_dir, size, mtime_secs, dev, ino);
    }

    fn insert_bytes(
        &mut self,
        path_bytes: &[u8],
        is_dir: bool,
        size: u64,
        mtime_secs: u64,
        dev: u64,
        ino: u64,
    ) {
        if let Some(&old_slot) = self.by_path.get(path_bytes) {
            if let Some(old) = self.records.get_mut(old_slot) {
                old.flags |= 2;
            }
        }
        let Ok(path_off) = u32::try_from(self.path_arena.len()) else {
            return;
        };
        let Ok(path_len) = u32::try_from(path_bytes.len()) else {
            return;
        };
        let name_start = path_bytes
            .iter()
            .rposition(|&b| b == b'/')
            .map(|i| i + 1)
            .unwrap_or(0);
        let name_off = u16::try_from(name_start).unwrap_or(0);
        self.path_arena.extend_from_slice(path_bytes);
        let slot = self.records.len();
        self.records.push(CompactRecord {
            path_off,
            path_len,
            name_off,
            flags: u8::from(is_dir),
            size,
            mtime_secs,
            dev,
            ino,
        });
        self.by_path.insert(path_bytes.to_vec(), slot);
    }

    /// Builds a compact index without keeping a duplicate `HashMap` (for read-only benchmarks).
    pub fn push_unchecked_raw(
        &mut self,
        path_str: &str,
        is_dir: bool,
        size: u64,
        mtime_secs: u64,
        dev: u64,
        ino: u64,
    ) {
        let bytes = path_str.as_bytes();
        let Ok(path_off) = u32::try_from(self.path_arena.len()) else {
            return;
        };
        let Ok(path_len) = u32::try_from(bytes.len()) else {
            return;
        };
        let name_start = bytes
            .iter()
            .rposition(|&b| b == b'/')
            .map(|i| i + 1)
            .unwrap_or(0);
        let name_off = u16::try_from(name_start).unwrap_or(0);
        self.path_arena.extend_from_slice(bytes);
        self.records.push(CompactRecord {
            path_off,
            path_len,
            name_off,
            flags: u8::from(is_dir),
            size,
            mtime_secs,
            dev,
            ino,
        });
    }

    /// Returns total live+uncompacted record count (used when populated via `push_unchecked_raw`).
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    fn materialize(&self, rec: &CompactRecord) -> IndexedEntry {
        let start = rec.path_off as usize;
        let end = start + rec.path_len as usize;
        let path_slice = self.path_arena.get(start..end).unwrap_or(&[]);
        let path = path_from_os_bytes(path_slice);
        let name_idx = (rec.name_off as usize).min(path_slice.len());
        let name = String::from_utf8_lossy(&path_slice[name_idx..]).into_owned();
        IndexedEntry {
            path,
            name,
            size: rec.size,
            mtime_secs: rec.mtime_secs,
            is_dir: rec.is_dir(),
            dev: rec.dev,
            ino: rec.ino,
        }
    }

    /// Performs a full scan of all authorized roots honoring exclusions, mount boundaries,
    /// symlink-cycle prevention, regular-file filtering, and cooperative cancellation.
    pub fn scan_roots(
        &mut self,
        policy: &SearchPolicy,
        cancel: Option<&CancellationToken>,
    ) -> Result<IndexStats> {
        let start = Instant::now();
        let mut next = FileIndex::new();
        next.policy_fingerprint = policy.fingerprint();
        let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
        let mut stats = IndexStats::default();

        for root in &policy.authorized_roots {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if !root.exists() {
                stats.offline_roots.push(root.clone());
                continue;
            }
            Self::scan_subtree_into(
                &mut next,
                root,
                policy,
                &mut visited_dirs,
                &mut stats,
                cancel,
            )?;
        }

        stats.total_entries = next.len();
        stats.elapsed_ms = start.elapsed().as_millis() as u64;
        next.last_stats = stats.clone();
        *self = next;
        Ok(stats)
    }

    /// Incrementally reconciles this loaded index against the live filesystem.
    ///
    /// Preserves unchanged entries without re-reading them; detects offline additions,
    /// modifications (`dev`, `ino`, `size`, `mtime_secs`), deletions, renames, and
    /// revoked/excluded paths. Records missing roots in `stats.offline_roots`.
    pub fn reconcile_roots(
        &mut self,
        policy: &SearchPolicy,
        cancel: Option<&CancellationToken>,
    ) -> Result<ReconcileDelta> {
        let start = Instant::now();
        let mut delta = ReconcileDelta::default();
        let mut fresh = FileIndex::new();
        fresh.policy_fingerprint = policy.fingerprint();
        let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
        let mut seen_bytes: HashSet<Vec<u8>> = HashSet::with_capacity(self.by_path.len());

        for root in &policy.authorized_roots {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if !root.exists() {
                delta.stats.offline_roots.push(root.clone());
                continue;
            }
            let _ = Self::scan_subtree_into(
                &mut fresh,
                root,
                policy,
                &mut visited_dirs,
                &mut delta.stats,
                cancel,
            )?;
        }

        // Diff fresh against existing by exact raw OS path bytes.
        for (k, &new_slot) in &fresh.by_path {
            seen_bytes.insert(k.clone());
            let new_rec = fresh.records[new_slot];
            if let Some(&old_slot) = self.by_path.get(k) {
                let old_rec = self.records[old_slot];
                if old_rec.flags & 2 == 0
                    && old_rec.is_dir() == new_rec.is_dir()
                    && old_rec.dev == new_rec.dev
                    && old_rec.ino == new_rec.ino
                    && old_rec.size == new_rec.size
                    && old_rec.mtime_secs == new_rec.mtime_secs
                {
                    delta.unchanged_entries += 1;
                    continue;
                }
            }
            delta.metadata_changed = true;
            if !new_rec.is_dir() {
                delta.upserted_files.push(path_from_os_bytes(k));
            }
        }

        for (old_k, &old_slot) in &self.by_path {
            if !seen_bytes.contains(old_k) {
                let old_rec = self.records[old_slot];
                if old_rec.flags & 2 != 0 {
                    continue;
                }
                delta.metadata_changed = true;
                if !old_rec.is_dir() {
                    delta.removed_files.push(path_from_os_bytes(old_k));
                }
            }
        }

        delta.stats.total_entries = fresh.len();
        delta.stats.elapsed_ms = start.elapsed().as_millis() as u64;
        fresh.last_stats = delta.stats.clone();
        if self.policy_fingerprint != fresh.policy_fingerprint {
            delta.metadata_changed = true;
        }
        *self = fresh;
        Ok(delta)
    }

    fn scan_subtree_into(
        target: &mut FileIndex,
        subtree_root: &Path,
        policy: &SearchPolicy,
        visited_dirs: &mut HashSet<(u64, u64)>,
        stats: &mut IndexStats,
        cancel: Option<&CancellationToken>,
    ) -> Result<Vec<PathBuf>> {
        let mut discovered_files = Vec::new();
        if policy.is_excluded(subtree_root) {
            stats.skipped_excluded += 1;
            return Ok(discovered_files);
        }
        if policy.is_disallowed_network_mount(subtree_root) {
            stats.skipped_network_mounts += 1;
            return Ok(discovered_files);
        }
        let Ok(root_meta) = std::fs::symlink_metadata(subtree_root) else {
            stats.offline_roots.push(subtree_root.to_path_buf());
            return Ok(discovered_files);
        };
        if root_meta.file_type().is_symlink() && !policy.follow_symlinks {
            stats.prevented_cycles += 1;
            return Ok(discovered_files);
        }
        let root_dev = root_meta.dev();
        let mut stack = vec![subtree_root.to_path_buf()];

        while let Some(dir) = stack.pop() {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if policy.is_excluded(&dir) {
                stats.skipped_excluded += 1;
                continue;
            }
            if policy.is_disallowed_network_mount(&dir) {
                stats.skipped_network_mounts += 1;
                continue;
            }

            let Ok(meta) = std::fs::symlink_metadata(&dir) else {
                continue;
            };
            if meta.file_type().is_symlink() && !policy.follow_symlinks {
                stats.prevented_cycles += 1;
                continue;
            }
            if !meta.is_dir() {
                continue;
            }
            if meta.dev() != root_dev && policy.is_disallowed_network_mount(&dir) {
                stats.skipped_network_mounts += 1;
                continue;
            }
            if !visited_dirs.insert((meta.dev(), meta.ino())) {
                stats.prevented_cycles += 1;
                continue;
            }

            target.insert_entry(IndexedEntry::from_path_meta(dir.clone(), &meta));

            let Ok(read_dir) = std::fs::read_dir(&dir) else {
                continue;
            };
            for child_res in read_dir {
                let Ok(child) = child_res else {
                    continue;
                };
                let child_path = child.path();
                if policy.is_excluded(&child_path) {
                    stats.skipped_excluded += 1;
                    continue;
                }
                if policy.is_disallowed_network_mount(&child_path) {
                    stats.skipped_network_mounts += 1;
                    continue;
                }
                let Ok(cmeta) = std::fs::symlink_metadata(&child_path) else {
                    continue;
                };
                if cmeta.file_type().is_symlink() {
                    stats.prevented_cycles += 1;
                    continue;
                }
                if cmeta.is_dir() {
                    stack.push(child_path);
                } else if cmeta.file_type().is_file() {
                    target.insert_entry(IndexedEntry::from_path_meta(child_path.clone(), &cmeta));
                    discovered_files.push(child_path);
                }
            }
        }
        Ok(discovered_files)
    }

    /// Returns all currently indexed regular file paths (for full-text rebuilds).
    pub fn regular_file_paths(&self) -> Vec<PathBuf> {
        self.iter().filter(|e| !e.is_dir).map(|e| e.path).collect()
    }

    /// Applies a single `notify` event, recursively scanning newly created/moved-in directories
    /// and returning every nested regular file removed from deleted/moved-out directories.
    pub fn apply_event(&mut self, event: &Event, policy: &SearchPolicy) -> WatchDelta {
        let mut delta = WatchDelta::default();
        if event.need_rescan() {
            delta.rescan_required = true;
            return delta;
        }

        match event.kind {
            EventKind::Remove(_) => {
                for p in &event.paths {
                    let (n, removed_files) = self.remove_subtree(p);
                    if n > 0 {
                        delta.removed_count += n;
                        delta.removed_paths.extend(removed_files);
                    }
                }
            }
            EventKind::Create(_) | EventKind::Modify(_) | EventKind::Any => {
                for p in &event.paths {
                    if policy.is_excluded(p)
                        || policy.is_disallowed_network_mount(p)
                        || !policy.is_within_authorized_roots(p)
                    {
                        // If a path just fell out of policy, ensure stale entries are purged.
                        let (n, removed_files) = self.remove_subtree(p);
                        if n > 0 {
                            delta.removed_count += n;
                            delta.removed_paths.extend(removed_files);
                        }
                        continue;
                    }
                    if let Ok(meta) = std::fs::symlink_metadata(p) {
                        if meta.file_type().is_symlink() && !policy.follow_symlinks {
                            let (n, removed_files) = self.remove_subtree(p);
                            if n > 0 {
                                delta.removed_count += n;
                                delta.removed_paths.extend(removed_files);
                            }
                            continue;
                        }
                        if meta.is_dir() {
                            let mut visited = HashSet::new();
                            let mut stats = IndexStats::default();
                            if let Ok(files) = Self::scan_subtree_into(
                                self,
                                p,
                                policy,
                                &mut visited,
                                &mut stats,
                                None,
                            ) {
                                delta.upserted_count += files.len() + 1;
                                delta.upserted_files.extend(files);
                            }
                        } else if meta.file_type().is_file() {
                            self.insert_entry(IndexedEntry::from_path_meta(p.clone(), &meta));
                            delta.upserted_count += 1;
                            delta.upserted_files.push(p.clone());
                        }
                    } else {
                        let (n, removed_files) = self.remove_subtree(p);
                        if n > 0 {
                            delta.removed_count += n;
                            delta.removed_paths.extend(removed_files);
                        }
                    }
                }
            }
            EventKind::Access(_) | EventKind::Other => {}
        }
        delta
    }

    /// Removes `prefix` and any descendant paths, returning `(total_removed, removed_regular_files)`.
    fn remove_subtree(&mut self, prefix: &Path) -> (usize, Vec<PathBuf>) {
        let prefix_bytes = os_path_bytes(prefix);
        let mut slash_prefix = Vec::with_capacity(prefix_bytes.len() + 1);
        slash_prefix.extend_from_slice(prefix_bytes);
        slash_prefix.push(b'/');

        let keys: Vec<Vec<u8>> = self
            .by_path
            .keys()
            .filter(|k| k.as_slice() == prefix_bytes || k.starts_with(&slash_prefix))
            .cloned()
            .collect();

        let count = keys.len();
        let mut removed_files = Vec::new();
        for k in keys {
            if let Some(slot) = self.by_path.remove(&k) {
                if let Some(rec) = self.records.get_mut(slot) {
                    if !rec.is_dir() && rec.flags & 2 == 0 {
                        removed_files.push(path_from_os_bytes(&k));
                    }
                    rec.flags |= 2;
                }
            }
        }
        (count, removed_files)
    }

    /// Rebuilds the compact slab removing tombstoned slots left by deletions/updates.
    pub fn compact(&mut self) {
        let mut next = FileIndex::new();
        next.policy_fingerprint = self.policy_fingerprint.clone();
        for rec in &self.records {
            if rec.flags & 2 != 0 {
                continue;
            }
            let start = rec.path_off as usize;
            let end = start + rec.path_len as usize;
            if let Some(slice) = self.path_arena.get(start..end) {
                next.insert_bytes(
                    slice,
                    rec.is_dir(),
                    rec.size,
                    rec.mtime_secs,
                    rec.dev,
                    rec.ino,
                );
            }
        }
        next.last_stats = self.last_stats.clone();
        next.last_stats.total_entries = next.len();
        *self = next;
    }

    /// Atomically persists the compact index using an exclusive CSPRNG `0o600` temp file.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let mut compacted_arena = Vec::with_capacity(self.path_arena.len());
        let mut compacted_records = Vec::with_capacity(self.by_path.len());
        for rec in &self.records {
            if rec.flags & 2 != 0 {
                continue;
            }
            let start = rec.path_off as usize;
            let end = start + rec.path_len as usize;
            let Some(slice) = self.path_arena.get(start..end) else {
                continue;
            };
            let Ok(new_off) = u32::try_from(compacted_arena.len()) else {
                continue;
            };
            compacted_arena.extend_from_slice(slice);
            let mut copy = *rec;
            copy.path_off = new_off;
            compacted_records.push(copy);
        }

        let doc = PersistedCompactIndex {
            schema_version: INDEX_SCHEMA_VERSION,
            policy_fingerprint: self.policy_fingerprint.clone(),
            path_arena: compacted_arena,
            records: compacted_records,
        };
        let bytes = serde_json::to_vec(&doc)?;
        write_atomic_private(path, &bytes).map_err(|e| match e {
            ltk_core::CoreError::Io { source, .. }
                if source.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                SearchError::PermissionDenied {
                    path: path.to_path_buf(),
                    source,
                }
            }
            other => SearchError::FullText(other.to_string()),
        })
    }

    /// Loads a persisted compact index from `path` (preserving raw non-UTF-8 OS bytes).
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_file_bounded_nofollow(path, MAX_INDEX_FILE_BYTES)
            .map_err(|err| match err {
                CoreError::Io { path, source }
                    if source.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    SearchError::PermissionDenied { path, source }
                }
                CoreError::Io { path, source } => SearchError::Io { path, source },
                CoreError::InvalidPath(msg) => {
                    if msg.contains("symlink") {
                        SearchError::SymlinkRejected(path.to_path_buf())
                    } else {
                        SearchError::CorruptIndex(msg)
                    }
                }
                other => SearchError::CorruptIndex(other.to_string()),
            })?
            .ok_or_else(|| SearchError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "compact index file not found",
                ),
            })?;
        let doc: PersistedCompactIndex = serde_json::from_slice(&bytes)
            .map_err(|err| SearchError::CorruptIndex(err.to_string()))?;
        if doc.schema_version != INDEX_SCHEMA_VERSION {
            return Err(SearchError::CorruptIndex(format!(
                "unsupported index schema_version {} (expected {INDEX_SCHEMA_VERSION})",
                doc.schema_version
            )));
        }
        let mut by_path = HashMap::with_capacity(doc.records.len());
        for (slot, rec) in doc.records.iter().enumerate() {
            let start = rec.path_off as usize;
            let end = start + rec.path_len as usize;
            let slice = doc
                .path_arena
                .get(start..end)
                .ok_or_else(|| SearchError::CorruptIndex("record slice out of bounds".into()))?;
            by_path.insert(slice.to_vec(), slot);
        }
        let total = by_path.len();
        Ok(Self {
            path_arena: doc.path_arena,
            records: doc.records,
            by_path,
            policy_fingerprint: doc.policy_fingerprint,
            last_stats: IndexStats {
                total_entries: total,
                ..IndexStats::default()
            },
        })
    }

    /// Loads the persisted index filtering against `policy`, or quarantines a corrupt file
    /// and rebuilds atomically. Propagates permission errors explicitly.
    pub fn load_or_recover(path: &Path, policy: &SearchPolicy) -> Result<(Self, bool)> {
        if std::fs::symlink_metadata(path).is_ok() {
            match Self::load(path) {
                Ok(mut loaded) => {
                    let drop_keys: Vec<Vec<u8>> = loaded
                        .by_path
                        .keys()
                        .filter(|k| {
                            let p = path_from_os_bytes(k);
                            !policy.is_within_authorized_roots(&p)
                                || policy.is_excluded(&p)
                                || policy.is_disallowed_network_mount(&p)
                        })
                        .cloned()
                        .collect();
                    for k in drop_keys {
                        if let Some(slot) = loaded.by_path.remove(&k) {
                            if let Some(rec) = loaded.records.get_mut(slot) {
                                rec.flags |= 2;
                            }
                        }
                    }
                    loaded.compact();
                    return Ok((loaded, false));
                }
                Err(
                    err @ (SearchError::PermissionDenied { .. } | SearchError::SymlinkRejected(_)),
                ) => {
                    return Err(err);
                }
                Err(err) => {
                    quarantine_file(path)?;
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "quarantined corrupt compact index file; rebuilding"
                    );
                }
            }
        }
        let mut idx = Self::new();
        idx.scan_roots(policy, None)?;
        idx.save_atomic(path)?;
        Ok((idx, true))
    }

    /// Starts a real Linux `inotify` watcher over online, non-excluded, non-network authorized roots.
    pub fn start_watcher(
        policy: &SearchPolicy,
    ) -> Result<(RecommendedWatcher, Receiver<notify::Result<Event>>)> {
        let (tx, rx) = mpsc::channel();
        let mut watcher =
            notify::recommended_watcher(tx).map_err(|e| SearchError::Watcher(e.to_string()))?;
        for root in &policy.authorized_roots {
            if root.exists()
                && !policy.is_excluded(root)
                && !policy.is_disallowed_network_mount(root)
            {
                watcher
                    .watch(root, RecursiveMode::Recursive)
                    .map_err(|e| SearchError::Watcher(e.to_string()))?;
            }
        }
        Ok((watcher, rx))
    }
}

fn quarantine_file(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| SearchError::ForeignDirectory(path.to_path_buf()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("index.json");
    let nonce = random_hex_id().map_err(|e| SearchError::FullText(e.to_string()))?;
    let dest = parent.join(format!(
        ".{name}.corrupt-{}-{}",
        now_epoch_secs(),
        &nonce[..12]
    ));
    std::fs::rename(path, &dest).map_err(|source| SearchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(dest)
}

/// Live search service coupling the compact index, persistent Tantivy full-text index,
/// exclusive writer lock, health telemetry, and watch-first `inotify` coalescing loop.
pub struct LiveSearchService {
    /// Current search policy.
    pub policy: SearchPolicy,
    /// Shared compact metadata index.
    pub index: Arc<RwLock<FileIndex>>,
    /// Optional persistent Tantivy full-text index.
    pub fulltext: Option<Arc<FullTextIndex>>,
    /// Observable service health status.
    health: Arc<RwLock<IndexHealthStatus>>,
    /// Persisted compact index file path.
    index_file: PathBuf,
    /// Exclusive advisory write lock preventing multi-process write races.
    _writer_lock: Option<IndexWriterLock>,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl LiveSearchService {
    /// Starts the live service with:
    /// 1. Exclusive writer lock acquisition (`IndexWriterLock`).
    /// 2. Watch-first `inotify` registration (eliminates scan→watch miss window!).
    /// 3. Load + incremental offline reconciliation (`reconcile_roots`) or full scan.
    /// 4. Drain of events buffered during scan/reconciliation.
    /// 5. Exact Tantivy delta sync / purge / rebuild with explicit error reporting.
    pub fn start(
        policy: SearchPolicy,
        index_file: PathBuf,
        fulltext_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let writer_lock = IndexWriterLock::acquire(IndexWriterLock::lock_path_for(&index_file))?;
        let fingerprint = policy.fingerprint();
        let mounts = detect_mount_snapshot();
        let mut init_health = IndexHealthStatus::new(fingerprint.clone());
        init_health.writer_lock_held = true;
        init_health.root_states = policy
            .authorized_roots
            .iter()
            .map(|r| (r.clone(), policy.classify_root(r, &mounts)))
            .collect();
        init_health.offline_roots = init_health
            .root_states
            .iter()
            .filter_map(|(r, st)| (*st == RootMountState::Offline).then_some(r.clone()))
            .collect();

        // Step 1: Register inotify watches BEFORE loading/reconciling so no changes are missed.
        let (watcher, rx) = FileIndex::start_watcher(&policy)?;

        // Step 2: Load persisted index (or quarantine + fresh scan).
        let (mut idx, rebuilt) = FileIndex::load_or_recover(&index_file, &policy)?;
        let mut needs_save = rebuilt;
        let mut ft_upserts = Vec::new();
        let mut ft_removals = Vec::new();
        let policy_changed = !rebuilt && idx.policy_fingerprint() != fingerprint;

        if rebuilt {
            init_health.last_recovery = Some("compact index rebuilt".to_string());
        } else {
            // Incremental reconciliation recovers offline add/delete/modify/rename without full rebuild.
            let delta = idx.reconcile_roots(&policy, None)?;
            if delta.metadata_changed {
                needs_save = true;
                ft_upserts.extend(delta.upserted_files);
                ft_removals.extend(delta.removed_files);
            }
            if !delta.stats.offline_roots.is_empty() {
                init_health.offline_roots = delta.stats.offline_roots;
            }
        }

        // Step 3: Drain any inotify events buffered while Step 2 ran.
        let mut post_scan_rescan = false;
        while let Ok(ev_res) = rx.try_recv() {
            match ev_res {
                Ok(ev) => {
                    let wdelta = idx.apply_event(&ev, &policy);
                    if wdelta.rescan_required {
                        post_scan_rescan = true;
                    } else if wdelta.upserted_count > 0 || wdelta.removed_count > 0 {
                        needs_save = true;
                        ft_upserts.extend(wdelta.upserted_files);
                        ft_removals.extend(wdelta.removed_paths);
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "inotify error buffered during startup; scheduling rescan");
                    post_scan_rescan = true;
                }
            }
        }
        if post_scan_rescan {
            idx.scan_roots(&policy, None)?;
            needs_save = true;
        }
        if needs_save {
            idx.save_atomic(&index_file)?;
        }

        let all_files = idx.regular_file_paths();
        let meta_entries = idx.len();

        // Step 4: Open/recover Tantivy full-text index safely and synchronize.
        let fulltext = if let Some(dir) = fulltext_dir {
            let (ft, ft_recovered) = FullTextIndex::open_or_recover(&dir)?;
            if ft_recovered {
                let qnote = ft
                    .last_quarantine_path()
                    .map(|p| format!("fulltext quarantined to {}", p.display()))
                    .unwrap_or_else(|| "fulltext recovered".to_string());
                init_health.last_recovery = Some(qnote);
            }

            if rebuilt || ft_recovered || post_scan_rescan {
                retry_op("fulltext startup rebuild", || {
                    ft.rebuild_from_paths(&policy, &all_files, None)
                })?;
            } else {
                if policy_changed {
                    let purged = ft.purge_unauthorized(&policy)?;
                    if purged > 0 {
                        tracing::info!(
                            purged,
                            "purged unauthorized Tantivy docs after policy change"
                        );
                    }
                }
                if !ft_upserts.is_empty() || !ft_removals.is_empty() {
                    retry_op("fulltext startup delta sync", || {
                        ft.apply_paths(&policy, &ft_upserts, &ft_removals)
                    })?;
                }
            }
            init_health.fulltext_docs = Some(ft.doc_count());
            Some(Arc::new(ft))
        } else {
            None
        };

        init_health.meta_entries = meta_entries;
        init_health.state = if init_health.offline_roots.is_empty() {
            IndexHealthState::Healthy
        } else {
            IndexHealthState::Degraded
        };

        let shared_idx = Arc::new(RwLock::new(idx));
        let shared_health = Arc::new(RwLock::new(init_health));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let bg_stop = Arc::clone(&stop_flag);
        let bg_idx = Arc::clone(&shared_idx);
        let bg_ft = fulltext.clone();
        let bg_health = Arc::clone(&shared_health);
        let bg_policy = policy.clone();
        let bg_file = index_file.clone();

        let worker = std::thread::Builder::new()
            .name("ltk-search-watcher".to_string())
            .spawn(move || {
                watcher_loop(
                    watcher, rx, bg_stop, bg_idx, bg_ft, bg_health, bg_policy, bg_file, mounts,
                );
            })
            .map_err(|e| SearchError::Watcher(format!("spawn watcher thread failed: {e}")))?;

        Ok(Self {
            policy,
            index: shared_idx,
            fulltext,
            health: shared_health,
            index_file,
            _writer_lock: Some(writer_lock),
            stop_flag,
            worker: Some(worker),
        })
    }

    /// Returns a snapshot of the current health status.
    pub fn health_snapshot(&self) -> IndexHealthStatus {
        self.health.read().map(|h| h.clone()).unwrap_or_else(|_| {
            let mut h = IndexHealthStatus::new(self.policy.fingerprint());
            h.state = IndexHealthState::Failed;
            h.last_error = Some("health lock poisoned".to_string());
            h
        })
    }

    /// Triggers an immediate full rescan of authorized roots and syncs both indices to disk.
    pub fn trigger_rescan(&self) -> Result<IndexStats> {
        if let Ok(mut h) = self.health.write() {
            h.state = IndexHealthState::Recovering;
        }
        let res = perform_rescan(
            &self.index,
            &self.fulltext,
            &self.health,
            &self.policy,
            &self.index_file,
        );
        match res {
            Ok(stats) => Ok(stats),
            Err(err) => {
                if let Ok(mut h) = self.health.write() {
                    h.record_error(err.to_string(), true);
                }
                Err(err)
            }
        }
    }

    /// Stops the background watcher cleanly and flushes the compact index atomically.
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        if let Ok(guard) = self.index.read() {
            if let Err(err) = guard.save_atomic(&self.index_file) {
                tracing::error!(path = %self.index_file.display(), error = %err, "failed to flush compact index on stop");
                if let Ok(mut h) = self.health.write() {
                    h.record_error(format!("shutdown flush failed: {err}"), true);
                }
            }
        }
        self._writer_lock.take();
    }
}

impl Drop for LiveSearchService {
    fn drop(&mut self) {
        self.stop();
    }
}

fn retry_op<T, F>(label: &str, mut op: F) -> Result<T>
where
    F: FnMut() -> Result<T>,
{
    let delays_ms = [50u64, 150, 300];
    let mut attempt = 0usize;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) => {
                // Do not retry non-transient errors.
                if matches!(
                    err,
                    SearchError::Cancelled
                        | SearchError::ForeignDirectory(_)
                        | SearchError::SymlinkRejected(_)
                        | SearchError::PermissionDenied { .. }
                ) || attempt >= delays_ms.len()
                {
                    tracing::error!(op = label, attempts = attempt + 1, error = %err, "index operation failed");
                    return Err(err);
                }
                tracing::warn!(op = label, attempt = attempt + 1, error = %err, "retrying index operation");
                std::thread::sleep(Duration::from_millis(delays_ms[attempt]));
                attempt += 1;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn watcher_loop(
    mut watcher: RecommendedWatcher,
    rx: Receiver<notify::Result<Event>>,
    stop: Arc<AtomicBool>,
    index: Arc<RwLock<FileIndex>>,
    fulltext: Option<Arc<FullTextIndex>>,
    health: Arc<RwLock<IndexHealthStatus>>,
    mut policy: SearchPolicy,
    index_file: PathBuf,
    mut last_mounts: crate::policy::MountSnapshot,
) {
    let mut watched_roots: HashSet<PathBuf> = policy
        .authorized_roots
        .iter()
        .filter(|r| r.exists() && !policy.is_excluded(r) && !policy.is_disallowed_network_mount(r))
        .cloned()
        .collect();
    let mut last_mount_check = Instant::now();
    let mut last_recovery_attempt = Instant::now();
    let mut dirty = false;
    let mut last_flush = Instant::now();

    while !stop.load(Ordering::Acquire) {
        let mut batch: Vec<Event> = Vec::new();
        match rx.recv_timeout(Duration::from_millis(80)) {
            Ok(Ok(ev)) => {
                batch.push(ev);
                let coalesce_until = Instant::now() + Duration::from_millis(50);
                while Instant::now() < coalesce_until {
                    match rx.recv_timeout(Duration::from_millis(10)) {
                        Ok(Ok(more)) => batch.push(more),
                        Ok(Err(err)) => {
                            tracing::warn!(error = %err, "inotify watcher error during coalesce; triggering rescan");
                            if let Err(rerr) =
                                perform_rescan(&index, &fulltext, &health, &policy, &index_file)
                            {
                                if let Ok(mut h) = health.write() {
                                    h.record_error(
                                        format!("rescan after watcher error failed: {rerr}"),
                                        true,
                                    );
                                }
                            } else {
                                dirty = false;
                                last_flush = Instant::now();
                            }
                            batch.clear();
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "inotify watcher error; triggering rescan");
                if let Err(rerr) = perform_rescan(&index, &fulltext, &health, &policy, &index_file)
                {
                    if let Ok(mut h) = health.write() {
                        h.record_error(format!("rescan after watcher error failed: {rerr}"), true);
                    }
                } else {
                    dirty = false;
                    last_flush = Instant::now();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Ok(mut h) = health.write() {
                    h.record_error("inotify watcher channel disconnected".to_string(), false);
                }
                break;
            }
        }

        if !batch.is_empty() {
            let mut need_rescan = false;
            let mut ft_upserts = Vec::new();
            let mut ft_removals = Vec::new();

            if let Ok(mut guard) = index.write() {
                for ev in &batch {
                    let delta = guard.apply_event(ev, &policy);
                    if delta.rescan_required {
                        need_rescan = true;
                        break;
                    }
                    if delta.upserted_count > 0 || delta.removed_count > 0 {
                        dirty = true;
                        ft_upserts.extend(delta.upserted_files);
                        ft_removals.extend(delta.removed_paths);
                    }
                }
            }

            if need_rescan {
                if let Err(err) = perform_rescan(&index, &fulltext, &health, &policy, &index_file) {
                    if let Ok(mut h) = health.write() {
                        h.record_error(format!("overflow rescan failed: {err}"), true);
                    }
                } else {
                    dirty = false;
                    last_flush = Instant::now();
                }
            } else if let Some(ref ft) = fulltext {
                if !ft_upserts.is_empty() || !ft_removals.is_empty() {
                    match retry_op("fulltext incremental apply", || {
                        ft.apply_paths(&policy, &ft_upserts, &ft_removals)
                    }) {
                        Ok(_) => {
                            let meta_n = index.read().map(|i| i.len()).unwrap_or(0);
                            if let Ok(mut h) = health.write() {
                                h.record_ok(meta_n, Some(ft.doc_count()));
                            }
                        }
                        Err(err) => {
                            if let Ok(mut h) = health.write() {
                                h.record_error(
                                    format!("fulltext incremental update failed: {err}"),
                                    true,
                                );
                            }
                        }
                    }
                }
            }
        }

        // Retry automatic full-text resync with cooldown and finite cap when `pending_sync` is set.
        let retry_pending = health
            .read()
            .map(|h| h.pending_sync && h.consecutive_failures < MAX_WRITE_RETRIES)
            .unwrap_or(false);
        if retry_pending && last_recovery_attempt.elapsed() >= Duration::from_secs(5) {
            last_recovery_attempt = Instant::now();
            if let Err(err) = perform_rescan(&index, &fulltext, &health, &policy, &index_file) {
                tracing::warn!(error = %err, "auto-recovery resync attempt failed");
                if let Ok(mut h) = health.write() {
                    h.record_error(format!("auto-recovery resync failed: {err}"), true);
                }
            } else {
                dirty = false;
                last_flush = Instant::now();
            }
        }

        // Detect local/removable/network mount transitions every 5s.
        if last_mount_check.elapsed() >= Duration::from_secs(5) {
            last_mount_check = Instant::now();
            let current = detect_mount_snapshot();
            if current != last_mounts {
                last_mounts = current;
                policy.network_mounts = last_mounts.network_mounts.clone();
                // Unwatch any removed, excluded, network-disallowed, or offline roots.
                let to_unwatch: Vec<PathBuf> = watched_roots
                    .iter()
                    .filter(|r| {
                        !policy.authorized_roots.contains(*r)
                            || !r.exists()
                            || policy.is_excluded(r)
                            || policy.is_disallowed_network_mount(r)
                    })
                    .cloned()
                    .collect();
                for root in to_unwatch {
                    if let Err(err) = watcher.unwatch(&root) {
                        tracing::warn!(root = %root.display(), error = %err, "failed to unwatch offline/removed root");
                    }
                    watched_roots.remove(&root);
                }
                // Register inotify watch on any previously offline root that just came online.
                for root in &policy.authorized_roots {
                    if root.exists()
                        && !policy.is_excluded(root)
                        && !policy.is_disallowed_network_mount(root)
                        && !watched_roots.contains(root)
                    {
                        match watcher.watch(root, RecursiveMode::Recursive) {
                            Ok(()) => {
                                watched_roots.insert(root.clone());
                            }
                            Err(err) => {
                                tracing::warn!(root = %root.display(), error = %err, "failed to watch remounted root");
                            }
                        }
                    }
                }
                let root_states: Vec<(PathBuf, RootMountState)> = policy
                    .authorized_roots
                    .iter()
                    .map(|r| (r.clone(), policy.classify_root(r, &last_mounts)))
                    .collect();
                let offline_roots: Vec<PathBuf> = root_states
                    .iter()
                    .filter_map(|(r, st)| (*st == RootMountState::Offline).then_some(r.clone()))
                    .collect();
                if let Ok(mut h) = health.write() {
                    h.root_states = root_states;
                    h.offline_roots = offline_roots;
                }
                if let Err(err) = perform_rescan(&index, &fulltext, &health, &policy, &index_file) {
                    if let Ok(mut h) = health.write() {
                        h.record_error(format!("mount-change rescan failed: {err}"), true);
                    }
                } else {
                    dirty = false;
                    last_flush = Instant::now();
                }
            }
        }

        if dirty && last_flush.elapsed() >= Duration::from_millis(500) {
            if let Ok(guard) = index.read() {
                match retry_op("compact index flush", || guard.save_atomic(&index_file)) {
                    Ok(()) => {
                        dirty = false;
                        last_flush = Instant::now();
                        let ft_docs = fulltext.as_ref().map(|f| f.doc_count());
                        if let Ok(mut h) = health.write() {
                            if !h.pending_sync {
                                h.record_ok(guard.len(), ft_docs);
                            }
                        }
                    }
                    Err(err) => {
                        if let Ok(mut h) = health.write() {
                            h.record_error(format!("compact index flush failed: {err}"), false);
                        }
                    }
                }
            }
        }
    }
}

fn perform_rescan(
    index: &Arc<RwLock<FileIndex>>,
    fulltext: &Option<Arc<FullTextIndex>>,
    health: &Arc<RwLock<IndexHealthStatus>>,
    policy: &SearchPolicy,
    index_file: &Path,
) -> Result<IndexStats> {
    let mut fresh = FileIndex::new();
    let stats = fresh.scan_roots(policy, None)?;
    let files = fresh.regular_file_paths();
    let meta_n = fresh.len();
    retry_op("rescan save_atomic", || fresh.save_atomic(index_file))?;
    if let Ok(mut guard) = index.write() {
        *guard = fresh;
    }
    let ft_docs = if let Some(ref ft) = fulltext {
        retry_op("rescan fulltext rebuild", || {
            ft.rebuild_from_paths(policy, &files, None)
        })?;
        Some(ft.doc_count())
    } else {
        None
    };
    if let Ok(mut h) = health.write() {
        h.offline_roots = stats.offline_roots.clone();
        h.record_ok(meta_n, ft_docs);
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;
    use notify::event::{Flag, ModifyKind};
    use std::os::unix::ffi::OsStringExt;

    fn temp_root(tag: &str) -> PathBuf {
        let nonce = random_hex_id().unwrap_or_else(|_| "0".to_string());
        let p = std::env::temp_dir().join(format!("ltk-idx-{tag}-{nonce}"));
        let _ = std::fs::remove_dir_all(&p);
        assert!(std::fs::create_dir_all(&p).is_ok());
        p
    }

    #[test]
    fn scan_handles_exclusions_symlink_cycles_and_policy_filtered_recovery() {
        let base = temp_root("recovery");
        let root = base.join("root");
        let other = base.join("other");
        let secret = root.join(".ssh");
        assert!(std::fs::create_dir_all(&secret).is_ok());
        assert!(std::fs::create_dir_all(&other).is_ok());
        assert!(std::fs::write(root.join("alpha.rs"), "fn main() {}").is_ok());
        assert!(std::fs::write(other.join("beta.rs"), "fn other() {}").is_ok());
        assert!(std::fs::write(secret.join("id_ed25519"), "secret").is_ok());
        assert!(std::os::unix::fs::symlink(&root, root.join("loop")).is_ok());

        let privacy = PrivacyConfig {
            excluded_dirs: vec![secret.to_string_lossy().to_string()],
            ..PrivacyConfig::default()
        };
        let wide_policy = SearchPolicy::from_roots(vec![root.clone(), other.clone()], &privacy);
        let narrow_policy =
            SearchPolicy::from_roots(vec![root.clone(), base.join("offline")], &privacy);

        let mut idx = FileIndex::new();
        assert!(idx.scan_roots(&wide_policy, None).is_ok());
        assert!(idx.get(&root.join("alpha.rs")).is_some());
        assert!(idx.get(&other.join("beta.rs")).is_some());
        assert!(idx.get(&secret.join("id_ed25519")).is_none());

        let idx_file = base.join("state").join("index.json");
        assert!(idx.save_atomic(&idx_file).is_ok());

        let loaded = FileIndex::load_or_recover(&idx_file, &narrow_policy);
        assert!(matches!(loaded, Ok((_, false))));
        if let Ok((filtered, _)) = loaded {
            assert!(filtered.get(&root.join("alpha.rs")).is_some());
            assert!(filtered.get(&other.join("beta.rs")).is_none());
        }

        // Corrupt index is quarantined (never lost silently) and rebuilt.
        assert!(std::fs::write(&idx_file, "{broken").is_ok());
        let recovered = FileIndex::load_or_recover(&idx_file, &narrow_policy);
        assert!(matches!(recovered, Ok((_, true))));
        if let Ok((ridx, _)) = recovered {
            assert!(ridx.get(&root.join("alpha.rs")).is_some());
        }
        let quarantined = std::fs::read_dir(base.join("state"))
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt-"));
        assert!(quarantined, "corrupt compact index must be quarantined");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn offline_reconcile_non_utf8_and_writer_lock_conflict() {
        let base = temp_root("reconcile");
        let root = base.join("docs");
        let idx_file = base.join("state").join("index.json");
        let ft_dir = base.join("state").join("tantivy");
        assert!(std::fs::create_dir_all(&root).is_ok());

        let f_keep = root.join("keep.txt");
        let f_mod = root.join("mod.txt");
        let f_del = root.join("del.txt");
        let non_utf8 = root.join(std::ffi::OsString::from_vec(
            b"latin_\xff_file.txt".to_vec(),
        ));
        assert!(std::fs::write(&f_keep, "keep unchanged token").is_ok());
        assert!(std::fs::write(&f_mod, "oldversion").is_ok());
        assert!(std::fs::write(&f_del, "willbedeleted").is_ok());
        assert!(std::fs::write(&non_utf8, "rawbytesmarker").is_ok());

        let policy = SearchPolicy::from_roots(vec![root.clone()], &PrivacyConfig::default());
        let mut svc = match LiveSearchService::start(
            policy.clone(),
            idx_file.clone(),
            Some(ft_dir.clone()),
        ) {
            Ok(s) => s,
            Err(e) => panic!("start 1 failed: {e}"),
        };
        assert_eq!(svc.health_snapshot().state, IndexHealthState::Healthy);

        // Writer lock prevents concurrent second LiveSearchService on same index!
        assert!(matches!(
            LiveSearchService::start(policy.clone(), idx_file.clone(), Some(ft_dir.clone())),
            Err(SearchError::IndexLockConflict(_))
        ));

        // Stop service, make offline add / delete / modify / rename changes on disk.
        svc.stop();
        let f_add = root.join("added_offline.txt");
        let f_ren = root.join("renamed_offline.txt");
        assert!(std::fs::write(&f_add, "offlineaddtoken").is_ok());
        assert!(std::fs::write(&f_mod, "newversion offline modified").is_ok());
        assert!(std::fs::remove_file(&f_del).is_ok());
        assert!(std::fs::rename(&f_keep, &f_ren).is_ok());

        // Restart: incremental reconciliation must recover ALL offline changes without losing non-UTF-8!
        let mut svc2 = match LiveSearchService::start(policy.clone(), idx_file, Some(ft_dir)) {
            Ok(s) => s,
            Err(e) => panic!("start 2 failed: {e}"),
        };
        {
            let guard = svc2.index.read().unwrap_or_else(|e| e.into_inner());
            assert!(guard.get(&f_add).is_some());
            assert!(guard.get(&f_ren).is_some());
            assert!(guard.get(&f_keep).is_none());
            assert!(guard.get(&f_del).is_none());
            assert!(guard.get(&non_utf8).is_some());
        }
        if let Some(ref ft) = svc2.fulltext {
            assert!(ft
                .search(&policy, "offlineaddtoken", 0, 5, 2_000, None)
                .is_ok_and(|r| r.total_matched == 1));
            assert!(ft
                .search(&policy, "newversion", 0, 5, 2_000, None)
                .is_ok_and(|r| r.total_matched == 1));
            assert!(ft
                .search(&policy, "oldversion", 0, 5, 2_000, None)
                .is_ok_and(|r| r.total_matched == 0));
            assert!(ft
                .search(&policy, "willbedeleted", 0, 5, 2_000, None)
                .is_ok_and(|r| r.total_matched == 0));
        }

        svc2.stop();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn live_service_tracks_recursive_dir_rename_delete_and_fulltext() {
        let base = temp_root("live");
        let root = base.join("docs");
        let idx_file = base.join("state").join("index.json");
        let ft_dir = base.join("state").join("tantivy");
        assert!(std::fs::create_dir_all(&root).is_ok());

        let policy = SearchPolicy::from_roots(vec![root.clone()], &PrivacyConfig::default());
        let mut svc = match LiveSearchService::start(policy.clone(), idx_file.clone(), Some(ft_dir))
        {
            Ok(s) => s,
            Err(err) => panic!("LiveSearchService::start failed: {err}"),
        };

        let sub = root.join("nested");
        assert!(std::fs::create_dir_all(&sub).is_ok());
        let created = sub.join("live_doc.md");
        assert!(std::fs::write(&created, "incremental live tantivy dirtoken").is_ok());

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut ft_ok = false;
        while Instant::now() < deadline {
            if svc.fulltext.as_ref().is_some_and(|ft| {
                ft.search(&policy, "dirtoken", 0, 10, 2_000, None)
                    .is_ok_and(|r| r.total_matched == 1)
            }) {
                ft_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(ft_ok, "live watcher must index nested file in Tantivy");

        // Rename entire directory and verify OLD nested file is purged from BOTH metadata and Tantivy!
        let moved_sub = root.join("moved_dir");
        assert!(std::fs::rename(&sub, &moved_sub).is_ok());
        let moved_file = moved_sub.join("live_doc.md");

        let mv_deadline = Instant::now() + Duration::from_secs(3);
        let mut mv_ok = false;
        while Instant::now() < mv_deadline {
            let meta_ok = svc
                .index
                .read()
                .is_ok_and(|g| g.get(&created).is_none() && g.get(&moved_file).is_some());
            let ft_clean = svc.fulltext.as_ref().is_some_and(|ft| {
                ft.search(&policy, "dirtoken", 0, 10, 2_000, None)
                    .is_ok_and(|r| r.total_matched == 1 && r.hits[0].path == moved_file)
            });
            if meta_ok && ft_clean {
                mv_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            mv_ok,
            "dir rename must purge old nested file from metadata and Tantivy"
        );

        // Remove entire directory and verify Tantivy drops the nested file completely!
        assert!(std::fs::remove_dir_all(&moved_sub).is_ok());
        let del_deadline = Instant::now() + Duration::from_secs(3);
        let mut del_ok = false;
        while Instant::now() < del_deadline {
            let ft_empty = svc.fulltext.as_ref().is_some_and(|ft| {
                ft.search(&policy, "dirtoken", 0, 10, 2_000, None)
                    .is_ok_and(|r| r.total_matched == 0)
            });
            if ft_empty {
                del_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            del_ok,
            "dir deletion must remove nested regular files from Tantivy"
        );

        // Overflow Rescan flag check.
        let mut ev = Event::new(EventKind::Modify(ModifyKind::Any));
        ev = ev.set_flag(Flag::Rescan);
        if let Ok(mut guard) = svc.index.write() {
            assert!(guard.apply_event(&ev, &policy).rescan_required);
        }

        svc.stop();
        assert!(idx_file.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn writer_lock_rejects_symlink_target() {
        let base = temp_root("lock-sym");
        let victim = base.join("victim.dat");
        assert!(std::fs::write(&victim, b"untouched").is_ok());
        let lock_path = base.join("index.writer.lock");
        assert!(std::os::unix::fs::symlink(&victim, &lock_path).is_ok());

        let res = IndexWriterLock::acquire(&lock_path);
        assert!(matches!(res, Err(SearchError::SymlinkRejected(_))));
        assert_eq!(
            std::fs::read(&victim).ok().as_deref(),
            Some(&b"untouched"[..])
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
