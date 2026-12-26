//! Compact flat-arena filesystem index with symlink-cycle protection, mount awareness,
//! recursive directory event updates, `inotify` live coalescing service, overflow rescan,
//! and CSPRNG atomic persistence.

use crate::error::{Result, SearchError};
use crate::fulltext::FullTextIndex;
use crate::policy::{detect_network_mounts, SearchPolicy};
use ltk_core::{write_atomic_private, CancellationToken};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, UNIX_EPOCH};

/// Persisted compact index format version.
pub const INDEX_SCHEMA_VERSION: u32 = 2;

/// Single indexed filesystem entry view (returned by getters/iterators).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedEntry {
    /// Absolute path.
    pub path: PathBuf,
    /// File or directory basename.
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
    /// Whether the entry is a directory (`1`) or regular file (`0`).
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

/// Summary metrics emitted after scanning or loading an index.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndexStats {
    /// Total indexed entries (files + directories).
    pub total_entries: usize,
    /// Skipped offline or missing roots.
    pub offline_roots: Vec<PathBuf>,
    /// Number of excluded entries skipped by privacy policy.
    pub skipped_excluded: usize,
    /// Number of symlink loops or duplicate `(dev, ino)` directories prevented.
    pub prevented_cycles: usize,
    /// Number of network-mount entries skipped.
    pub skipped_network_mounts: usize,
    /// Scan wall-clock duration in milliseconds.
    pub elapsed_ms: u64,
}

/// Outcome of applying an `inotify` watcher event batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchDelta {
    /// Newly added or updated regular files.
    pub upserted_files: Vec<PathBuf>,
    /// Removed paths (files or directories).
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
    path_arena: Vec<u8>,
    records: Vec<CompactRecord>,
}

/// Compact arena-backed file index minimizing heap allocations and RSS at 1M+ entries.
#[derive(Debug, Default)]
pub struct FileIndex {
    path_arena: Vec<u8>,
    records: Vec<CompactRecord>,
    by_path: HashMap<String, usize>,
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

    /// Returns the stats from the last full scan.
    pub fn last_stats(&self) -> &IndexStats {
        &self.last_stats
    }

    /// Zero-copy access to all compact records and the shared UTF-8 path slab.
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

    /// Looks up a single live entry by exact path.
    pub fn get(&self, path: &Path) -> Option<IndexedEntry> {
        let key = path.to_string_lossy();
        let &slot = self.by_path.get(key.as_ref())?;
        let rec = self.records.get(slot)?;
        if rec.flags & 2 != 0 {
            return None;
        }
        Some(self.materialize(rec))
    }

    /// Inserts or replaces an entry in the compact arena.
    pub fn insert_entry(&mut self, entry: IndexedEntry) {
        let path_str = entry.path.to_string_lossy();
        self.insert_raw(
            path_str.as_ref(),
            entry.is_dir,
            entry.size,
            entry.mtime_secs,
            entry.dev,
            entry.ino,
        );
    }

    /// Inserts a synthetic or scanned record directly without allocating a temporary `PathBuf`.
    pub fn insert_raw(
        &mut self,
        path_str: &str,
        is_dir: bool,
        size: u64,
        mtime_secs: u64,
        dev: u64,
        ino: u64,
    ) {
        if let Some(&old_slot) = self.by_path.get(path_str) {
            if let Some(old) = self.records.get_mut(old_slot) {
                old.flags |= 2; // tombstone old slot
            }
        }
        let Ok(path_off) = u32::try_from(self.path_arena.len()) else {
            return;
        };
        let Ok(path_len) = u32::try_from(path_str.len()) else {
            return;
        };
        let name_start = path_str.rfind('/').map(|i| i + 1).unwrap_or(0);
        let name_off = u16::try_from(name_start).unwrap_or(0);
        self.path_arena.extend_from_slice(path_str.as_bytes());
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
        self.by_path.insert(path_str.to_string(), slot);
    }

    /// Builds a compact index without keeping a duplicate `HashMap<String, usize>`
    /// (for read-only benchmarks or freshly compacted scans).
    pub fn push_unchecked_raw(
        &mut self,
        path_str: &str,
        is_dir: bool,
        size: u64,
        mtime_secs: u64,
        dev: u64,
        ino: u64,
    ) {
        let Ok(path_off) = u32::try_from(self.path_arena.len()) else {
            return;
        };
        let Ok(path_len) = u32::try_from(path_str.len()) else {
            return;
        };
        let name_start = path_str.rfind('/').map(|i| i + 1).unwrap_or(0);
        let name_off = u16::try_from(name_start).unwrap_or(0);
        self.path_arena.extend_from_slice(path_str.as_bytes());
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
        let path_str = String::from_utf8_lossy(path_slice).into_owned();
        let name_idx = (rec.name_off as usize).min(path_str.len());
        let name = path_str[name_idx..].to_string();
        IndexedEntry {
            path: PathBuf::from(path_str),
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
            Self::scan_subtree_into(&mut next, root, policy, &mut visited_dirs, &mut stats, cancel)?;
        }

        stats.total_entries = next.len();
        stats.elapsed_ms = start.elapsed().as_millis() as u64;
        next.last_stats = stats.clone();
        *self = next;
        Ok(stats)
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
        self.iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.path)
            .collect()
    }

    /// Applies a single `notify` event, recursively scanning newly created/moved-in directories.
    pub fn apply_event(&mut self, event: &Event, policy: &SearchPolicy) -> WatchDelta {
        let mut delta = WatchDelta::default();
        if event.need_rescan() {
            delta.rescan_required = true;
            return delta;
        }

        match event.kind {
            EventKind::Remove(_) => {
                for p in &event.paths {
                    let n = self.remove_subtree(p);
                    if n > 0 {
                        delta.removed_count += n;
                        delta.removed_paths.push(p.clone());
                    }
                }
            }
            EventKind::Create(_) | EventKind::Modify(_) | EventKind::Any => {
                for p in &event.paths {
                    if policy.is_excluded(p)
                        || policy.is_disallowed_network_mount(p)
                        || !policy.is_within_authorized_roots(p)
                    {
                        continue;
                    }
                    if let Ok(meta) = std::fs::symlink_metadata(p) {
                        if meta.file_type().is_symlink() && !policy.follow_symlinks {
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
                        let n = self.remove_subtree(p);
                        if n > 0 {
                            delta.removed_count += n;
                            delta.removed_paths.push(p.clone());
                        }
                    }
                }
            }
            EventKind::Access(_) | EventKind::Other => {}
        }
        delta
    }

    fn remove_subtree(&mut self, prefix: &Path) -> usize {
        let prefix_str = prefix.to_string_lossy();
        let slash_prefix = format!("{prefix_str}/");
        let keys: Vec<String> = self
            .by_path
            .keys()
            .filter(|k| k.as_str() == prefix_str.as_ref() || k.starts_with(&slash_prefix))
            .cloned()
            .collect();
        let count = keys.len();
        for k in keys {
            if let Some(slot) = self.by_path.remove(&k) {
                if let Some(rec) = self.records.get_mut(slot) {
                    rec.flags |= 2;
                }
            }
        }
        count
    }

    /// Rebuilds the compact slab removing tombstoned slots left by deletions/updates.
    pub fn compact(&mut self) {
        let mut next = FileIndex::new();
        for rec in &self.records {
            if rec.flags & 2 != 0 {
                continue;
            }
            let start = rec.path_off as usize;
            let end = start + rec.path_len as usize;
            if let Some(slice) = self.path_arena.get(start..end) {
                if let Ok(path_str) = std::str::from_utf8(slice) {
                    next.insert_raw(
                        path_str,
                        rec.is_dir(),
                        rec.size,
                        rec.mtime_secs,
                        rec.dev,
                        rec.ino,
                    );
                }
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
            path_arena: compacted_arena,
            records: compacted_records,
        };
        let bytes = serde_json::to_vec(&doc)?;
        write_atomic_private(path, &bytes).map_err(|e| SearchError::CorruptIndex(e.to_string()))
    }

    /// Loads a persisted compact index from `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|source| SearchError::Io {
            path: path.to_path_buf(),
            source,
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
            let path_str = std::str::from_utf8(slice)
                .map_err(|_| SearchError::CorruptIndex("non-UTF8 path in arena".into()))?;
            by_path.insert(path_str.to_string(), slot);
        }
        let total = by_path.len();
        Ok(Self {
            path_arena: doc.path_arena,
            records: doc.records,
            by_path,
            last_stats: IndexStats {
                total_entries: total,
                ..IndexStats::default()
            },
        })
    }

    /// Loads the persisted index filtering against `policy`, or rebuilds atomically on error.
    pub fn load_or_recover(path: &Path, policy: &SearchPolicy) -> Result<(Self, bool)> {
        if path.exists() {
            if let Ok(mut loaded) = Self::load(path) {
                let drop_keys: Vec<String> = loaded
                    .by_path
                    .keys()
                    .filter(|k| {
                        let p = Path::new(k);
                        !policy.is_within_authorized_roots(p)
                            || policy.is_excluded(p)
                            || policy.is_disallowed_network_mount(p)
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

/// Live search service coupling the compact index, persistent Tantivy full-text index,
/// and a background `inotify` watcher with debounced coalescing, mount-change detection,
/// overflow rescan, and atomic persistence.
pub struct LiveSearchService {
    /// Current search policy.
    pub policy: SearchPolicy,
    /// Shared compact metadata index.
    pub index: Arc<RwLock<FileIndex>>,
    /// Optional persistent Tantivy full-text index.
    pub fulltext: Option<Arc<FullTextIndex>>,
    /// Persisted compact index file path.
    index_file: PathBuf,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl LiveSearchService {
    /// Starts the live service: loads/recovers metadata + Tantivy indices and spawns the `inotify` loop.
    pub fn start(
        policy: SearchPolicy,
        index_file: PathBuf,
        fulltext_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let (idx, rebuilt) = FileIndex::load_or_recover(&index_file, &policy)?;
        let initial_files = idx.regular_file_paths();
        let shared_idx = Arc::new(RwLock::new(idx));

        let fulltext = if let Some(dir) = fulltext_dir {
            let (ft, ft_rebuilt) = FullTextIndex::open_or_recover(&dir)?;
            if rebuilt || ft_rebuilt || ft.doc_count() == 0 {
                let _ = ft.rebuild_from_paths(&policy, &initial_files, None);
            }
            Some(Arc::new(ft))
        } else {
            None
        };

        let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bg_stop = Arc::clone(&stop_flag);
        let bg_idx = Arc::clone(&shared_idx);
        let bg_ft = fulltext.clone();
        let bg_policy = policy.clone();
        let bg_file = index_file.clone();

        let (ready_tx, ready_rx) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("ltk-search-watcher".to_string())
            .spawn(move || {
                watcher_loop(bg_stop, bg_idx, bg_ft, bg_policy, bg_file, ready_tx);
            })
            .map_err(|e| SearchError::Watcher(format!("spawn watcher thread failed: {e}")))?;

        // Wait until inotify watches are actually registered in the kernel before returning.
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => {}
            Ok(Err(err_msg)) => return Err(SearchError::Watcher(err_msg)),
            Err(err) => {
                return Err(SearchError::Watcher(format!(
                    "watcher failed to report readiness: {err}"
                )));
            }
        }

        Ok(Self {
            policy,
            index: shared_idx,
            fulltext,
            index_file,
            stop_flag,
            worker: Some(worker),
        })
    }

    /// Triggers an immediate full rescan of authorized roots and syncs both indices to disk.
    pub fn trigger_rescan(&self) -> Result<IndexStats> {
        let mut fresh = FileIndex::new();
        let stats = fresh.scan_roots(&self.policy, None)?;
        let files = fresh.regular_file_paths();
        fresh.save_atomic(&self.index_file)?;
        if let Ok(mut guard) = self.index.write() {
            *guard = fresh;
        }
        if let Some(ref ft) = self.fulltext {
            let _ = ft.rebuild_from_paths(&self.policy, &files, None);
        }
        Ok(stats)
    }

    /// Stops the background watcher cleanly and flushes the compact index atomically.
    pub fn stop(&mut self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        if let Ok(guard) = self.index.read() {
            let _ = guard.save_atomic(&self.index_file);
        }
    }
}

impl Drop for LiveSearchService {
    fn drop(&mut self) {
        self.stop();
    }
}

fn watcher_loop(
    stop: Arc<std::sync::atomic::AtomicBool>,
    index: Arc<RwLock<FileIndex>>,
    fulltext: Option<Arc<FullTextIndex>>,
    policy: SearchPolicy,
    index_file: PathBuf,
    ready_tx: mpsc::Sender<std::result::Result<(), String>>,
) {
    let (_watcher, rx) = match FileIndex::start_watcher(&policy) {
        Ok(pair) => {
            let _ = ready_tx.send(Ok(()));
            pair
        }
        Err(err) => {
            let _ = ready_tx.send(Err(err.to_string()));
            return;
        }
    };

    let mut last_mounts = detect_network_mounts();
    let mut last_mount_check = Instant::now();
    let mut dirty = false;
    let mut last_flush = Instant::now();

    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        let mut batch: Vec<Event> = Vec::new();
        match rx.recv_timeout(Duration::from_millis(80)) {
            Ok(Ok(ev)) => {
                batch.push(ev);
                // Coalesce burst events arriving within a short debounce window.
                let coalesce_until = Instant::now() + Duration::from_millis(50);
                while Instant::now() < coalesce_until {
                    match rx.recv_timeout(Duration::from_millis(10)) {
                        Ok(Ok(more)) => batch.push(more),
                        _ => break,
                    }
                }
            }
            Ok(Err(_)) => {
                // Treat watcher error conservatively as rescan needed.
                let mut rescan = true;
                if rescan {
                    rescan = false;
                    let _ = perform_rescan(&index, &fulltext, &policy, &index_file);
                    dirty = false;
                    let _ = rescan;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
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
                let _ = perform_rescan(&index, &fulltext, &policy, &index_file);
                dirty = false;
                last_flush = Instant::now();
            } else if let Some(ref ft) = fulltext {
                if !ft_upserts.is_empty() || !ft_removals.is_empty() {
                    let _ = ft.apply_paths(&policy, &ft_upserts, &ft_removals);
                }
            }
        }

        // Detect mount table changes every 5s.
        if last_mount_check.elapsed() >= Duration::from_secs(5) {
            last_mount_check = Instant::now();
            let current = detect_network_mounts();
            if current != last_mounts {
                last_mounts = current;
                let _ = perform_rescan(&index, &fulltext, &policy, &index_file);
                dirty = false;
                last_flush = Instant::now();
            }
        }

        if dirty && last_flush.elapsed() >= Duration::from_millis(500) {
            if let Ok(guard) = index.read() {
                if guard.save_atomic(&index_file).is_ok() {
                    dirty = false;
                    last_flush = Instant::now();
                }
            }
        }
    }
}

fn perform_rescan(
    index: &Arc<RwLock<FileIndex>>,
    fulltext: &Option<Arc<FullTextIndex>>,
    policy: &SearchPolicy,
    index_file: &Path,
) -> Result<()> {
    let mut fresh = FileIndex::new();
    fresh.scan_roots(policy, None)?;
    let files = fresh.regular_file_paths();
    fresh.save_atomic(index_file)?;
    if let Ok(mut guard) = index.write() {
        *guard = fresh;
    }
    if let Some(ref ft) = fulltext {
        let _ = ft.rebuild_from_paths(policy, &files, None);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;
    use notify::event::{Flag, ModifyKind};

    fn temp_root(tag: &str) -> PathBuf {
        let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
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
        let narrow_policy = SearchPolicy::from_roots(vec![root.clone(), base.join("offline")], &privacy);

        let mut idx = FileIndex::new();
        let stats = idx.scan_roots(&wide_policy, None);
        assert!(stats.is_ok());
        assert!(idx.get(&root.join("alpha.rs")).is_some());
        assert!(idx.get(&other.join("beta.rs")).is_some());
        assert!(idx.get(&secret.join("id_ed25519")).is_none());

        let idx_file = base.join("state").join("index.json");
        assert!(idx.save_atomic(&idx_file).is_ok());

        // Reloading under narrower policy must strip `/other/beta.rs`.
        let loaded = FileIndex::load_or_recover(&idx_file, &narrow_policy);
        assert!(matches!(loaded, Ok((_, false))));
        if let Ok((filtered, _)) = loaded {
            assert!(filtered.get(&root.join("alpha.rs")).is_some());
            assert!(filtered.get(&other.join("beta.rs")).is_none());
        }

        // Corrupt index triggers atomic recovery rebuild.
        assert!(std::fs::write(&idx_file, "{broken").is_ok());
        let recovered = FileIndex::load_or_recover(&idx_file, &narrow_policy);
        assert!(matches!(recovered, Ok((_, true))));
        if let Ok((ridx, _)) = recovered {
            assert!(ridx.get(&root.join("alpha.rs")).is_some());
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn live_service_tracks_recursive_create_rename_delete_and_fulltext() {
        let base = temp_root("live");
        let root = base.join("docs");
        let idx_file = base.join("state").join("index.json");
        let ft_dir = base.join("state").join("tantivy");
        assert!(std::fs::create_dir_all(&root).is_ok());

        let policy = SearchPolicy::from_roots(vec![root.clone()], &PrivacyConfig::default());
        let mut svc = match LiveSearchService::start(policy.clone(), idx_file.clone(), Some(ft_dir)) {
            Ok(s) => s,
            Err(err) => panic!("LiveSearchService::start failed: {err}"),
        };

        // Create nested directory + file after service started.
        let sub = root.join("nested");
        assert!(std::fs::create_dir_all(&sub).is_ok());
        let created = sub.join("live_doc.md");
        assert!(std::fs::write(&created, "incremental live tantivy token").is_ok());

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut indexed = false;
        while Instant::now() < deadline {
            if let Ok(guard) = svc.index.read() {
                if guard.get(&created).is_some() {
                    indexed = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(indexed, "live watcher must index nested created file");

        // Verify Tantivy full-text index updated incrementally (commits after metadata lock drops).
        let ft_deadline = Instant::now() + Duration::from_secs(3);
        let mut ft_ok = false;
        while Instant::now() < ft_deadline {
            if svc.fulltext.as_ref().is_some_and(|ft| {
                ft.search(&policy, "incremental", 0, 10, 2_000, None)
                    .is_ok_and(|r| r.total_matched == 1)
            }) {
                ft_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(ft_ok, "live watcher must update Tantivy full-text index");

        // Rename & delete.
        let renamed = sub.join("renamed_doc.md");
        assert!(std::fs::rename(&created, &renamed).is_ok());
        std::thread::sleep(Duration::from_millis(250));
        assert!(std::fs::remove_file(&renamed).is_ok());

        let del_deadline = Instant::now() + Duration::from_secs(3);
        let mut deleted = false;
        while Instant::now() < del_deadline {
            if let Ok(guard) = svc.index.read() {
                if guard.get(&created).is_none() && guard.get(&renamed).is_none() {
                    deleted = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(deleted, "live watcher must remove deleted/renamed paths");

        // Overflow Rescan flag test.
        let mut ev = Event::new(EventKind::Modify(ModifyKind::Any));
        ev = ev.set_flag(Flag::Rescan);
        if let Ok(mut guard) = svc.index.write() {
            assert!(guard.apply_event(&ev, &policy).rescan_required);
        }

        svc.stop();
        assert!(idx_file.exists(), "compact index must persist on stop");
        let _ = std::fs::remove_dir_all(&base);
    }
}
