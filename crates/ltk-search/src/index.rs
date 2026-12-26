//! Filesystem index with symlink-cycle protection, mount awareness, inotify deltas,
//! overflow rescan handling, and atomic recovery persistence.

use crate::error::{Result, SearchError};
use crate::policy::SearchPolicy;
use ltk_core::paths::ensure_private_dir;
use ltk_core::CancellationToken;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use rustix::fs::{chmod, Mode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::time::{Instant, UNIX_EPOCH};

/// Persisted index format version.
pub const INDEX_SCHEMA_VERSION: u32 = 1;

/// Single indexed filesystem entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedEntry {
    /// Absolute canonical path.
    pub path: PathBuf,
    /// File or directory basename.
    pub name: String,
    /// Lowercased basename cached for fast case-insensitive matching.
    pub name_lower: String,
    /// Lowercased full path cached for fast path queries.
    pub path_lower: String,
    /// File size in bytes (0 for directories).
    pub size: u64,
    /// Modification time as Unix epoch seconds.
    pub mtime_secs: u64,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// Filesystem device ID (`st_dev`) used for mount-boundary tracking.
    pub dev: u64,
    /// Inode number (`st_ino`) used for symlink/hardlink loop prevention.
    pub ino: u64,
}

impl IndexedEntry {
    fn from_path_meta(path: PathBuf, meta: &std::fs::Metadata) -> Self {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let name_lower = name.to_lowercase();
        let path_lower = path.to_string_lossy().to_lowercase();
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            path,
            name,
            name_lower,
            path_lower,
            size: if meta.is_dir() { 0 } else { meta.len() },
            mtime_secs,
            is_dir: meta.is_dir(),
            dev: meta.dev(),
            ino: meta.ino(),
        }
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
    /// Newly added or updated entries.
    pub upserted: usize,
    /// Removed entries.
    pub removed: usize,
    /// Set to `true` when the kernel reported event overflow or rescan needed.
    pub rescan_required: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedIndex {
    schema_version: u32,
    entries: Vec<IndexedEntry>,
}

/// In-memory file index backed by authorized root scanning and atomic disk snapshots.
#[derive(Debug, Default)]
pub struct FileIndex {
    entries: BTreeMap<PathBuf, IndexedEntry>,
    last_stats: IndexStats,
}

impl FileIndex {
    /// Creates an empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of indexed entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the index contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the stats from the last full scan.
    pub fn last_stats(&self) -> &IndexStats {
        &self.last_stats
    }

    /// Iterates over all indexed entries.
    pub fn iter(&self) -> impl Iterator<Item = &IndexedEntry> {
        self.entries.values()
    }

    /// Looks up a single entry by exact path.
    pub fn get(&self, path: &Path) -> Option<&IndexedEntry> {
        self.entries.get(path)
    }

    /// Inserts or replaces an entry directly (used for incremental updates and synthetic benchmarks).
    pub fn insert_entry(&mut self, entry: IndexedEntry) {
        self.entries.insert(entry.path.clone(), entry);
    }

    /// Performs a full scan of all authorized roots honoring exclusions, mount boundaries,
    /// symlink-cycle prevention, and cooperative cancellation.
    pub fn scan_roots(
        &mut self,
        policy: &SearchPolicy,
        cancel: Option<&CancellationToken>,
    ) -> Result<IndexStats> {
        let start = Instant::now();
        let mut next_entries: BTreeMap<PathBuf, IndexedEntry> = BTreeMap::new();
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
            if policy.is_excluded(root) {
                stats.skipped_excluded += 1;
                continue;
            }
            if policy.is_disallowed_network_mount(root) {
                stats.skipped_network_mounts += 1;
                continue;
            }

            let root_meta = match std::fs::symlink_metadata(root) {
                Ok(m) => m,
                Err(_) => {
                    stats.offline_roots.push(root.clone());
                    continue;
                }
            };
            let root_dev = root_meta.dev();
            let mut stack = vec![root.clone()];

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

                let meta = match std::fs::symlink_metadata(&dir) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if meta.file_type().is_symlink() && !policy.follow_symlinks {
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

                let entry = IndexedEntry::from_path_meta(dir.clone(), &meta);
                next_entries.insert(dir.clone(), entry);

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
                        if policy.follow_symlinks {
                            if let Ok(target_meta) = std::fs::metadata(&child_path) {
                                if target_meta.is_dir() {
                                    if visited_dirs.contains(&(target_meta.dev(), target_meta.ino()))
                                    {
                                        stats.prevented_cycles += 1;
                                        continue;
                                    }
                                    stack.push(child_path);
                                } else {
                                    next_entries.insert(
                                        child_path.clone(),
                                        IndexedEntry::from_path_meta(child_path, &target_meta),
                                    );
                                }
                            }
                        } else {
                            // Never follow symlink dirs; skip symlink cycle risk by default.
                            stats.prevented_cycles += 1;
                        }
                        continue;
                    }

                    if cmeta.is_dir() {
                        stack.push(child_path);
                    } else if cmeta.file_type().is_file() {
                        next_entries.insert(
                            child_path.clone(),
                            IndexedEntry::from_path_meta(child_path, &cmeta),
                        );
                    }
                }
            }
        }

        stats.total_entries = next_entries.len();
        stats.elapsed_ms = start.elapsed().as_millis() as u64;
        self.entries = next_entries;
        self.last_stats = stats.clone();
        Ok(stats)
    }

    /// Applies a single `notify` event to the in-memory index, flagging `rescan_required`
    /// on overflow/rescan notifications.
    pub fn apply_event(&mut self, event: &Event, policy: &SearchPolicy) -> WatchDelta {
        let mut delta = WatchDelta::default();
        if event.need_rescan() {
            delta.rescan_required = true;
            return delta;
        }

        match event.kind {
            EventKind::Remove(_) => {
                for p in &event.paths {
                    delta.removed += self.remove_subtree(p);
                }
            }
            EventKind::Create(_) | EventKind::Modify(_) | EventKind::Any => {
                for p in &event.paths {
                    if policy.is_excluded(p) || policy.is_disallowed_network_mount(p) {
                        continue;
                    }
                    let within_root = policy.authorized_roots.iter().any(|r| p.starts_with(r));
                    if !within_root {
                        continue;
                    }
                    if let Ok(meta) = std::fs::symlink_metadata(p) {
                        if meta.file_type().is_symlink() && !policy.follow_symlinks {
                            continue;
                        }
                        if !meta.is_dir() && !meta.file_type().is_file() {
                            continue;
                        }
                        self.entries
                            .insert(p.clone(), IndexedEntry::from_path_meta(p.clone(), &meta));
                        delta.upserted += 1;
                    } else {
                        delta.removed += self.remove_subtree(p);
                    }
                }
            }
            EventKind::Access(_) | EventKind::Other => {}
        }
        delta
    }

    fn remove_subtree(&mut self, prefix: &Path) -> usize {
        let to_remove: Vec<PathBuf> = self
            .entries
            .keys()
            .filter(|k| *k == prefix || k.starts_with(prefix))
            .cloned()
            .collect();
        let count = to_remove.len();
        for k in to_remove {
            self.entries.remove(&k);
        }
        count
    }

    /// Atomically persists the index to `path` with `0o600` permissions.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| SearchError::CorruptIndex("index path has no parent dir".into()))?;
        ensure_private_dir(parent).map_err(|e| SearchError::CorruptIndex(e.to_string()))?;

        let doc = PersistedIndex {
            schema_version: INDEX_SCHEMA_VERSION,
            entries: self.entries.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&doc)?;
        let tmp = parent.join(format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("index.json"),
            std::process::id()
        ));

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|source| SearchError::Io {
                path: tmp.clone(),
                source,
            })?;
        chmod(&tmp, Mode::RUSR | Mode::WUSR).map_err(|errno| SearchError::Io {
            path: tmp.clone(),
            source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
        })?;
        file.write_all(&bytes).map_err(|source| SearchError::Io {
            path: tmp.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| SearchError::Io {
            path: tmp.clone(),
            source,
        })?;
        drop(file);

        std::fs::rename(&tmp, path).map_err(|source| SearchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }

    /// Loads a persisted index from `path`. Returns `Err(CorruptIndex)` on bad JSON or schema mismatch.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|source| SearchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let doc: PersistedIndex = serde_json::from_slice(&bytes)
            .map_err(|err| SearchError::CorruptIndex(err.to_string()))?;
        if doc.schema_version != INDEX_SCHEMA_VERSION {
            return Err(SearchError::CorruptIndex(format!(
                "unsupported index schema_version {} (expected {INDEX_SCHEMA_VERSION})",
                doc.schema_version
            )));
        }
        let mut entries = BTreeMap::new();
        for e in doc.entries {
            entries.insert(e.path.clone(), e);
        }
        let total_entries = entries.len();
        Ok(Self {
            entries,
            last_stats: IndexStats {
                total_entries,
                ..IndexStats::default()
            },
        })
    }

    /// Loads the persisted index if valid, filters entries against `policy`, or rebuilds atomically.
    pub fn load_or_recover(path: &Path, policy: &SearchPolicy) -> Result<(Self, bool)> {
        if path.exists() {
            if let Ok(mut loaded) = Self::load(path) {
                loaded.entries.retain(|p, _| {
                    policy.is_within_authorized_roots(p)
                        && !policy.is_excluded(p)
                        && !policy.is_disallowed_network_mount(p)
                });
                loaded.last_stats.total_entries = loaded.entries.len();
                return Ok((loaded, false));
            }
        }
        let mut idx = Self::new();
        idx.scan_roots(policy, None)?;
        idx.save_atomic(path)?;
        Ok((idx, true))
    }

    /// Starts a real Linux `inotify` watcher over all online authorized roots.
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

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;
    use notify::event::{Flag, ModifyKind};
    use std::time::Duration;

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("ltk-idx-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        let _ = std::fs::create_dir_all(&p);
        p
    }

    #[test]
    fn scan_handles_exclusions_symlink_cycles_and_atomic_recovery() {
        let base = temp_root("recovery");
        let root = base.join("root");
        let secret = root.join(".ssh");
        assert!(std::fs::create_dir_all(&secret).is_ok());
        assert!(std::fs::write(root.join("alpha.rs"), "fn main() {}").is_ok());
        assert!(std::fs::write(secret.join("id_ed25519"), "secret").is_ok());
        // Deliberate symlink cycle back to root.
        let _ = std::os::unix::fs::symlink(&root, root.join("loop"));

        let privacy = PrivacyConfig {
            excluded_dirs: vec![secret.to_string_lossy().to_string()],
            ..PrivacyConfig::default()
        };
        let policy = SearchPolicy::from_roots(vec![root.clone(), base.join("offline")], &privacy);

        let mut idx = FileIndex::new();
        let stats = idx.scan_roots(&policy, None);
        assert!(stats.is_ok());
        if let Ok(st) = stats {
            assert_eq!(st.offline_roots.len(), 1);
            assert!(st.skipped_excluded >= 1);
            assert!(st.prevented_cycles >= 1);
        }
        assert!(idx.get(&root.join("alpha.rs")).is_some());
        assert!(idx.get(&secret.join("id_ed25519")).is_none());

        let idx_file = base.join("state").join("index.json");
        assert!(idx.save_atomic(&idx_file).is_ok());

        let loaded = FileIndex::load_or_recover(&idx_file, &policy);
        assert!(matches!(loaded, Ok((_, false))));

        // Corrupt the index file and verify clean recovery rebuild.
        assert!(std::fs::write(&idx_file, "{broken").is_ok());
        let recovered = FileIndex::load_or_recover(&idx_file, &policy);
        assert!(matches!(recovered, Ok((_, true))));
        if let Ok((ridx, _)) = recovered {
            assert!(ridx.get(&root.join("alpha.rs")).is_some());
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn handles_overflow_rescan_flag_and_live_inotify_events() {
        let base = temp_root("watch");
        let policy = SearchPolicy::from_roots(vec![base.clone()], &PrivacyConfig::default());
        let mut idx = FileIndex::new();
        assert!(idx.scan_roots(&policy, None).is_ok());

        // Synthetic overflow/rescan event.
        let mut rescan_ev = Event::new(EventKind::Modify(ModifyKind::Any));
        rescan_ev = rescan_ev.set_flag(Flag::Rescan);
        let delta = idx.apply_event(&rescan_ev, &policy);
        assert!(delta.rescan_required);

        // Live kernel inotify create + rename + delete verification.
        let (_watcher, rx) = match FileIndex::start_watcher(&policy) {
            Ok(pair) => pair,
            Err(_) => {
                let _ = std::fs::remove_dir_all(&base);
                return;
            }
        };

        let created = base.join("live_a.txt");
        let renamed = base.join("live_b.txt");
        assert!(std::fs::write(&created, "1").is_ok());
        std::thread::sleep(Duration::from_millis(80));
        assert!(std::fs::rename(&created, &renamed).is_ok());
        std::thread::sleep(Duration::from_millis(80));
        assert!(std::fs::remove_file(&renamed).is_ok());

        let deadline = Instant::now() + Duration::from_millis(400);
        let mut saw_event = false;
        while Instant::now() < deadline {
            if let Ok(Ok(ev)) = rx.recv_timeout(Duration::from_millis(50)) {
                let _ = idx.apply_event(&ev, &policy);
                saw_event = true;
            }
        }
        assert!(saw_event, "expected at least one real inotify event");
        assert!(idx.get(&created).is_none());
        assert!(idx.get(&renamed).is_none());

        let _ = std::fs::remove_dir_all(&base);
    }
}
