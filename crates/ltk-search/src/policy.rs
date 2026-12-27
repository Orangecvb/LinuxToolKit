//! Authorization, privacy exclusion, query bounds, and mount boundary policies.

use crate::error::{Result, SearchError};
use ltk_core::PrivacyConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Hard cap on query string length in bytes.
pub const MAX_QUERY_LEN: usize = 512;

/// Hard cap on whitespace-separated terms in a full-text query.
pub const MAX_QUERY_TERMS: usize = 16;

/// Hard cap on pagination offset across CLI, IPC, MCP, and library calls.
pub const MAX_SEARCH_OFFSET: usize = 10_000;

/// Hard cap on pagination limit per query.
pub const MAX_SEARCH_LIMIT: usize = 200;

/// Hard cap on Tantivy candidate documents examined per query after policy filtering.
pub const MAX_FULLTEXT_CANDIDATES: usize = 5_000;

/// Filesystem types treated as network/remote mounts and skipped by default.
const NETWORK_FS_TYPES: &[&str] = &[
    "nfs",
    "nfs4",
    "cifs",
    "smbfs",
    "sshfs",
    "fuse.sshfs",
    "fuse.rclone",
    "fuse.gvfsd-fuse",
    "davfs",
    "9p",
    "glusterfs",
    "ceph",
    "afs",
];

/// Filesystem types commonly used by removable external storage.
const REMOVABLE_FS_TYPES: &[&str] = &[
    "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "iso9660", "udf",
];

/// Snapshot of system mount entries used to detect local/removable/network mount transitions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountSnapshot {
    /// Sorted unique `(mount_point, source_device, fs_type)` entries.
    pub entries: BTreeSet<(PathBuf, String, String)>,
    /// Detected network mount points.
    pub network_mounts: Vec<PathBuf>,
    /// Detected removable media mount points.
    pub removable_mounts: Vec<PathBuf>,
}

/// Mount availability classification for an authorized root directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootMountState {
    /// Local filesystem mount is online and readable.
    LocalOnline,
    /// Removable/external filesystem mount is online.
    RemovableOnline,
    /// Root resides on a network mount skipped by policy.
    NetworkSkipped,
    /// Root directory is currently missing, unmounted, or unreadable.
    Offline,
}

/// Security and performance boundaries governing indexing, search, and preview.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchPolicy {
    /// Explicitly authorized root directories.
    pub authorized_roots: Vec<PathBuf>,
    /// Canonicalized excluded directories (secrets, password stores, etc.).
    pub excluded_dirs: Vec<PathBuf>,
    /// Detected or configured network mount prefixes skipped by default.
    pub network_mounts: Vec<PathBuf>,
    /// Whether network mounts are allowed to be scanned/read (false by default).
    pub allow_network_mounts: bool,
    /// Whether directory symlinks may be followed (false by default).
    pub follow_symlinks: bool,
    /// Maximum bytes read from any single file during content search or preview.
    pub max_content_bytes: usize,
    /// Default maximum number of returned hits per query.
    pub default_limit: usize,
    /// Hard cap on pagination limit per request.
    pub max_limit: usize,
}

impl SearchPolicy {
    /// Builds a policy for `roots`, merging default privacy exclusions and detected network mounts.
    pub fn from_roots(roots: Vec<PathBuf>, privacy: &PrivacyConfig) -> Self {
        let mut authorized_roots = Vec::new();
        for root in roots {
            if let Ok(canon) = std::fs::canonicalize(&root) {
                authorized_roots.push(canon);
            } else {
                authorized_roots.push(root);
            }
        }
        let excluded_dirs = privacy
            .excluded_dirs
            .iter()
            .map(|p| {
                let expanded = expand_tilde(p);
                std::fs::canonicalize(&expanded).unwrap_or(expanded)
            })
            .collect();
        let network_mounts = detect_network_mounts();
        Self {
            authorized_roots,
            excluded_dirs,
            network_mounts,
            allow_network_mounts: false,
            follow_symlinks: false,
            max_content_bytes: 1024 * 1024, // 1 MiB
            default_limit: 50,
            max_limit: MAX_SEARCH_LIMIT,
        }
    }

    /// Computes a deterministic SHA-256 fingerprint of authorization/exclusion rules.
    ///
    /// Used to detect revoked roots, newly excluded directories, or mount-policy changes
    /// across restarts so stale index entries are purged reliably.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        let mut roots: Vec<Vec<u8>> = self
            .authorized_roots
            .iter()
            .map(|p| os_path_bytes(p).to_vec())
            .collect();
        roots.sort();
        hasher.update(b"roots:");
        for r in &roots {
            hasher.update((r.len() as u64).to_be_bytes());
            hasher.update(r);
        }

        let mut excl: Vec<Vec<u8>> = self
            .excluded_dirs
            .iter()
            .map(|p| os_path_bytes(p).to_vec())
            .collect();
        excl.sort();
        hasher.update(b"excl:");
        for e in &excl {
            hasher.update((e.len() as u64).to_be_bytes());
            hasher.update(e);
        }

        hasher.update([
            u8::from(self.allow_network_mounts),
            u8::from(self.follow_symlinks),
        ]);
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    /// Classifies an authorized root against the latest mount snapshot.
    pub fn classify_root(&self, root: &Path, mounts: &MountSnapshot) -> RootMountState {
        if !root.exists() {
            return RootMountState::Offline;
        }
        if !self.allow_network_mounts && mounts.network_mounts.iter().any(|mp| root.starts_with(mp))
        {
            return RootMountState::NetworkSkipped;
        }
        if mounts
            .removable_mounts
            .iter()
            .any(|mp| root.starts_with(mp))
            || root.starts_with("/media")
            || root.starts_with("/run/media")
        {
            return RootMountState::RemovableOnline;
        }
        RootMountState::LocalOnline
    }

    /// Refreshes detected network mount points from `/proc/mounts`.
    pub fn refresh_network_mounts(&mut self) {
        self.network_mounts = detect_network_mounts();
    }

    /// Returns `true` if `path` falls inside an excluded sensitive directory.
    pub fn is_excluded(&self, path: &Path) -> bool {
        self.excluded_dirs.iter().any(|ex| path.starts_with(ex))
    }

    /// Returns `true` if `path` is lexically inside at least one authorized root.
    pub fn is_within_authorized_roots(&self, path: &Path) -> bool {
        self.authorized_roots
            .iter()
            .any(|root| path.starts_with(root))
    }

    /// Returns `true` if `path` lies under a known network mount while disallowed.
    pub fn is_disallowed_network_mount(&self, path: &Path) -> bool {
        if self.allow_network_mounts {
            return false;
        }
        self.network_mounts.iter().any(|mp| path.starts_with(mp))
    }

    /// Validates that `candidate` resolves inside an authorized root and is not excluded.
    ///
    /// Rejects `../` traversal and symlink escapes pointing outside authorized roots.
    pub fn validate_authorized(&self, candidate: &Path) -> Result<PathBuf> {
        let canon = std::fs::canonicalize(candidate).map_err(|source| SearchError::Io {
            path: candidate.to_path_buf(),
            source,
        })?;

        if self.is_excluded(&canon) {
            return Err(SearchError::ExcludedPath(canon));
        }
        if self.is_disallowed_network_mount(&canon) {
            return Err(SearchError::UnauthorizedPath(canon));
        }

        let allowed = self
            .authorized_roots
            .iter()
            .any(|root| canon.starts_with(root));
        if !allowed {
            return Err(SearchError::UnauthorizedPath(canon));
        }
        Ok(canon)
    }

    /// Clamps a caller-supplied limit into `[1, min(self.max_limit, MAX_SEARCH_LIMIT)]`.
    pub fn clamp_limit(&self, limit: Option<usize>) -> usize {
        let hard = self.max_limit.clamp(1, MAX_SEARCH_LIMIT);
        limit.unwrap_or(self.default_limit).clamp(1, hard)
    }

    /// Clamps a caller-supplied offset into `[0, MAX_SEARCH_OFFSET]`.
    pub fn clamp_offset(&self, offset: usize) -> usize {
        offset.min(MAX_SEARCH_OFFSET)
    }
}

/// Extracts raw OS bytes from a Unix path (losslessly preserving non-UTF-8 filenames).
#[cfg(unix)]
pub fn os_path_bytes(path: &Path) -> &[u8] {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes()
}

/// Reconstructs a `PathBuf` from raw OS bytes on Unix without UTF-8 loss.
#[cfg(unix)]
pub fn path_from_os_bytes(bytes: &[u8]) -> PathBuf {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(OsStr::from_bytes(bytes))
}

/// Expands a leading `~/` using `$HOME`.
pub fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Captures the full current mount table snapshot from `/proc/mounts`.
pub fn detect_mount_snapshot() -> MountSnapshot {
    let Ok(raw) = std::fs::read_to_string("/proc/mounts") else {
        return MountSnapshot::default();
    };
    parse_mount_snapshot(&raw)
}

/// Parses `/proc/mounts` into a full [`MountSnapshot`] tracking local, removable, and network mounts.
pub fn parse_mount_snapshot(raw: &str) -> MountSnapshot {
    let mut entries = BTreeSet::new();
    let mut net = BTreeSet::new();
    let mut rem = BTreeSet::new();

    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let source = unescape_mount_field(parts[0]);
        let mount_point = PathBuf::from(unescape_mount_field(parts[1]));
        let fs_type = parts[2].to_string();

        if NETWORK_FS_TYPES.contains(&fs_type.as_str()) {
            net.insert(mount_point.clone());
        } else if REMOVABLE_FS_TYPES.contains(&fs_type.as_str())
            || mount_point.starts_with("/media")
            || mount_point.starts_with("/run/media")
        {
            rem.insert(mount_point.clone());
        }

        // Ignore noisy virtual per-container overlay/proc entries when unneeded? Keep real devices + network + removable.
        if !matches!(
            fs_type.as_str(),
            "proc" | "sysfs" | "cgroup2" | "debugfs" | "tracefs" | "securityfs"
        ) {
            entries.insert((mount_point, source, fs_type));
        }
    }

    MountSnapshot {
        entries,
        network_mounts: net.into_iter().collect(),
        removable_mounts: rem.into_iter().collect(),
    }
}

fn unescape_mount_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Parses `/proc/mounts` to detect mounted remote/network filesystems.
pub fn detect_network_mounts() -> Vec<PathBuf> {
    detect_mount_snapshot().network_mounts
}

/// Parses mount lines from `/proc/mounts` format (public for unit testing).
pub fn parse_network_mounts(raw: &str) -> Vec<PathBuf> {
    parse_mount_snapshot(raw).network_mounts
}

/// Validates a full-text query string against length and term-count limits.
pub fn validate_fulltext_query(query_text: &str) -> Result<usize> {
    if query_text.len() > MAX_QUERY_LEN {
        return Err(SearchError::InvalidQuery(format!(
            "query exceeds max length of {MAX_QUERY_LEN} bytes"
        )));
    }
    let term_count = query_text.split_whitespace().count();
    if term_count > MAX_QUERY_TERMS {
        return Err(SearchError::InvalidQuery(format!(
            "query exceeds max term count of {MAX_QUERY_TERMS}"
        )));
    }
    Ok(term_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_network_and_removable_mounts_from_proc_format() {
        let sample = concat!(
            "/dev/nvme0n1p8 / ext4 rw,relatime 0 0\n",
            "server:/share /mnt/my\\040nas nfs4 rw,relatime 0 0\n",
            "//host/cifs /media/smb cifs rw 0 0\n",
            "remote: /home/u/cloud fuse.rclone rw 0 0\n",
            "/dev/sdb1 /run/media/u/USB exfat rw,nosuid 0 0\n",
        );
        let snap = parse_mount_snapshot(sample);
        assert!(snap.network_mounts.contains(&PathBuf::from("/mnt/my nas")));
        assert!(snap.network_mounts.contains(&PathBuf::from("/media/smb")));
        assert!(snap
            .network_mounts
            .contains(&PathBuf::from("/home/u/cloud")));
        assert!(!snap.network_mounts.contains(&PathBuf::from("/")));
        assert!(snap
            .removable_mounts
            .contains(&PathBuf::from("/run/media/u/USB")));
    }

    #[test]
    fn blocks_symlink_escape_and_excluded_dirs() {
        let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
        let base = std::env::temp_dir().join(format!("ltk-policy-test-{nonce}"));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("allowed");
        let secret = root.join("secret");
        let outside = base.join("outside.txt");
        assert!(std::fs::create_dir_all(&secret).is_ok());
        assert!(std::fs::write(&outside, "nope").is_ok());
        assert!(std::fs::write(secret.join("key.pem"), "pem").is_ok());
        assert!(std::fs::write(root.join("ok.txt"), "hello").is_ok());

        let link = root.join("escape.txt");
        let _ = std::os::unix::fs::symlink(&outside, &link);

        let privacy = PrivacyConfig {
            excluded_dirs: vec![secret.to_string_lossy().to_string()],
            ..PrivacyConfig::default()
        };
        let policy = SearchPolicy::from_roots(vec![root.clone()], &privacy);

        assert!(policy.validate_authorized(&root.join("ok.txt")).is_ok());
        assert!(matches!(
            policy.validate_authorized(&secret.join("key.pem")),
            Err(SearchError::ExcludedPath(_))
        ));
        assert!(matches!(
            policy.validate_authorized(&link),
            Err(SearchError::UnauthorizedPath(_))
        ));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn policy_fingerprint_changes_on_exclusion_or_root_change() {
        let p1 = SearchPolicy::from_roots(vec![PathBuf::from("/a")], &PrivacyConfig::default());
        let p2 = SearchPolicy::from_roots(vec![PathBuf::from("/b")], &PrivacyConfig::default());
        let mut excl = PrivacyConfig::default();
        excl.excluded_dirs.push("/a/secret".to_string());
        let p3 = SearchPolicy::from_roots(vec![PathBuf::from("/a")], &excl);
        assert_ne!(p1.fingerprint(), p2.fingerprint());
        assert_ne!(p1.fingerprint(), p3.fingerprint());
        assert_eq!(p1.fingerprint(), p1.fingerprint());
    }

    #[test]
    fn validates_query_complexity_limits() {
        assert!(validate_fulltext_query("hello world").is_ok());
        assert!(matches!(
            validate_fulltext_query(&"a".repeat(MAX_QUERY_LEN + 1)),
            Err(SearchError::InvalidQuery(_))
        ));
        let many = (0..=MAX_QUERY_TERMS)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(matches!(
            validate_fulltext_query(&many),
            Err(SearchError::InvalidQuery(_))
        ));
    }
}
