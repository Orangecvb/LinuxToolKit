//! Authorization, privacy exclusion, and network-mount boundary policies.

use crate::error::{Result, SearchError};
use ltk_core::PrivacyConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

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
            max_limit: 200,
        }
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

    /// Clamps a caller-supplied limit into `[1, self.max_limit]`.
    pub fn clamp_limit(&self, limit: Option<usize>) -> usize {
        limit.unwrap_or(self.default_limit).clamp(1, self.max_limit)
    }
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

/// Parses `/proc/mounts` to detect mounted remote/network filesystems.
pub fn detect_network_mounts() -> Vec<PathBuf> {
    let Ok(raw) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    parse_network_mounts(&raw)
}

/// Parses mount lines from `/proc/mounts` format (public for unit testing).
pub fn parse_network_mounts(raw: &str) -> Vec<PathBuf> {
    let mut mounts = BTreeSet::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let mount_point = parts[1].replace("\\040", " ");
        let fs_type = parts[2];
        if NETWORK_FS_TYPES.contains(&fs_type) {
            mounts.insert(PathBuf::from(mount_point));
        }
    }
    mounts.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_network_mounts_from_proc_format() {
        let sample = concat!(
            "/dev/nvme0n1p8 / ext4 rw,relatime 0 0\n",
            "server:/share /mnt/my\\040nas nfs4 rw,relatime 0 0\n",
            "//host/cifs /media/smb cifs rw 0 0\n",
            "remote: /home/u/cloud fuse.rclone rw 0 0\n",
        );
        let found = parse_network_mounts(sample);
        assert!(found.contains(&PathBuf::from("/mnt/my nas")));
        assert!(found.contains(&PathBuf::from("/media/smb")));
        assert!(found.contains(&PathBuf::from("/home/u/cloud")));
        assert!(!found.contains(&PathBuf::from("/")));
    }

    #[test]
    fn blocks_symlink_escape_and_excluded_dirs() {
        let base = std::env::temp_dir().join(format!("ltk-policy-test-{}", std::process::id()));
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
}
