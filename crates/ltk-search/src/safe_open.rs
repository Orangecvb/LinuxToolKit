//! Kernel-enforced TOCTOU-free file opening via Linux `openat2(2)`.
//!
//! Uses `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV` with
//! `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, then checks `fstat(2)` on
//! the already-open file descriptor before reading a single byte.

use crate::error::{Result, SearchError};
use crate::policy::SearchPolicy;
use rustix::fs::{open, openat2, Mode, OFlags, ResolveFlags};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// An already-opened regular file handle verified against [`SearchPolicy`].
pub struct SafeOpenedFile {
    /// Canonical authorized path reconstructed from root + relative path.
    pub canonical_path: PathBuf,
    /// Open descriptor guaranteed to be a regular file inside an authorized root.
    pub file: File,
    /// File size obtained via `fstat` on the open descriptor.
    pub size_bytes: u64,
}

/// Opens `candidate` safely without TOCTOU path re-resolution races.
///
/// Steps:
/// 1. Matches `candidate` against an authorized root (without following symlinks in the tail).
/// 2. Opens the authorized root directory with `O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC`.
/// 3. Uses `openat2` relative to the root fd with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`
///    and `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
/// 4. Calls `fstat` on the opened fd and rejects non-regular files (directories, FIFOs, sockets, devices).
/// 5. Verifies the final path is not in `excluded_dirs` or disallowed network mounts.
pub fn open_regular_confined(policy: &SearchPolicy, candidate: &Path) -> Result<SafeOpenedFile> {
    if policy.is_excluded(candidate) {
        return Err(SearchError::ExcludedPath(candidate.to_path_buf()));
    }
    if policy.is_disallowed_network_mount(candidate) {
        return Err(SearchError::UnauthorizedPath(candidate.to_path_buf()));
    }

    // Match against each authorized root lexicographically after making candidate absolute.
    let abs = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| SearchError::Io {
                path: candidate.to_path_buf(),
                source,
            })?
            .join(candidate)
    };

    // Find the first authorized root that matches `abs` either directly or via normalized prefix.
    let mut matched: Option<(&PathBuf, PathBuf)> = None;
    for root in &policy.authorized_roots {
        if let Ok(rel) = abs.strip_prefix(root) {
            if !rel.as_os_str().is_empty() {
                matched = Some((root, rel.to_path_buf()));
                break;
            }
        }
    }

    // Fallback: if caller passed `root/sub/../file`, normalize lexically and still reject escapes.
    if matched.is_none() {
        let normalized = lexical_normalize(&abs);
        for root in &policy.authorized_roots {
            if let Ok(rel) = normalized.strip_prefix(root) {
                if !rel.as_os_str().is_empty() {
                    matched = Some((root, rel.to_path_buf()));
                    break;
                }
            }
        }
    }

    let (root, rel) = matched.ok_or_else(|| SearchError::UnauthorizedPath(abs.clone()))?;

    let reconstructed = root.join(&rel);
    if policy.is_excluded(&reconstructed) {
        return Err(SearchError::ExcludedPath(reconstructed));
    }
    if policy.is_disallowed_network_mount(&reconstructed) {
        return Err(SearchError::UnauthorizedPath(reconstructed));
    }

    let dir_fd = open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| SearchError::Io {
        path: root.clone(),
        source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
    })?;

    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
    let oflags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;

    let fd = match openat2(&dir_fd, &rel, oflags, Mode::empty(), resolve) {
        Ok(fd) => fd,
        Err(errno) => {
            let raw = errno.raw_os_error();
            // EXDEV (18) or ELOOP (40) indicate traversal escape, symlink hop, or mount crossing.
            if matches!(raw, 18 | 40) {
                return Err(SearchError::UnauthorizedPath(reconstructed));
            }
            return Err(SearchError::Io {
                path: reconstructed,
                source: std::io::Error::from_raw_os_error(raw),
            });
        }
    };

    let file = File::from(fd);
    let meta = file.metadata().map_err(|source| SearchError::Io {
        path: reconstructed.clone(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(SearchError::UnauthorizedPath(reconstructed));
    }

    Ok(SafeOpenedFile {
        canonical_path: reconstructed,
        file,
        size_bytes: meta.len(),
    })
}

/// Safely reads up to `max_bytes` from a confined regular file via `openat2`.
///
/// Returns `(canonical_path, size_bytes, bytes, truncated)`.
pub fn read_confined_bytes(
    policy: &SearchPolicy,
    candidate: &Path,
    max_bytes: usize,
) -> Result<(PathBuf, u64, Vec<u8>, bool)> {
    let opened = open_regular_confined(policy, candidate)?;
    let cap = max_bytes.clamp(1, policy.max_content_bytes);
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    opened
        .file
        .take(cap as u64)
        .read_to_end(&mut buf)
        .map_err(|source| SearchError::Io {
            path: opened.canonical_path.clone(),
            source,
        })?;
    let truncated = opened.size_bytes > cap as u64;
    Ok((opened.canonical_path, opened.size_bytes, buf, truncated))
}

fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;
    use std::os::unix::fs::PermissionsExt;

    fn make_base(tag: &str) -> PathBuf {
        let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
        let p = std::env::temp_dir().join(format!("ltk-openat2-{tag}-{nonce}"));
        let _ = std::fs::remove_dir_all(&p);
        assert!(std::fs::create_dir_all(&p).is_ok());
        p
    }

    #[test]
    fn openat2_blocks_escape_symlink_fifo_dir_and_unreadable() {
        let base = make_base("neg");
        let root = base.join("root");
        let secret = root.join("secret");
        let outside = base.join("outside.txt");
        assert!(std::fs::create_dir_all(&secret).is_ok());
        assert!(std::fs::write(&outside, "secret").is_ok());
        assert!(std::fs::write(root.join("ok.txt"), "hello openat2").is_ok());
        assert!(std::fs::write(secret.join("k.pem"), "pem").is_ok());

        // Symlink inside root pointing outside.
        let sym_out = root.join("sym_out.txt");
        assert!(std::os::unix::fs::symlink(&outside, &sym_out).is_ok());
        // Symlink inside root pointing to another file inside root (still rejected by NO_SYMLINKS).
        let sym_in = root.join("sym_in.txt");
        assert!(std::os::unix::fs::symlink(root.join("ok.txt"), &sym_in).is_ok());
        // Directory symlink hop.
        let sym_dir = root.join("sym_dir");
        assert!(std::os::unix::fs::symlink(&base, &sym_dir).is_ok());
        // Named pipe (FIFO) must never hang openat2.
        let fifo = root.join("pipe.fifo");
        let mkfifo_status = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(
            mkfifo_status.is_ok_and(|s| s.success()),
            "mkfifo must be available"
        );

        let privacy = PrivacyConfig {
            excluded_dirs: vec![secret.to_string_lossy().to_string()],
            ..PrivacyConfig::default()
        };
        let policy = SearchPolicy::from_roots(vec![root.clone()], &privacy);

        // Positive case.
        let ok = read_confined_bytes(&policy, &root.join("ok.txt"), 1024);
        assert!(ok.is_ok());
        if let Ok((_, _, data, truncated)) = ok {
            assert_eq!(data, b"hello openat2");
            assert!(!truncated);
        }

        // Negative cases.
        assert!(matches!(
            open_regular_confined(&policy, &root.join("../outside.txt")),
            Err(SearchError::UnauthorizedPath(_))
        ));
        assert!(matches!(
            open_regular_confined(&policy, &sym_out),
            Err(SearchError::UnauthorizedPath(_))
        ));
        assert!(matches!(
            open_regular_confined(&policy, &sym_in),
            Err(SearchError::UnauthorizedPath(_))
        ));
        assert!(matches!(
            open_regular_confined(&policy, &sym_dir.join("outside.txt")),
            Err(SearchError::UnauthorizedPath(_))
        ));
        assert!(matches!(
            open_regular_confined(&policy, &secret.join("k.pem")),
            Err(SearchError::ExcludedPath(_))
        ));
        assert!(matches!(
            open_regular_confined(&policy, &fifo),
            Err(SearchError::UnauthorizedPath(_))
        ));
        assert!(matches!(
            open_regular_confined(&policy, &secret),
            Err(SearchError::ExcludedPath(_) | SearchError::UnauthorizedPath(_))
        ));

        // Permission change (chmod 000) fails cleanly (unless running as root).
        let locked = root.join("locked.txt");
        assert!(std::fs::write(&locked, "locked").is_ok());
        assert!(std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).is_ok());
        if rustix::process::geteuid().as_raw() != 0 {
            assert!(matches!(
                open_regular_confined(&policy, &locked),
                Err(SearchError::Io { .. })
            ));
        }
        let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::remove_dir_all(&base);
    }
}
