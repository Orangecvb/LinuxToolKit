//! Safe filesystem primitives: exclusive CSPRNG atomic writes with `0o600` creation mode.

use crate::error::{CoreError, Result};
use crate::paths::ensure_private_dir;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Generates a 128-bit cryptographically random lowercase hex suffix.
pub fn random_hex_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| CoreError::Io {
        path: Path::new("/dev/urandom").to_path_buf(),
        source: std::io::Error::other(err.to_string()),
    })?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Safely reads a regular file without following a final symlink (`O_NOFOLLOW`) and caps bytes read.
///
/// Returns `Ok(None)` when the file does not exist. Rejects symlinks, directories, FIFOs, and
/// files larger than `max_bytes`.
pub fn read_file_bounded_nofollow(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidPath(format!(
                    "refusing to read symlink: {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(CoreError::InvalidPath(format!(
                    "refusing to read non-regular file: {}",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(CoreError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let fd = rustix::fs::openat(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|errno| {
        if errno == rustix::io::Errno::LOOP {
            CoreError::InvalidPath(format!("refusing to read symlink: {}", path.display()))
        } else {
            CoreError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
            }
        }
    })?;
    let file = File::from(fd);
    let fmeta = file.metadata().map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !fmeta.file_type().is_file() {
        return Err(CoreError::InvalidPath(format!(
            "refusing to read non-regular file: {}",
            path.display()
        )));
    }
    let mut out = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut out)
        .map_err(|source| CoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if out.len() as u64 > max_bytes {
        return Err(CoreError::InvalidPath(format!(
            "file exceeds maximum allowed size ({max_bytes} bytes): {}",
            path.display()
        )));
    }
    Ok(Some(out))
}

/// Computes the lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Atomically writes `data` to `target` using an exclusively created (`O_CREAT|O_EXCL`)
/// random temp file with mode `0o600` at creation time, `fsync`, rename, and parent dir `fsync`.
///
/// Cleans up the temp file if writing or syncing fails. Safe under concurrent writers
/// within the same process or across multiple processes.
pub fn write_atomic_private(target: &Path, data: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| CoreError::InvalidPath("target path has no parent directory".into()))?;
    ensure_private_dir(parent)?;
    write_atomic_private_inner(target, parent, data)
}

/// Atomically writes `data` to `target` using an exclusively created (`O_CREAT|O_EXCL`)
/// random temp file with mode `0o600`, `fsync`, rename, and parent dir `fsync`.
///
/// Unlike [`write_atomic_private`], this helper does **not** alter permissions of
/// pre-existing parent directories (safe for caller-chosen export paths such as `~/Downloads`).
pub fn write_atomic_private_file(target: &Path, data: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| CoreError::InvalidPath("target path has no parent directory".into()))?;
    if !parent.exists() {
        ensure_private_dir(parent)?;
    }
    write_atomic_private_inner(target, parent, data)
}

fn write_atomic_private_inner(target: &Path, parent: &Path, data: &[u8]) -> Result<()> {
    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");

    let mut attempt = 0u8;
    let (tmp_path, mut file) = loop {
        attempt = attempt.saturating_add(1);
        let nonce = random_hex_id()?;
        let candidate = parent.join(format!(".{base_name}.{nonce}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(f) => break (candidate, f),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 5 => continue,
            Err(source) => {
                return Err(CoreError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    };

    let write_res = (|| -> Result<()> {
        file.write_all(data).map_err(|source| CoreError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| CoreError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(source) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io {
            path: target.to_path_buf(),
            source,
        });
    }

    // Best-effort directory fsync so the rename is durable across power loss.
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn write_atomic_private_creates_0600_and_supports_concurrent_writers() {
        let dir = std::env::temp_dir().join(format!(
            "ltk-atomic-test-{}-{}",
            std::process::id(),
            random_hex_id().unwrap_or_else(|_| "0".to_string())
        ));
        let target = dir.join("shared.json");

        let mut handles = Vec::new();
        for i in 0..8 {
            let t = target.clone();
            handles.push(std::thread::spawn(move || {
                let payload = format!("{{\"writer\":{i}}}\n");
                write_atomic_private(&t, payload.as_bytes())
            }));
        }
        for h in handles {
            let res = h.join();
            assert!(res.is_ok(), "writer thread panicked");
            if let Ok(inner) = res {
                assert!(inner.is_ok(), "atomic write failed: {inner:?}");
            }
        }

        let meta = std::fs::metadata(&target);
        assert!(meta.is_ok());
        if let Ok(m) = meta {
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
        let body = std::fs::read_to_string(&target).unwrap_or_default();
        assert!(body.starts_with("{\"writer\":"));

        // Ensure zero lingering .tmp files remain.
        let leftover = std::fs::read_dir(&dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftover, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
