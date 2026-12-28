//! Single-instance locking backed by advisory `flock(2)`.

use crate::error::{CoreError, Result};
use crate::paths::ensure_private_dir;
use rustix::fs::{flock, FlockOperation, OFlags};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Exclusive process lock ensuring only one daemon instance runs per runtime directory.
#[derive(Debug)]
pub struct SingleInstanceLock {
    path: PathBuf,
    _file: File,
}

impl SingleInstanceLock {
    /// Attempts to acquire an exclusive non-blocking lock on `lock_path`.
    ///
    /// Returns [`CoreError::AlreadyRunning`] if another live process holds the lock.
    pub fn acquire(lock_path: impl Into<PathBuf>) -> Result<Self> {
        let path = lock_path.into();
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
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
                    CoreError::InvalidPath(format!(
                        "refusing symlink lock file: {}",
                        path.display()
                    ))
                } else {
                    CoreError::Io {
                        path: path.clone(),
                        source,
                    }
                }
            })?;

        let meta = file.metadata().map_err(|source| CoreError::Io {
            path: path.clone(),
            source,
        })?;
        if !meta.file_type().is_file() {
            return Err(CoreError::InvalidPath(format!(
                "refusing non-regular lock file: {}",
                path.display()
            )));
        }

        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(errno)
                if errno == rustix::io::Errno::WOULDBLOCK || errno == rustix::io::Errno::AGAIN =>
            {
                return Err(CoreError::AlreadyRunning { lock_path: path });
            }
            Err(errno) => {
                return Err(CoreError::Io {
                    path,
                    source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
                });
            }
        }

        file.set_len(0).map_err(|source| CoreError::Io {
            path: path.clone(),
            source,
        })?;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| CoreError::Io {
                path: path.clone(),
                source,
            })?;
        writeln!(file, "{}", std::process::id()).map_err(|source| CoreError::Io {
            path: path.clone(),
            source,
        })?;
        file.flush().map_err(|source| CoreError::Io {
            path: path.clone(),
            source,
        })?;

        Ok(Self { path, _file: file })
    }

    /// Returns the lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SingleInstanceLock {
    fn drop(&mut self) {
        // Explicitly unlock before closing so a concurrent thread mid-fork cannot
        // momentarily keep the open file description lock alive.
        let _ = flock(&self._file, FlockOperation::Unlock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prevents_second_holder_and_releases_on_drop() {
        let nonce = crate::safe_fs::random_hex_id().unwrap_or_else(|_| "0".to_string());
        let dir = std::env::temp_dir().join(format!("ltk-lock-test-{nonce}"));
        let _ = std::fs::remove_dir_all(&dir);
        let lock_path = dir.join("daemon.lock");

        let first = SingleInstanceLock::acquire(&lock_path);
        assert!(first.is_ok(), "first acquire failed: {first:?}");

        let second = SingleInstanceLock::acquire(&lock_path);
        assert!(matches!(second, Err(CoreError::AlreadyRunning { .. })));

        drop(first);

        let third = SingleInstanceLock::acquire(&lock_path);
        assert!(third.is_ok(), "third acquire failed: {third:?}");

        drop(third);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_symlink_lock_file() {
        let nonce = crate::safe_fs::random_hex_id().unwrap_or_else(|_| "0".to_string());
        let dir = std::env::temp_dir().join(format!("ltk-lock-sym-{nonce}"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());

        let target = dir.join("victim.txt");
        assert!(std::fs::write(&target, b"keep-me").is_ok());
        let lock_path = dir.join("daemon.lock");
        assert!(std::os::unix::fs::symlink(&target, &lock_path).is_ok());

        let res = SingleInstanceLock::acquire(&lock_path);
        assert!(matches!(res, Err(CoreError::InvalidPath(_))));
        assert_eq!(
            std::fs::read(&target).ok().as_deref(),
            Some(&b"keep-me"[..])
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
