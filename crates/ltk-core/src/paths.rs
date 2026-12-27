//! XDG base directory resolution for LinuxToolKit.

use crate::error::{CoreError, Result};
use rustix::fs::{chmod, Mode};
use std::path::{Path, PathBuf};

const APP_DIR_NAME: &str = "linuxtoolkit";

/// Resolved XDG directory layout for configuration, data, cache, state, and runtime files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    /// Configuration directory (`$XDG_CONFIG_HOME/linuxtoolkit`).
    pub config_dir: PathBuf,
    /// Persistent data directory (`$XDG_DATA_HOME/linuxtoolkit`).
    pub data_dir: PathBuf,
    /// Ephemeral cache directory (`$XDG_CACHE_HOME/linuxtoolkit`).
    pub cache_dir: PathBuf,
    /// Runtime state directory (`$XDG_STATE_HOME/linuxtoolkit`).
    pub state_dir: PathBuf,
    /// User-private runtime directory (`$XDG_RUNTIME_DIR/linuxtoolkit`).
    pub runtime_dir: PathBuf,
    /// Whether the path set represents portable mode.
    pub portable: bool,
}

impl AppPaths {
    /// Resolves paths from standard XDG environment variables with `LTK_*_DIR` overrides.
    ///
    /// If `LTK_PORTABLE_DIR` is set to an absolute path, portable mode is automatically used.
    pub fn resolve() -> Result<Self> {
        if let Some(portable_root) = env_path("LTK_PORTABLE_DIR") {
            return Ok(Self::from_root(portable_root));
        }
        Self::resolve_xdg()
    }

    /// Resolves paths using an explicit optional portable root directory.
    pub fn resolve_with_portable(portable_root: Option<&Path>) -> Result<Self> {
        match portable_root {
            Some(root) => {
                if !root.is_absolute() {
                    return Err(CoreError::InvalidPath(
                        "portable root path must be absolute".into(),
                    ));
                }
                Ok(Self::from_root(root))
            }
            None => Self::resolve(),
        }
    }

    fn resolve_xdg() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        let config_dir = env_path("LTK_CONFIG_DIR")
            .or_else(|| env_path("XDG_CONFIG_HOME").map(|p| p.join(APP_DIR_NAME)))
            .or_else(|| home.as_ref().map(|h| h.join(".config").join(APP_DIR_NAME)))
            .ok_or_else(|| CoreError::InvalidPath("cannot determine config directory".into()))?;

        let data_dir = env_path("LTK_DATA_DIR")
            .or_else(|| env_path("XDG_DATA_HOME").map(|p| p.join(APP_DIR_NAME)))
            .or_else(|| {
                home.as_ref()
                    .map(|h| h.join(".local").join("share").join(APP_DIR_NAME))
            })
            .ok_or_else(|| CoreError::InvalidPath("cannot determine data directory".into()))?;

        let cache_dir = env_path("LTK_CACHE_DIR")
            .or_else(|| env_path("XDG_CACHE_HOME").map(|p| p.join(APP_DIR_NAME)))
            .or_else(|| home.as_ref().map(|h| h.join(".cache").join(APP_DIR_NAME)))
            .ok_or_else(|| CoreError::InvalidPath("cannot determine cache directory".into()))?;

        let state_dir = env_path("LTK_STATE_DIR")
            .or_else(|| env_path("XDG_STATE_HOME").map(|p| p.join(APP_DIR_NAME)))
            .or_else(|| {
                home.as_ref()
                    .map(|h| h.join(".local").join("state").join(APP_DIR_NAME))
            })
            .ok_or_else(|| CoreError::InvalidPath("cannot determine state directory".into()))?;

        let runtime_dir = env_path("LTK_RUNTIME_DIR")
            .or_else(|| env_path("XDG_RUNTIME_DIR").map(|p| p.join(APP_DIR_NAME)))
            .ok_or_else(|| {
                CoreError::InvalidPath(
                    "XDG_RUNTIME_DIR is not set (refusing insecure shared /tmp fallback)".into(),
                )
            })?;

        Ok(Self {
            config_dir,
            data_dir,
            cache_dir,
            state_dir,
            runtime_dir,
            portable: false,
        })
    }

    /// Creates an isolated path set rooted at `base` (intended for tests or portable mode).
    pub fn from_root(base: impl Into<PathBuf>) -> Self {
        let base = base.into();
        Self {
            config_dir: base.join("config"),
            data_dir: base.join("data"),
            cache_dir: base.join("cache"),
            state_dir: base.join("state"),
            runtime_dir: base.join("runtime"),
            portable: true,
        }
    }

    /// Default path to `config.toml`.
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    /// Default path to the daemon Unix domain socket.
    pub fn socket_path(&self) -> PathBuf {
        self.runtime_dir.join("daemon.sock")
    }

    /// Default path to the single-instance lock file.
    pub fn lock_path(&self) -> PathBuf {
        self.runtime_dir.join("daemon.lock")
    }

    /// Ensures all managed directories exist with owner-only (`0o700`) permissions on sensitive dirs.
    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.cache_dir,
            &self.state_dir,
            &self.runtime_dir,
        ] {
            ensure_private_dir(dir)?;
        }
        Ok(())
    }
}

/// Ensures `dir` exists as a real (non-symlink) directory and sets mode `0o700`.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::InvalidPath(format!(
                "refusing to chmod symlink directory: {}",
                dir.display()
            )));
        }
    }
    std::fs::create_dir_all(dir).map_err(|source| CoreError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let meta = std::fs::symlink_metadata(dir).map_err(|source| CoreError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::InvalidPath(format!(
            "refusing to chmod non-directory or symlink: {}",
            dir.display()
        )));
    }
    let mode = Mode::RUSR | Mode::WUSR | Mode::XUSR;
    chmod(dir, mode).map_err(|errno| CoreError::Io {
        path: dir.to_path_buf(),
        source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
    })?;
    Ok(())
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn from_root_uses_private_mode() {
        let dir = std::env::temp_dir().join(format!("ltk-paths-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_root(&dir);
        assert!(paths.ensure_dirs().is_ok());

        let meta = std::fs::metadata(&paths.runtime_dir).ok();
        assert!(meta.is_some());
        if let Some(m) = meta {
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
