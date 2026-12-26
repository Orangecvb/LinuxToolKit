//! Versioned configuration loading, schema migration, and atomic persistence.

use crate::error::{CoreError, Result};
use crate::paths::ensure_private_dir;
use rustix::fs::{chmod, Mode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Current configuration schema version.
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

/// Root configuration document stored in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Configuration schema version.
    pub schema_version: u32,
    /// General runtime settings.
    #[serde(default)]
    pub general: GeneralConfig,
    /// Privacy and sensitive-data exclusion policy.
    #[serde(default)]
    pub privacy: PrivacyConfig,
    /// Per-module enablement and settings.
    #[serde(default)]
    pub modules: BTreeMap<String, ModuleConfig>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            general: GeneralConfig::default(),
            privacy: PrivacyConfig::default(),
            modules: BTreeMap::new(),
        }
    }
}

/// General runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneralConfig {
    /// Preferred UI language (`auto`, `zh-CN`, `en-US`, etc.).
    pub language: String,
    /// Preferred theme (`system`, `light`, `dark`).
    pub theme: String,
    /// Log level filter (e.g. `info`, `debug`).
    pub log_level: String,
    /// Whether network features are permitted (always false by default).
    pub allow_network: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            language: "auto".to_string(),
            theme: "system".to_string(),
            log_level: "info".to_string(),
            allow_network: false,
        }
    }
}

/// Privacy defaults and sensitive path/application exclusions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyConfig {
    /// Directories excluded from indexing and automatic capture by default.
    pub excluded_dirs: Vec<String>,
    /// Application identifiers excluded from clipboard/input capture by default.
    pub excluded_apps: Vec<String>,
    /// Whether log redaction is enforced (defaults to true).
    pub redact_logs: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            excluded_dirs: vec![
                "~/.ssh".to_string(),
                "~/.gnupg".to_string(),
                "~/.password-store".to_string(),
                "~/.local/share/keyrings".to_string(),
                "~/.config/Bitwarden".to_string(),
                "~/.config/KeePassXC".to_string(),
            ],
            excluded_apps: vec![
                "org.keepassxc.KeePassXC".to_string(),
                "bitwarden".to_string(),
                "1password".to_string(),
                "seahorse".to_string(),
            ],
            redact_logs: true,
        }
    }
}

/// Configuration for a single optional module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleConfig {
    /// Whether the module should start automatically.
    pub enabled: bool,
    /// Timeout for lifecycle transitions in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    5_000
}

impl Default for ModuleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout_ms: default_timeout_ms(),
        }
    }
}

/// Outcome of loading a configuration file.
#[derive(Debug, Clone)]
pub struct LoadReport {
    /// Loaded (and possibly migrated) configuration.
    pub config: AppConfig,
    /// Original schema version before migration (`None` if defaults were created).
    pub migrated_from: Option<u32>,
    /// Path to the pre-migration backup file, if one was written.
    pub backup_path: Option<PathBuf>,
}

/// Versioned v1 configuration format kept strictly for migration.
#[derive(Debug, Deserialize)]
struct AppConfigV1 {
    schema_version: u32,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    log_level: Option<String>,
    #[serde(default)]
    enabled_modules: Vec<String>,
}

/// Loads, migrates, and atomically persists `config.toml`.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    /// Creates a store targeting `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the configuration file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads configuration from disk, migrating older versions safely with backup.
    ///
    /// - Missing file: returns default config without failing.
    /// - Corrupt TOML or missing `schema_version`: returns `CoreError::ConfigParse`
    ///   without overwriting the original file.
    /// - Future `schema_version`: returns `CoreError::UnsupportedConfigVersion`.
    /// - Older `schema_version` (`1`): creates a SHA-256-tagged backup before saving v2.
    pub fn load(&self) -> Result<LoadReport> {
        if !self.path.exists() {
            return Ok(LoadReport {
                config: AppConfig::default(),
                migrated_from: None,
                backup_path: None,
            });
        }

        let raw = std::fs::read_to_string(&self.path).map_err(|source| CoreError::Io {
            path: self.path.clone(),
            source,
        })?;

        let value: toml::Value =
            toml::from_str(&raw).map_err(|err| CoreError::ConfigParse(err.to_string()))?;

        let version_i64 = value
            .get("schema_version")
            .and_then(toml::Value::as_integer)
            .ok_or_else(|| CoreError::ConfigParse("missing integer field schema_version".into()))?;
        let version = u32::try_from(version_i64).map_err(|_| {
            CoreError::ConfigParse(format!("invalid schema_version value: {version_i64}"))
        })?;

        if version > CURRENT_SCHEMA_VERSION {
            return Err(CoreError::UnsupportedConfigVersion {
                found: version,
                supported: CURRENT_SCHEMA_VERSION,
            });
        }

        if version == CURRENT_SCHEMA_VERSION {
            let config: AppConfig =
                toml::from_str(&raw).map_err(|err| CoreError::ConfigParse(err.to_string()))?;
            return Ok(LoadReport {
                config,
                migrated_from: None,
                backup_path: None,
            });
        }

        let backup_path = self.write_backup(version, raw.as_bytes())?;
        let migrated = match version {
            1 => migrate_v1_to_v2(&raw)?,
            other => {
                return Err(CoreError::ConfigParse(format!(
                    "no migration path from schema_version {other}"
                )));
            }
        };

        self.save(&migrated)?;
        Ok(LoadReport {
            config: migrated,
            migrated_from: Some(version),
            backup_path: Some(backup_path),
        })
    }

    /// Atomically writes `config` to disk with owner-only (`0o600`) permissions.
    pub fn save(&self, config: &AppConfig) -> Result<()> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| CoreError::InvalidPath("config path has no parent directory".into()))?;
        ensure_private_dir(parent)?;

        let serialized =
            toml::to_string_pretty(config).map_err(|err| CoreError::ConfigParse(err.to_string()))?;
        let tmp_path = parent.join(format!(
            ".{}.tmp.{}",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config.toml"),
            std::process::id()
        ));

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|source| CoreError::Io {
                path: tmp_path.clone(),
                source,
            })?;

        chmod(&tmp_path, Mode::RUSR | Mode::WUSR).map_err(|errno| CoreError::Io {
            path: tmp_path.clone(),
            source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
        })?;

        file.write_all(serialized.as_bytes())
            .map_err(|source| CoreError::Io {
                path: tmp_path.clone(),
                source,
            })?;
        file.sync_all().map_err(|source| CoreError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        drop(file);

        std::fs::rename(&tmp_path, &self.path).map_err(|source| CoreError::Io {
            path: self.path.clone(),
            source,
        })?;

        Ok(())
    }

    fn write_backup(&self, version: u32, raw_bytes: &[u8]) -> Result<PathBuf> {
        let mut hasher = Sha256::new();
        hasher.update(raw_bytes);
        let digest = hasher.finalize();
        let short_hash = digest
            .iter()
            .take(4)
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        let parent = self
            .path
            .parent()
            .ok_or_else(|| CoreError::InvalidPath("config path has no parent directory".into()))?;
        let backup = parent.join(format!("config.v{version}.{short_hash}.bak.toml"));
        std::fs::write(&backup, raw_bytes).map_err(|source| CoreError::Io {
            path: backup.clone(),
            source,
        })?;
        chmod(&backup, Mode::RUSR | Mode::WUSR).map_err(|errno| CoreError::Io {
            path: backup.clone(),
            source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
        })?;
        Ok(backup)
    }
}

fn migrate_v1_to_v2(raw: &str) -> Result<AppConfig> {
    let v1: AppConfigV1 =
        toml::from_str(raw).map_err(|err| CoreError::ConfigParse(err.to_string()))?;
    debug_assert_eq!(v1.schema_version, 1);

    let mut cfg = AppConfig::default();
    if let Some(lang) = v1.language {
        cfg.general.language = lang;
    }
    if let Some(level) = v1.log_level {
        cfg.general.log_level = level;
    }
    for id in v1.enabled_modules {
        cfg.modules.insert(
            id,
            ModuleConfig {
                enabled: true,
                timeout_ms: default_timeout_ms(),
            },
        );
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_config_path(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ltk-cfg-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("config.toml")
    }

    #[test]
    fn migrates_v1_to_v2_with_backup() {
        let path = temp_config_path("migrate");
        if let Some(parent) = path.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
        }
        let v1 = r#"
schema_version = 1
language = "zh-CN"
log_level = "debug"
enabled_modules = ["search", "clipboard"]
"#;
        assert!(std::fs::write(&path, v1).is_ok());

        let store = ConfigStore::new(&path);
        let report = store.load();
        assert!(report.is_ok());
        if let Ok(r) = report {
            assert_eq!(r.migrated_from, Some(1));
            assert_eq!(r.config.schema_version, CURRENT_SCHEMA_VERSION);
            assert_eq!(r.config.general.language, "zh-CN");
            assert_eq!(r.config.general.log_level, "debug");
            assert!(!r.config.general.allow_network);
            assert!(r.config.modules.get("search").is_some_and(|m| m.enabled));
            assert!(r.config.modules.get("clipboard").is_some_and(|m| m.enabled));
            assert!(r.backup_path.as_ref().is_some_and(|p| p.exists()));
        }

        if let Ok(meta) = std::fs::metadata(&path) {
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn rejects_future_schema_without_overwriting() {
        let path = temp_config_path("future");
        if let Some(parent) = path.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
        }
        let content = "schema_version = 99\n";
        assert!(std::fs::write(&path, content).is_ok());

        let store = ConfigStore::new(&path);
        let err = store.load().err();
        assert!(matches!(
            err,
            Some(CoreError::UnsupportedConfigVersion { found: 99, .. })
        ));
        assert_eq!(std::fs::read_to_string(&path).ok().as_deref(), Some(content));

        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn rejects_corrupt_toml_without_overwriting() {
        let path = temp_config_path("corrupt");
        if let Some(parent) = path.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
        }
        let content = "schema_version = [broken";
        assert!(std::fs::write(&path, content).is_ok());

        let store = ConfigStore::new(&path);
        let err = store.load().err();
        assert!(matches!(err, Some(CoreError::ConfigParse(_))));
        assert_eq!(std::fs::read_to_string(&path).ok().as_deref(), Some(content));

        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}
