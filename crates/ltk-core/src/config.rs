//! Versioned configuration loading, schema migration, and atomic persistence.

use crate::error::{CoreError, Result};
use crate::safe_fs::write_atomic_private;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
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
    /// File search and live indexing settings.
    #[serde(default)]
    pub search: SearchConfig,
    /// Clipboard history, text expansion, and encryption settings.
    #[serde(default)]
    pub clipboard: ClipboardConfig,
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
            search: SearchConfig::default(),
            clipboard: ClipboardConfig::default(),
            modules: BTreeMap::new(),
        }
    }
}

/// Configuration for the file search and indexing module.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SearchConfig {
    /// Explicitly authorized root directories scanned by `search.index`.
    #[serde(default)]
    pub authorized_roots: Vec<String>,
    /// Whether the persistent Tantivy full-text index is enabled alongside metadata indexing.
    #[serde(default = "default_true")]
    pub enable_fulltext: bool,
}

fn default_true() -> bool {
    true
}

/// Configuration for the clipboard history and text expansion module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardConfig {
    /// Maximum active (non-deleted) items stored before evicting oldest non-favorites.
    #[serde(default = "default_clipboard_max_items")]
    pub max_items: usize,
    /// Maximum single item payload size in bytes.
    #[serde(default = "default_clipboard_max_item_bytes")]
    pub max_item_bytes: usize,
    /// Maximum total payload size in bytes across active and recycle-bin items.
    #[serde(default = "default_clipboard_max_total_bytes")]
    pub max_total_bytes: usize,
    /// Retention period for non-favorite active items in days.
    #[serde(default = "default_clipboard_retention_days")]
    pub retention_days: u64,
    /// Retention period for recycle-bin items in days.
    #[serde(default = "default_clipboard_recycle_days")]
    pub recycle_retention_days: u64,
    /// Additional app identifiers excluded from clipboard capture and expansion.
    #[serde(default)]
    pub extra_excluded_apps: Vec<String>,
    /// Whether content flagged as sensitive may be persisted (default false).
    #[serde(default)]
    pub store_sensitive: bool,
    /// Whether persisted clipboard history and snippets are encrypted at rest (default true).
    #[serde(default = "default_true")]
    pub encrypted_at_rest: bool,
    /// Maximum characters kept in clipboard previews (16..=1000).
    #[serde(default = "default_clipboard_preview_chars")]
    pub preview_max_chars: usize,
    /// Periodic cleanup interval in minutes (`0` disables periodic cleanup).
    #[serde(default = "default_clipboard_cleanup_minutes")]
    pub cleanup_interval_minutes: u64,
    /// Persist only favorite items while keeping non-favorites in memory for the session.
    #[serde(default)]
    pub persist_favorites_only: bool,
    /// Enable desktop notifications for clipboard captures.
    #[serde(default)]
    pub notifications_enabled: bool,
    /// Allow notification bodies to include item previews.
    #[serde(default)]
    pub notification_preview: bool,
    /// Shortcut hint for toggling the history panel.
    #[serde(default = "default_shortcut_toggle")]
    pub shortcut_toggle: String,
    /// Shortcut hint for previous history item.
    #[serde(default = "default_shortcut_previous")]
    pub shortcut_previous: String,
    /// Shortcut hint for next history item.
    #[serde(default = "default_shortcut_next")]
    pub shortcut_next: String,
    /// Shortcut hint for private mode.
    #[serde(default = "default_shortcut_private")]
    pub shortcut_private: String,
}

fn default_clipboard_max_items() -> usize {
    500
}
fn default_clipboard_max_item_bytes() -> usize {
    4 * 1024 * 1024
}
fn default_clipboard_max_total_bytes() -> usize {
    32 * 1024 * 1024
}
fn default_clipboard_retention_days() -> u64 {
    30
}
fn default_clipboard_recycle_days() -> u64 {
    7
}
fn default_clipboard_preview_chars() -> usize {
    120
}
fn default_clipboard_cleanup_minutes() -> u64 {
    60
}
fn default_shortcut_toggle() -> String {
    "<Super>v".to_string()
}
fn default_shortcut_previous() -> String {
    "<Ctrl>Page_Up".to_string()
}
fn default_shortcut_next() -> String {
    "<Ctrl>Page_Down".to_string()
}
fn default_shortcut_private() -> String {
    "<Super>p".to_string()
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            max_items: default_clipboard_max_items(),
            max_item_bytes: default_clipboard_max_item_bytes(),
            max_total_bytes: default_clipboard_max_total_bytes(),
            retention_days: default_clipboard_retention_days(),
            recycle_retention_days: default_clipboard_recycle_days(),
            extra_excluded_apps: Vec::new(),
            store_sensitive: false,
            encrypted_at_rest: true,
            preview_max_chars: default_clipboard_preview_chars(),
            cleanup_interval_minutes: default_clipboard_cleanup_minutes(),
            persist_favorites_only: false,
            notifications_enabled: false,
            notification_preview: false,
            shortcut_toggle: default_shortcut_toggle(),
            shortcut_previous: default_shortcut_previous(),
            shortcut_next: default_shortcut_next(),
            shortcut_private: default_shortcut_private(),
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

    /// Atomically writes `config` to disk using an exclusive random `0o600` temp file.
    pub fn save(&self, config: &AppConfig) -> Result<()> {
        let serialized = toml::to_string_pretty(config)
            .map_err(|err| CoreError::ConfigParse(err.to_string()))?;
        write_atomic_private(&self.path, serialized.as_bytes())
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
        write_atomic_private(&backup, raw_bytes)?;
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
        assert_eq!(
            std::fs::read_to_string(&path).ok().as_deref(),
            Some(content)
        );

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
        assert_eq!(
            std::fs::read_to_string(&path).ok().as_deref(),
            Some(content)
        );

        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
    #[test]
    fn clipboard_c002_fields_default_and_parse() {
        let path = temp_config_path("c002-clipboard");
        if let Some(parent) = path.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
        }
        let raw = r#"
schema_version = 2
[clipboard]
preview_max_chars = 44
cleanup_interval_minutes = 5
persist_favorites_only = true
notifications_enabled = true
notification_preview = true
shortcut_toggle = "<Super>c"
shortcut_previous = "<Alt>Left"
shortcut_next = "<Alt>Right"
shortcut_private = "<Super>l"
"#;
        assert!(std::fs::write(&path, raw).is_ok());
        let report = ConfigStore::new(&path).load();
        assert!(report.is_ok());
        if let Ok(report) = report {
            assert_eq!(report.config.clipboard.preview_max_chars, 44);
            assert_eq!(report.config.clipboard.cleanup_interval_minutes, 5);
            assert!(report.config.clipboard.persist_favorites_only);
            assert!(report.config.clipboard.notifications_enabled);
            assert!(report.config.clipboard.notification_preview);
            assert_eq!(report.config.clipboard.shortcut_toggle, "<Super>c");
            assert_eq!(report.config.clipboard.shortcut_private, "<Super>l");
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}
