//! Versioned configuration loading, schema migration, and atomic persistence.

use crate::error::{CoreError, Result};
use crate::safe_fs::{read_file_bounded_nofollow, sha256_hex, write_atomic_private};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

/// Current configuration schema version.
pub const CURRENT_SCHEMA_VERSION: u32 = 3;

/// Maximum allowed size of `config.toml` (1 MiB).
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Maximum length of a nearby device display name (characters).
pub const MAX_NEARBY_DEVICE_NAME_CHARS: usize = 64;

/// Maximum visibility duration in seconds for nearby discovery (1 hour).
pub const MAX_VISIBILITY_TIMEOUT_SECS: u64 = 3_600;

/// Maximum number of font families allowed in family-scoped width configuration.
pub const MAX_WIDTH_FAMILIES: usize = 32;

/// Maximum length (in Unicode characters) of a single font family name in width configuration.
pub const MAX_WIDTH_FAMILY_CHARS: usize = 128;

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
    /// System tray integration settings (C003 `P8-T01-R02`).
    #[serde(default)]
    pub tray: TrayConfig,
    /// Native cross-vendor MTA nearby sharing settings (C004 `P8-T01-R03`).
    #[serde(default)]
    pub nearby: NearbyConfig,
    /// System font selection and advanced font settings (C006 `P8-T01-R04`/`P8-T01-R05`).
    #[serde(default)]
    pub fonts: FontsConfig,
    /// Touchpad kinematics, inertia, and palm-suppression settings.
    #[serde(default)]
    pub touchpad: TouchpadConfig,
    /// Local automation workflow and script execution settings.
    #[serde(default)]
    pub automation: AutomationConfig,
    /// Unified global shortcut bindings (`action_id -> accelerator`).
    #[serde(default = "default_shortcuts")]
    pub shortcuts: BTreeMap<String, String>,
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
            tray: TrayConfig::default(),
            nearby: NearbyConfig::default(),
            fonts: FontsConfig::default(),
            touchpad: TouchpadConfig::default(),
            automation: AutomationConfig::default(),
            shortcuts: default_shortcuts(),
            modules: BTreeMap::new(),
        }
    }
}

fn default_shortcuts() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert("launcher.toggle".to_string(), "<Super>space".to_string());
    map.insert("clipboard.toggle".to_string(), "<Super>v".to_string());
    map.insert(
        "input.emergency_stop".to_string(),
        "<Super><Shift>F12".to_string(),
    );
    map
}

/// System tray module settings (C003 `P8-T01-R02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayConfig {
    /// Whether the tray integration module is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Whether bounded icon/menu rendering is requested when starting the desktop service.
    #[serde(default)]
    pub bounded_mode: bool,
    /// Optional settings sync toggle (strictly off by default; never syncs over network automatically).
    #[serde(default)]
    pub sync_enabled: bool,
    /// Relative filename inside `$XDG_CONFIG_HOME/linuxtoolkit` holding tray layout.
    #[serde(default = "default_tray_layout_file")]
    pub layout_file: String,
}

fn default_tray_layout_file() -> String {
    "desktop.json".to_string()
}

impl Default for TrayConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bounded_mode: false,
            sync_enabled: false,
            layout_file: default_tray_layout_file(),
        }
    }
}

/// Trusted peer entry eligible for per-device auto-accept (only when cryptographically verified).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDevice {
    /// Opaque stable identifier (never a raw Bluetooth/Wi-Fi MAC).
    pub device_id: String,
    /// User-visible device label.
    pub display_name: String,
    /// Vendor identifier (e.g. `vivo`, `oppo`, `oneplus`, `realme`, `xiaomi`, `honor`, `meizu`).
    pub vendor: String,
    /// SHA-256 hex fingerprint of the peer's verified public identity/certificate.
    pub identity_fingerprint: String,
    /// Whether cryptographic identity verification succeeded (unverified peers cannot auto-accept).
    #[serde(default)]
    pub verified_identity: bool,
    /// Per-device auto-accept permission (requires `verified_identity == true`).
    #[serde(default)]
    pub auto_accept: bool,
    /// RFC 3339 timestamp when trust was recorded.
    #[serde(default)]
    pub added_at: String,
}

/// Default list of supported Mutual Transmission Alliance vendor identifiers.
pub fn default_nearby_vendors() -> Vec<String> {
    [
        "vivo",
        "iqoo",
        "oppo",
        "oneplus",
        "realme",
        "xiaomi",
        "redmi",
        "poco",
        "honor",
        "meizu",
        "lenovo",
        "generic_mta",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_nearby_device_name() -> String {
    "LinuxToolKit".to_string()
}
fn default_nearby_visibility_timeout() -> u64 {
    180
}
fn default_nearby_download_dir() -> String {
    "~/Downloads".to_string()
}
fn default_nearby_max_file_bytes() -> u64 {
    4 * 1024 * 1024 * 1024
}
fn default_nearby_max_total_bytes() -> u64 {
    16 * 1024 * 1024 * 1024
}
fn default_nearby_max_concurrent() -> usize {
    2
}
fn default_nearby_history_limit() -> usize {
    200
}

/// Native MTA nearby sharing settings (C004 `P8-T01-R03`).
///
/// Defaults strictly to disabled, invisible, auto-accept off, single-NIC disconnect off,
/// and legacy unverified compatibility mode off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearbyConfig {
    /// Master switch for the optional `nearby.mta` module (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Whether this device advertises itself as discoverable (default `false`).
    #[serde(default)]
    pub visible: bool,
    /// Global auto-accept switch (still restricted strictly to cryptographically verified trusted devices).
    #[serde(default)]
    pub auto_accept: bool,
    /// Broadcast display name (no control characters, max 64 chars).
    #[serde(default = "default_nearby_device_name")]
    pub device_name: String,
    /// Auto-hide timer for visibility in seconds (1..=3600).
    #[serde(default = "default_nearby_visibility_timeout")]
    pub visibility_timeout_secs: u64,
    /// Destination directory for received files (never auto-executed).
    #[serde(default = "default_nearby_download_dir")]
    pub download_dir: String,
    /// Enabled MTA vendor adapters (defaults to all alliance brands, not vivo-only).
    #[serde(default = "default_nearby_vendors")]
    pub supported_vendors: Vec<String>,
    /// Maximum size of a single received file in bytes.
    #[serde(default = "default_nearby_max_file_bytes")]
    pub max_file_bytes: u64,
    /// Maximum total size of a single transfer batch in bytes.
    #[serde(default = "default_nearby_max_total_bytes")]
    pub max_total_bytes: u64,
    /// Maximum concurrent active transfers (1..=8).
    #[serde(default = "default_nearby_max_concurrent")]
    pub max_concurrent_transfers: usize,
    /// Maximum redacted transfer history entries retained (0..=2000).
    #[serde(default = "default_nearby_history_limit")]
    pub history_max_entries: usize,
    /// Whether desktop notifications are shown for incoming requests/transfers.
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    /// Prefer Secret Service (`org.freedesktop.secrets`) for any ephemeral credentials.
    #[serde(default = "default_true")]
    pub use_secret_service: bool,
    /// Whether disconnecting a single non-concurrent Wi-Fi interface is allowed when explicitly confirmed per session.
    #[serde(default)]
    pub allow_single_nic_disconnect: bool,
    /// Whether restricted legacy unverified compatibility mode may ever be offered for per-session approval (default `false`).
    #[serde(default)]
    pub allow_legacy_compat_mode: bool,
    /// Trusted peer registry (auto-accept requires `verified_identity == true`).
    #[serde(default)]
    pub trusted_devices: Vec<TrustedDevice>,
    /// How `nearby send --keep-network` authorizes the privileged helper (default: prompt each time).
    #[serde(default)]
    pub keep_network_auth: KeepNetworkAuthorization,
    /// Desktop (Nautilus/tray) send uses an independent Wi-Fi Direct group owner through the
    /// privileged helper instead of switching the current Wi-Fi connection (default `false`).
    #[serde(default)]
    pub desktop_keep_network: bool,
    /// Unified band and network-continuity policy for send and receive (default: `smart`).
    #[serde(default)]
    pub transfer_policy: TransferPolicyMode,
    /// Whether temporary Wi-Fi disconnect may be used after explicit user approval (default `false`).
    #[serde(default)]
    pub allow_temp_disconnect: bool,
    /// Whether automatic fallback from 5 GHz to 2.4 GHz is permitted (default `true`).
    #[serde(default = "default_true")]
    pub allow_band_fallback: bool,
    /// Whether historical peer band success/failure (with TTL expiry) guides selection (default `true`).
    #[serde(default = "default_true")]
    pub remember_peer_band: bool,
    /// Preference for using a secondary independent wireless adapter when present (default `auto`).
    #[serde(default)]
    pub prefer_independent_nic: IndependentNicPreference,
    /// Whether advanced wireless diagnostics are exposed in the desktop UI (default `false`).
    #[serde(default)]
    pub show_network_diagnostics: bool,
}

/// Scope of the managed Fontconfig horizontal width matrix rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FontsWidthScope {
    /// Apply horizontal matrix scaling globally to all Fontconfig-matched fonts (including monospace).
    #[default]
    Global,
    /// Apply horizontal matrix scaling only to the configured font families.
    Families,
}

/// Normalizes and validates a list of font family names for family-scoped width rules.
pub fn normalize_width_families(families: &[String]) -> Result<Vec<String>> {
    if families.len() > MAX_WIDTH_FAMILIES {
        return Err(CoreError::ConfigParse(format!(
            "fonts.width_families supports at most {MAX_WIDTH_FAMILIES} families"
        )));
    }
    let mut normalized = Vec::with_capacity(families.len());
    let mut seen = HashSet::new();
    for raw in families {
        let name = raw.trim();
        if name.is_empty()
            || name.chars().count() > MAX_WIDTH_FAMILY_CHARS
            || name.chars().any(char::is_control)
        {
            return Err(CoreError::ConfigParse(format!(
                "invalid font family name in fonts.width_families: '{name}'"
            )));
        }
        let key = name.to_lowercase();
        if seen.insert(key) {
            normalized.push(name.to_string());
        }
    }
    Ok(normalized)
}

/// System font management settings (C006 `P8-T01-R04`/`P8-T01-R05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontsConfig {
    /// Whether user-initiated font writes (GNOME settings/import/advanced config) are enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Fontconfig glyph matrix X-scale percentage (`100` = disabled).
    #[serde(default = "default_fonts_width_percent")]
    pub width_percent: u8,
    /// Scope for horizontal width scaling (`global` for legacy compatibility, `families` recommended).
    #[serde(default)]
    pub width_scope: FontsWidthScope,
    /// Target font family names when `width_scope == FontsWidthScope::Families`.
    #[serde(default)]
    pub width_families: Vec<String>,
    /// GTK CSS letter spacing in tenths of a pixel (`0` = disabled, max 40 = 4.0px).
    #[serde(default)]
    pub letter_spacing_tenths_px: u16,
}

fn default_fonts_width_percent() -> u8 {
    100
}

impl Default for FontsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            width_percent: 100,
            width_scope: FontsWidthScope::Global,
            width_families: Vec::new(),
            letter_spacing_tenths_px: 0,
        }
    }
}

/// Touchpad kinematics and palm-suppression settings (backwards-compatible v3 section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchpadConfig {
    /// Whether opt-in touchpad enhancements are enabled (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Scroll sensitivity percentage (`25..=300`, default `100`).
    #[serde(default = "default_sensitivity_pct")]
    pub scroll_sensitivity_pct: u16,
    /// Gesture sensitivity percentage (`25..=300`, default `100`).
    #[serde(default = "default_sensitivity_pct")]
    pub gesture_sensitivity_pct: u16,
    /// Whether synthetic scroll inertia is enabled (default `false`).
    #[serde(default)]
    pub inertia_enabled: bool,
    /// Whether edge palm suppression is enabled (default `true`).
    #[serde(default = "default_true")]
    pub palm_suppression: bool,
}

fn default_sensitivity_pct() -> u16 {
    100
}

impl Default for TouchpadConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scroll_sensitivity_pct: default_sensitivity_pct(),
            gesture_sensitivity_pct: default_sensitivity_pct(),
            inertia_enabled: false,
            palm_suppression: true,
        }
    }
}

/// Local automation engine settings (backwards-compatible v3 section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomationConfig {
    /// Whether the automation module is enabled (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Whether automation actions may send desktop notifications (default `true`).
    #[serde(default = "default_true")]
    pub allow_notifications: bool,
    /// Execution timeout for Lua scripts in milliseconds (`100..=30000`, default `2000`).
    #[serde(default = "default_lua_timeout_ms")]
    pub lua_timeout_ms: u64,
}

fn default_lua_timeout_ms() -> u64 {
    2_000
}

impl Default for AutomationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_notifications: true,
            lua_timeout_ms: default_lua_timeout_ms(),
        }
    }
}

/// Authorization mode for the privileged `ltk-nearby-helper` (keep-network send path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeepNetworkAuthorization {
    /// Ask for the administrator password (polkit prompt) on every keep-network session.
    #[default]
    Prompt,
    /// Install a polkit rule once so later keep-network sessions need no password prompt.
    Remember,
}

/// Unified transfer band / network continuity policy for both sending and receiving (C008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferPolicyMode {
    /// Keep existing network connected, prefer 5 GHz, fall back to 2.4 GHz automatically.
    #[default]
    Smart,
    /// Prioritize network continuity and historically reliable keep-network frequencies; never disconnect.
    KeepNetworkFirst,
    /// Prioritize throughput while keeping network connected; may request explicit temp-disconnect approval if authorized.
    HighSpeedFirst,
    /// Restrict transfers to 2.4 GHz (compatibility/testing).
    Band24Only,
    /// Restrict transfers to 5 GHz; fail with a clear reason rather than falling back silently.
    Band5Only,
}

/// Preference for selecting a secondary independent wireless NIC when multiple adapters exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IndependentNicPreference {
    /// Automatically prefer an idle secondary wireless NIC when available.
    #[default]
    Auto,
    /// Strongly prefer an independent wireless NIC and warn if none is idle.
    Prefer,
    /// Do not switch away from the primary wireless adapter.
    Off,
}

impl Default for NearbyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            visible: false,
            auto_accept: false,
            device_name: default_nearby_device_name(),
            visibility_timeout_secs: default_nearby_visibility_timeout(),
            download_dir: default_nearby_download_dir(),
            supported_vendors: default_nearby_vendors(),
            max_file_bytes: default_nearby_max_file_bytes(),
            max_total_bytes: default_nearby_max_total_bytes(),
            max_concurrent_transfers: default_nearby_max_concurrent(),
            history_max_entries: default_nearby_history_limit(),
            notifications_enabled: true,
            use_secret_service: true,
            allow_single_nic_disconnect: false,
            allow_legacy_compat_mode: false,
            trusted_devices: Vec::new(),
            keep_network_auth: KeepNetworkAuthorization::Prompt,
            desktop_keep_network: false,
            transfer_policy: TransferPolicyMode::Smart,
            allow_temp_disconnect: false,
            allow_band_fallback: true,
            remember_peer_band: true,
            prefer_independent_nic: IndependentNicPreference::Auto,
            show_network_diagnostics: false,
        }
    }
}

/// Validates a GTK/GNOME-style accelerator string such as `<Super><Shift>F12`.
pub fn validate_accelerator(value: &str) -> bool {
    if value.is_empty() || value.len() > 96 || !value.starts_with('<') {
        return false;
    }
    let mut key = value;
    let mut modified = false;
    while let Some(rest_after_lt) = key.strip_prefix('<') {
        let Some((modifier, rest)) = rest_after_lt.split_once('>') else {
            return false;
        };
        match modifier.to_ascii_lowercase().as_str() {
            "shift" => {}
            "super" | "control" | "ctrl" | "primary" | "alt" => modified = true,
            _ => return false,
        }
        key = rest;
    }
    modified
        && ((key.len() == 1 && key.as_bytes()[0].is_ascii_alphanumeric())
            || matches!(
                key,
                "Left"
                    | "Right"
                    | "Up"
                    | "Down"
                    | "Home"
                    | "End"
                    | "Page_Up"
                    | "Page_Down"
                    | "space"
            )
            || key
                .strip_prefix('F')
                .and_then(|number| number.parse::<u8>().ok())
                .is_some_and(|number| (1..=24).contains(&number)))
}

impl AppConfig {
    /// Validates cross-field invariants (shortcuts, tray layout path, nearby safety guards).
    pub fn validate(&self) -> Result<()> {
        // Validate tray layout filename stays strictly relative with no path traversal.
        if self.tray.layout_file.is_empty()
            || self.tray.layout_file.contains('/')
            || self.tray.layout_file.contains('\\')
            || self.tray.layout_file == "."
            || self.tray.layout_file == ".."
        {
            return Err(CoreError::ConfigParse(
                "tray.layout_file must be a single relative filename".into(),
            ));
        }

        // Validate nearby sharing bounds & security invariants.
        let name = &self.nearby.device_name;
        if name.is_empty()
            || name.chars().count() > MAX_NEARBY_DEVICE_NAME_CHARS
            || name.chars().any(char::is_control)
        {
            return Err(CoreError::ConfigParse(
                "nearby.device_name must be 1..=64 printable characters".into(),
            ));
        }
        if self.nearby.visibility_timeout_secs == 0
            || self.nearby.visibility_timeout_secs > MAX_VISIBILITY_TIMEOUT_SECS
        {
            return Err(CoreError::ConfigParse(format!(
                "nearby.visibility_timeout_secs must be 1..={MAX_VISIBILITY_TIMEOUT_SECS}"
            )));
        }
        if self.nearby.download_dir.is_empty()
            || self.nearby.download_dir.contains('\0')
            || self.nearby.download_dir.split('/').any(|seg| seg == "..")
        {
            return Err(CoreError::ConfigParse(
                "nearby.download_dir must not contain path traversal".into(),
            ));
        }
        if self.nearby.max_concurrent_transfers == 0 || self.nearby.max_concurrent_transfers > 8 {
            return Err(CoreError::ConfigParse(
                "nearby.max_concurrent_transfers must be 1..=8".into(),
            ));
        }
        if self.nearby.history_max_entries > 2_000 {
            return Err(CoreError::ConfigParse(
                "nearby.history_max_entries must be 0..=2000".into(),
            ));
        }
        let mut seen_ids = HashSet::new();
        for dev in &self.nearby.trusted_devices {
            if dev.device_id.is_empty()
                || dev.device_id.len() > 128
                || !seen_ids.insert(&dev.device_id)
            {
                return Err(CoreError::ConfigParse(
                    "invalid or duplicate trusted device_id".into(),
                ));
            }
            let valid_fp = dev.identity_fingerprint.len() == 64
                && dev
                    .identity_fingerprint
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit());
            if dev.auto_accept && (!dev.verified_identity || !valid_fp) {
                return Err(CoreError::ConfigParse(format!(
                    "trusted device '{}' cannot enable auto_accept without a verified SHA-256 identity fingerprint",
                    dev.device_id
                )));
            }
        }

        // Validate font management bounds.
        if !(50..=100).contains(&self.fonts.width_percent) {
            return Err(CoreError::ConfigParse(
                "fonts.width_percent must be 50..=100".into(),
            ));
        }
        let normalized_families = normalize_width_families(&self.fonts.width_families)?;
        if self.fonts.width_percent < 100
            && self.fonts.width_scope == FontsWidthScope::Families
            && normalized_families.is_empty()
        {
            return Err(CoreError::ConfigParse(
                "fonts.width_families must not be empty when width_scope is 'families' and width_percent < 100".into(),
            ));
        }
        if self.fonts.letter_spacing_tenths_px > 40 {
            return Err(CoreError::ConfigParse(
                "fonts.letter_spacing_tenths_px must be 0..=40 (0..=4.0px)".into(),
            ));
        }

        // Validate touchpad sensitivity bounds.
        if !(25..=300).contains(&self.touchpad.scroll_sensitivity_pct) {
            return Err(CoreError::ConfigParse(
                "touchpad.scroll_sensitivity_pct must be 25..=300".into(),
            ));
        }
        if !(25..=300).contains(&self.touchpad.gesture_sensitivity_pct) {
            return Err(CoreError::ConfigParse(
                "touchpad.gesture_sensitivity_pct must be 25..=300".into(),
            ));
        }

        // Validate automation script timeout bounds.
        if !(100..=30_000).contains(&self.automation.lua_timeout_ms) {
            return Err(CoreError::ConfigParse(
                "automation.lua_timeout_ms must be 100..=30000".into(),
            ));
        }

        // Validate clipboard bounds and shortcut hints.
        if !(16..=1_000).contains(&self.clipboard.preview_max_chars) {
            return Err(CoreError::ConfigParse(
                "clipboard.preview_max_chars must be 16..=1000".into(),
            ));
        }
        if self.clipboard.max_items == 0 || self.clipboard.max_items > 100_000 {
            return Err(CoreError::ConfigParse(
                "clipboard.max_items must be 1..=100000".into(),
            ));
        }
        if self.clipboard.max_item_bytes == 0 {
            return Err(CoreError::ConfigParse(
                "clipboard.max_item_bytes must be > 0".into(),
            ));
        }
        if self.clipboard.max_total_bytes < self.clipboard.max_item_bytes {
            return Err(CoreError::ConfigParse(
                "clipboard.max_total_bytes must be >= clipboard.max_item_bytes".into(),
            ));
        }
        for (field, accel) in [
            ("clipboard.shortcut_toggle", &self.clipboard.shortcut_toggle),
            (
                "clipboard.shortcut_previous",
                &self.clipboard.shortcut_previous,
            ),
            ("clipboard.shortcut_next", &self.clipboard.shortcut_next),
            (
                "clipboard.shortcut_private",
                &self.clipboard.shortcut_private,
            ),
        ] {
            if !accel.is_empty() && !validate_accelerator(accel) {
                return Err(CoreError::ConfigParse(format!(
                    "invalid accelerator for '{field}': '{accel}'"
                )));
            }
        }

        // Validate shortcut format and prevent duplicate accelerator collisions.
        let mut seen_accels: BTreeMap<String, String> = BTreeMap::new();
        for (action, accel) in &self.shortcuts {
            if action.is_empty() || !validate_accelerator(accel) {
                return Err(CoreError::ConfigParse(format!(
                    "invalid shortcut binding '{action}' = '{accel}'"
                )));
            }
            let norm = accel.to_ascii_lowercase();
            if let Some(prev) = seen_accels.insert(norm, action.clone()) {
                return Err(CoreError::ConfigParse(format!(
                    "shortcut conflict: '{prev}' and '{action}' both bind '{accel}'"
                )));
            }
        }
        Ok(())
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
        let Some(raw_bytes) = read_file_bounded_nofollow(&self.path, MAX_CONFIG_BYTES)? else {
            return Ok(LoadReport {
                config: AppConfig::default(),
                migrated_from: None,
                backup_path: None,
            });
        };
        let raw = String::from_utf8(raw_bytes)
            .map_err(|err| CoreError::ConfigParse(format!("config is not valid UTF-8: {err}")))?;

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
            config.validate()?;
            return Ok(LoadReport {
                config,
                migrated_from: None,
                backup_path: None,
            });
        }

        let backup_path = self.write_backup(version, raw.as_bytes())?;
        let migrated = match version {
            1 => migrate_v1_to_v3(&raw)?,
            2 => migrate_v2_to_v3(&raw)?,
            other => {
                return Err(CoreError::ConfigParse(format!(
                    "no migration path from schema_version {other}"
                )));
            }
        };

        migrated.validate()?;
        self.save(&migrated)?;
        Ok(LoadReport {
            config: migrated,
            migrated_from: Some(version),
            backup_path: Some(backup_path),
        })
    }

    /// Atomically writes `config` to disk using an exclusive random `0o600` temp file.
    pub fn save(&self, config: &AppConfig) -> Result<()> {
        config.validate()?;
        let serialized = toml::to_string_pretty(config)
            .map_err(|err| CoreError::ConfigParse(err.to_string()))?;
        write_atomic_private(&self.path, serialized.as_bytes())
    }

    fn write_backup(&self, version: u32, raw_bytes: &[u8]) -> Result<PathBuf> {
        let short_hash: String = sha256_hex(raw_bytes).chars().take(8).collect();

        let parent = self
            .path
            .parent()
            .ok_or_else(|| CoreError::InvalidPath("config path has no parent directory".into()))?;
        let backup = parent.join(format!("config.v{version}.{short_hash}.bak.toml"));
        write_atomic_private(&backup, raw_bytes)?;
        Ok(backup)
    }
}

fn migrate_v1_to_v3(raw: &str) -> Result<AppConfig> {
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

fn migrate_v2_to_v3(raw: &str) -> Result<AppConfig> {
    let mut cfg: AppConfig =
        toml::from_str(raw).map_err(|err| CoreError::ConfigParse(err.to_string()))?;
    debug_assert_eq!(cfg.schema_version, 2);
    cfg.schema_version = CURRENT_SCHEMA_VERSION;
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
    fn migrates_v2_to_v3_preserving_fields_and_safe_nearby_defaults() {
        let path = temp_config_path("v2-to-v3");
        if let Some(parent) = path.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
        }
        let v2 = r#"
schema_version = 2
[general]
language = "zh-CN"
theme = "dark"
log_level = "debug"
allow_network = false
"#;
        assert!(std::fs::write(&path, v2).is_ok());
        let report = ConfigStore::new(&path).load();
        assert!(report.is_ok());
        if let Ok(r) = report {
            assert_eq!(r.migrated_from, Some(2));
            assert_eq!(r.config.schema_version, CURRENT_SCHEMA_VERSION);
            assert_eq!(r.config.general.theme, "dark");
            assert!(!r.config.nearby.enabled);
            assert!(!r.config.nearby.visible);
            assert!(!r.config.nearby.auto_accept);
            assert!(!r.config.tray.sync_enabled);
            assert!(r
                .config
                .nearby
                .supported_vendors
                .iter()
                .any(|v| v == "oppo"));
            assert!(r
                .config
                .nearby
                .supported_vendors
                .iter()
                .any(|v| v == "vivo"));
            assert!(r
                .config
                .nearby
                .supported_vendors
                .iter()
                .any(|v| v == "xiaomi"));
            assert!(r.backup_path.as_ref().is_some_and(|p| p.exists()));
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn rejects_unverified_trusted_device_auto_accept_and_shortcut_conflicts() {
        let mut cfg = AppConfig::default();
        cfg.nearby.trusted_devices.push(TrustedDevice {
            device_id: "peer-1".into(),
            display_name: "Phone".into(),
            vendor: "oppo".into(),
            identity_fingerprint: "not-a-sha256".into(),
            verified_identity: false,
            auto_accept: true,
            added_at: "2026-12-27T08:00:00Z".into(),
        });
        assert!(cfg.validate().is_err());

        let mut cfg2 = AppConfig::default();
        cfg2.shortcuts
            .insert("custom.conflict".into(), "<super>space".into());
        assert!(cfg2.validate().is_err());
    }

    #[test]
    fn rejects_symlink_config_file() {
        let path = temp_config_path("symlink");
        if let Some(parent) = path.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
            let target = parent.join("real.toml");
            assert!(std::fs::write(&target, "schema_version = 3\n").is_ok());
            assert!(std::os::unix::fs::symlink(&target, &path).is_ok());
            assert!(ConfigStore::new(&path).load().is_err());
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
schema_version = 3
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

    #[test]
    fn validates_clipboard_config_bounds_and_shortcuts() {
        assert!(AppConfig::default().validate().is_ok());

        let mut cfg = AppConfig::default();
        cfg.clipboard.preview_max_chars = 8;
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.clipboard.preview_max_chars = 1_001;
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.clipboard.max_items = 0;
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.clipboard.max_items = 100_001;
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.clipboard.max_item_bytes = 0;
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.clipboard.max_total_bytes = cfg.clipboard.max_item_bytes - 1;
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.clipboard.shortcut_toggle = "invalid-accel".to_string();
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.clipboard.shortcut_private = String::new();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn fonts_width_scope_backwards_compat_and_validation() {
        let path = temp_config_path("fonts-width-scope");
        if let Some(parent) = path.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
        }
        // Legacy config without width_scope or width_families must deserialize cleanly.
        let legacy = r#"
schema_version = 3
[fonts]
enabled = true
width_percent = 90
letter_spacing_tenths_px = 5
"#;
        assert!(std::fs::write(&path, legacy).is_ok());
        let report = match ConfigStore::new(&path).load() {
            Ok(r) => r,
            Err(e) => panic!("load legacy fonts config: {e}"),
        };
        assert_eq!(report.config.fonts.width_percent, 90);
        assert_eq!(report.config.fonts.width_scope, FontsWidthScope::Global);
        assert!(report.config.fonts.width_families.is_empty());

        // Family-scoped config with width_percent < 100 requires at least one valid family.
        let mut cfg = AppConfig::default();
        cfg.fonts.enabled = true;
        cfg.fonts.width_percent = 90;
        cfg.fonts.width_scope = FontsWidthScope::Families;
        assert!(cfg.validate().is_err());

        cfg.fonts.width_families = vec!["Microsoft YaHei".into()];
        assert!(cfg.validate().is_ok());

        cfg.fonts.width_families = vec!["   ".into()];
        assert!(cfg.validate().is_err());

        cfg.fonts.width_families = vec!["Bad\nFamily".into()];
        assert!(cfg.validate().is_err());

        // Disabled (100%) allows empty families even with families scope.
        cfg.fonts.width_percent = 100;
        cfg.fonts.width_families = Vec::new();
        assert!(cfg.validate().is_ok());

        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn touchpad_and_automation_backwards_compat_and_validation() {
        let path = temp_config_path("touchpad-automation");
        if let Some(parent) = path.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
        }
        // Existing v3 config without [touchpad] or [automation] loads cleanly with defaults.
        let legacy = r#"
schema_version = 3
[general]
language = "en-US"
theme = "system"
log_level = "info"
allow_network = false
"#;
        assert!(std::fs::write(&path, legacy).is_ok());
        let report = match ConfigStore::new(&path).load() {
            Ok(r) => r,
            Err(e) => panic!("load legacy v3 config: {e}"),
        };
        assert_eq!(report.migrated_from, None);
        assert_eq!(report.config.schema_version, CURRENT_SCHEMA_VERSION);
        assert!(!report.config.touchpad.enabled);
        assert_eq!(report.config.touchpad.scroll_sensitivity_pct, 100);
        assert_eq!(report.config.touchpad.gesture_sensitivity_pct, 100);
        assert!(!report.config.touchpad.inertia_enabled);
        assert!(report.config.touchpad.palm_suppression);
        assert!(!report.config.automation.enabled);
        assert!(report.config.automation.allow_notifications);
        assert_eq!(report.config.automation.lua_timeout_ms, 2_000);

        // Partial sections fill remaining defaults.
        let partial = r#"
schema_version = 3
[touchpad]
enabled = true
scroll_sensitivity_pct = 150
[automation]
enabled = true
"#;
        assert!(std::fs::write(&path, partial).is_ok());
        let partial_report = match ConfigStore::new(&path).load() {
            Ok(r) => r,
            Err(e) => panic!("load partial v3 config: {e}"),
        };
        assert!(partial_report.config.touchpad.enabled);
        assert_eq!(partial_report.config.touchpad.scroll_sensitivity_pct, 150);
        assert_eq!(partial_report.config.touchpad.gesture_sensitivity_pct, 100);
        assert!(partial_report.config.touchpad.palm_suppression);
        assert!(partial_report.config.automation.enabled);
        assert!(partial_report.config.automation.allow_notifications);
        assert_eq!(partial_report.config.automation.lua_timeout_ms, 2_000);

        // Out-of-range values fail validation.
        let mut cfg = AppConfig::default();
        cfg.touchpad.scroll_sensitivity_pct = 24;
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.touchpad.gesture_sensitivity_pct = 301;
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.automation.lua_timeout_ms = 99;
        assert!(cfg.validate().is_err());

        let mut cfg = AppConfig::default();
        cfg.automation.lua_timeout_ms = 30_001;
        assert!(cfg.validate().is_err());

        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}
