//! Managed advanced font configuration: GTK CSS letter spacing and Fontconfig horizontal scale.
//!
//! Both mechanisms write only LinuxToolKit-marked files/blocks inside the user's XDG config
//! directory, keep a backup of previous content, refuse to overwrite foreign files, and can be
//! revoked without touching the user's own CSS/rules or any system-level files.

use crate::error::{FontError, Result};
use crate::import::write_atomic;
pub use ltk_core::config::{
    normalize_width_families, FontsWidthScope, MAX_WIDTH_FAMILIES, MAX_WIDTH_FAMILY_CHARS,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Start marker of the managed GTK CSS block.
pub const GTK_BLOCK_START: &str = "/* BEGIN LinuxToolKit font settings (managed) */";
/// End marker of the managed GTK CSS block.
pub const GTK_BLOCK_END: &str = "/* END LinuxToolKit font settings (managed) */";
/// Marker line identifying the managed Fontconfig width file.
pub const FONTCONFIG_WIDTH_MARKER: &str = "Managed by LinuxToolKit font settings";
/// File name of the managed Fontconfig width configuration.
pub const FONTCONFIG_WIDTH_FILE: &str = "50-linuxtoolkit-width.conf";
/// Maximum letter spacing accepted (4.0 px = 40 tenths).
pub const MAX_LETTER_SPACING_TENTHS: u16 = 40;
/// Minimum accepted horizontal width percentage.
pub const MIN_WIDTH_PERCENT: u8 = 50;
/// Maximum GTK CSS file size we will edit (512 KiB).
const MAX_CSS_BYTES: u64 = 512 * 1024;

/// Status of GTK CSS letter-spacing management across the two GTK major versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GtkCssStatus {
    /// Managed letter spacing in tenths of a pixel (`0` = disabled).
    pub letter_spacing_tenths_px: u16,
    /// Whether the GTK 3 stylesheet exists.
    pub gtk3_present: bool,
    /// Whether the GTK 4 stylesheet exists.
    pub gtk4_present: bool,
    /// Whether GTK4 still uses the managed selector from older releases.
    #[serde(default)]
    pub gtk4_legacy_selector: bool,
    /// Whether a stylesheet contains malformed/duplicated managed markers.
    pub conflict: bool,
}

/// Maximum external Fontconfig files inspected when warning about overlapping `matrix` rules.
const MAX_EXTERNAL_CONF_FILES: usize = 64;
/// Maximum directory entries considered while sorting candidate external `.conf` files.
const MAX_EXTERNAL_SCAN_CANDIDATES: usize = 1024;
/// Maximum bytes read per external Fontconfig file when scanning for `matrix` rules.
const MAX_EXTERNAL_CONF_BYTES: u64 = 64 * 1024;
/// Private dot-prefixed directory under `conf.d/` storing taken-over user width rule backups.
pub const TAKEOVER_BACKUP_DIR: &str = ".linuxtoolkit-takeover";

/// Result of scanning external Fontconfig `matrix` rules under `conf.d/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalMatrixScan {
    /// Matched external `matrix` rules sorted by filename (ascending Fontconfig order).
    pub rules: Vec<ExternalMatrixRule>,
    /// Whether the scan hit `MAX_EXTERNAL_CONF_FILES` or `MAX_EXTERNAL_SCAN_CANDIDATES` and skipped files.
    pub truncated: bool,
}

/// Classification of an external user Fontconfig file containing a `matrix` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalRuleKind {
    /// Single-purpose `<match target="font">` family-scoped `matrix` rule safe for user-confirmed migration.
    SimpleFamilyWidth,
    /// Single-purpose `<match target="font">` global `matrix` rule safe for user-confirmed migration.
    SimpleGlobalWidth,
    /// Contains other Fontconfig rules, unsupported tests/edits, or malformed XML; never auto-migrated.
    Complex,
}

/// Detailed read-only analysis of an external Fontconfig file containing a `matrix` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalMatrixRule {
    /// Single file name inside `conf.d/` (e.g. `99-yahei-width.conf`).
    pub file: String,
    /// Whether this rule is safe for user-confirmed takeover/migration.
    pub kind: ExternalRuleKind,
    /// Parsed horizontal scale percentage when simple and consistent.
    pub width_percent: Option<u8>,
    /// Target font family names for `SimpleFamilyWidth`.
    #[serde(default)]
    pub families: Vec<String>,
    /// Lowercase SHA-256 hex digest of the exact file bytes.
    pub sha256: String,
    /// Whether the filename sorts after `50-linuxtoolkit-width.conf` (thus overriding it).
    pub overrides_managed: bool,
    /// Explanation when `kind == ExternalRuleKind::Complex`.
    pub reason: Option<String>,
}

/// Persistent backup manifest created when a user explicitly confirms takeover of an external rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverManifest {
    /// Original file name inside `conf.d/`.
    pub original_name: String,
    /// SHA-256 of the original file bytes before backup.
    pub original_sha256: String,
    /// Backup file name inside `conf.d/.linuxtoolkit-takeover/`.
    pub backup_file: String,
    /// Migrated horizontal scale percentage.
    pub migrated_percent: u8,
    /// Migrated scope.
    pub migrated_scope: FontsWidthScope,
    /// Migrated family names.
    #[serde(default)]
    pub migrated_families: Vec<String>,
    /// Whether `50-linuxtoolkit-width.conf` existed before takeover (for full undo).
    #[serde(default)]
    pub had_previous_managed: bool,
    /// Previous managed width percent (when `had_previous_managed == true`).
    #[serde(default)]
    pub previous_managed_percent: Option<u8>,
    /// Previous managed scope (when `had_previous_managed == true`).
    #[serde(default)]
    pub previous_managed_scope: Option<FontsWidthScope>,
    /// Previous managed families (when `had_previous_managed == true`).
    #[serde(default)]
    pub previous_managed_families: Vec<String>,
    /// UTC timestamp when takeover happened.
    pub created_at: String,
}

/// Result of a user-confirmed takeover/migration of an external width rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverResult {
    /// Backup manifest persisted for undo/restore.
    pub manifest: TakeoverManifest,
    /// Updated managed width status.
    pub status: WidthStatus,
}

/// Result of restoring a previously taken-over external width rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreTakeoverResult {
    /// Restored file name inside `conf.d/`.
    pub restored_file: String,
    /// Verified SHA-256 matching the original manifest.
    pub sha256: String,
    /// Updated managed width status.
    pub status: WidthStatus,
}

/// Status of the managed Fontconfig width configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WidthStatus {
    /// Managed horizontal scale percentage (`100` = disabled).
    pub width_percent: u8,
    /// Scope of the managed Fontconfig matrix rule.
    #[serde(default)]
    pub scope: FontsWidthScope,
    /// Target font families when `scope == FontsWidthScope::Families`.
    #[serde(default)]
    pub families: Vec<String>,
    /// Whether the managed Fontconfig file exists.
    pub config_present: bool,
    /// Whether the existing file is foreign/corrupt (not a valid managed config).
    pub conflict: bool,
    /// Other user Fontconfig files under `conf.d/` that also assign `matrix`.
    #[serde(default)]
    pub external_matrix_rules: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fingerprint {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Fingerprint {
    fn from_meta(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

fn fingerprint(path: &Path) -> Result<Option<Fingerprint>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(FontError::Conflict(format!(
                    "{} is not a regular file",
                    path.display()
                )));
            }
            Ok(Some(Fingerprint::from_meta(&meta)))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(FontError::Io(format!(
            "cannot inspect {}: {err}",
            path.display()
        ))),
    }
}

fn verify_unchanged(path: &Path, expected: Option<Fingerprint>) -> Result<()> {
    let current = fingerprint(path)?;
    if current != expected {
        return Err(FontError::Conflict(format!(
            "{} changed externally while updating; refusing to overwrite user edits",
            path.display()
        )));
    }
    Ok(())
}

/// Combined status of all managed advanced font configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvancedStatus {
    /// GTK CSS status.
    pub gtk: GtkCssStatus,
    /// Fontconfig width status.
    pub fontconfig: WidthStatus,
    /// Whether a matching backup file exists next to a modified configuration.
    pub backups_present: bool,
}

/// Resolves the user XDG config home (`$XDG_CONFIG_HOME` or `~/.config`).
pub fn xdg_config_home() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        if !dir.is_empty() {
            let path = PathBuf::from(dir);
            validate_absolute_clean(&path, "XDG_CONFIG_HOME")?;
            return Ok(path);
        }
    }
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .ok_or_else(|| FontError::Io("HOME is not set".into()))?;
    let home = PathBuf::from(home);
    validate_absolute_clean(&home, "HOME")?;
    Ok(home.join(".config"))
}

fn validate_absolute_clean(path: &Path, label: &str) -> Result<()> {
    if !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(FontError::Invalid(format!(
            "{label} must be a normalized absolute path"
        )));
    }
    Ok(())
}

type CssWritePlan = (PathBuf, Option<Vec<u8>>, Option<Vec<u8>>);
type CssApplyPlan = (
    PathBuf,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Fingerprint>,
);

/// GTK CSS managed block writer for `$XDG_CONFIG_HOME/gtk-{3,4}.0/gtk.css`.
#[derive(Debug, Clone)]
pub struct GtkCssManager {
    config_home: PathBuf,
}

impl GtkCssManager {
    /// Creates a manager rooted at an explicit config home (tests/portable).
    pub fn new(config_home: PathBuf) -> Self {
        Self { config_home }
    }

    /// Creates a manager for the live user session.
    pub fn system() -> Result<Self> {
        Ok(Self {
            config_home: xdg_config_home()?,
        })
    }

    /// Returns the GTK 3 stylesheet path.
    pub fn gtk3_path(&self) -> PathBuf {
        self.config_home.join("gtk-3.0").join("gtk.css")
    }

    /// Returns the GTK 4 stylesheet path.
    pub fn gtk4_path(&self) -> PathBuf {
        self.config_home.join("gtk-4.0").join("gtk.css")
    }

    fn targets(&self) -> [PathBuf; 2] {
        [self.gtk3_path(), self.gtk4_path()]
    }

    /// Applies (or clears when `tenths == 0`) managed letter spacing in both GTK stylesheets.
    pub fn apply_letter_spacing(&self, tenths: u16) -> Result<GtkCssStatus> {
        self.write_letter_spacing(tenths, "textview")
    }

    pub(crate) fn restore_letter_spacing(&self, status: &GtkCssStatus) -> Result<GtkCssStatus> {
        let gtk4_selector = if status.gtk4_legacy_selector {
            "textview text"
        } else {
            "textview"
        };
        self.write_letter_spacing(status.letter_spacing_tenths_px, gtk4_selector)
    }

    fn write_letter_spacing(&self, tenths: u16, gtk4_selector: &str) -> Result<GtkCssStatus> {
        if tenths > MAX_LETTER_SPACING_TENTHS {
            return Err(FontError::Invalid(format!(
                "letter spacing {}.{}px exceeds maximum {}px",
                tenths / 10,
                tenths % 10,
                MAX_LETTER_SPACING_TENTHS / 10
            )));
        }
        let mut plans: Vec<CssApplyPlan> = Vec::new();
        for (path, selector) in self
            .targets()
            .into_iter()
            .zip(["textview text", gtk4_selector])
        {
            let block = render_css_block(tenths, selector);
            let expected = fingerprint(&path)?;
            let original = read_optional_regular(&path)?;
            let backup = read_optional_regular(&backup_path(&path))?;
            let updated =
                update_css_content(original.as_deref(), block.as_deref(), backup.as_deref())?;
            if original != updated {
                plans.push((path, original, updated, expected));
            }
        }
        let mut written: Vec<CssWritePlan> = Vec::new();
        for (path, original, updated, expected) in &plans {
            if let Err(err) = verify_unchanged(path, *expected) {
                return Err(rollback_css_writes(written, err));
            }
            if let Err(err) = write_css_target(path, original.as_deref(), updated.as_deref()) {
                return Err(rollback_css_writes(written, err));
            }
            written.push((path.clone(), original.clone(), updated.clone()));
        }
        self.status()
    }

    /// Reads current managed letter spacing; returns `0` when no managed block exists.
    pub fn read_letter_spacing_tenths(&self) -> Result<u16> {
        for path in self.targets() {
            if let Some(content) = read_optional_regular(&path)? {
                if let Ok(Some(_)) = find_block(&String::from_utf8_lossy(&content)) {
                    if let Some(tenths) = parse_managed_css_tenths(&content) {
                        return Ok(tenths);
                    }
                }
            }
        }
        Ok(0)
    }

    /// Returns the GTK CSS portion of the advanced status.
    pub fn status(&self) -> Result<GtkCssStatus> {
        Ok(self.inspect()?.0)
    }

    /// Inspects both GTK stylesheets and also reports whether any conflict is structural
    /// (malformed/duplicated markers, unparseable/out-of-range values) rather than just
    /// divergent well-formed managed spacings between GTK3 and GTK4.
    pub(crate) fn inspect(&self) -> Result<(GtkCssStatus, bool)> {
        let mut structural_conflict = false;
        let mut gtk4_legacy_selector = false;
        let mut spacing = [None; 2];
        for (index, path) in self.targets().into_iter().enumerate() {
            if let Some(content) = read_optional_regular(&path)? {
                let text = String::from_utf8_lossy(&content);
                let has_any_marker = text.contains(GTK_BLOCK_START) || text.contains(GTK_BLOCK_END);
                if has_any_marker {
                    match find_block(&text) {
                        Ok(Some((start, end))) => {
                            spacing[index] = parse_managed_css_tenths(&content);
                            if spacing[index].is_none() {
                                structural_conflict = true;
                            }
                            if index == 1 {
                                gtk4_legacy_selector = text[start..end]
                                    .lines()
                                    .any(|line| line.trim_start().starts_with("textview text {"));
                            }
                        }
                        Ok(None) | Err(_) => structural_conflict = true,
                    }
                }
            }
        }
        let status = GtkCssStatus {
            letter_spacing_tenths_px: spacing.into_iter().flatten().next().unwrap_or(0),
            gtk3_present: regular_file_exists_nofollow(&self.gtk3_path()),
            gtk4_present: regular_file_exists_nofollow(&self.gtk4_path()),
            gtk4_legacy_selector,
            conflict: structural_conflict || spacing[0] != spacing[1],
        };
        Ok((status, structural_conflict))
    }
}

fn regular_file_exists_nofollow(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false)
}

fn format_px(tenths: u16) -> String {
    if tenths % 10 == 0 {
        format!("{}", tenths / 10)
    } else {
        format!("{}.{}", tenths / 10, tenths % 10)
    }
}

fn render_css_block(tenths: u16, selector: &str) -> Option<String> {
    if tenths == 0 {
        return None;
    }
    Some(format!(
        "{GTK_BLOCK_START}\n/* Applies to GtkTextView. */\n{selector} {{ letter-spacing: {}px; }}\n{GTK_BLOCK_END}",
        format_px(tenths)
    ))
}

fn marker_line_offsets(content: &str, marker: &str) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut offset = 0usize;
    for line in content.split_inclusive('\n') {
        if line.trim() == marker {
            offsets.push(offset);
        }
        offset += line.len();
    }
    offsets
}

fn find_block(content: &str) -> Result<Option<(usize, usize)>> {
    let starts = marker_line_offsets(content, GTK_BLOCK_START);
    let ends = marker_line_offsets(content, GTK_BLOCK_END);
    match (starts.len(), ends.len()) {
        (0, 0) => Ok(None),
        (1, 1) => {
            let start = starts[0];
            let end_line = ends[0];
            if end_line < start {
                return Err(FontError::Conflict(
                    "managed GTK CSS block end marker appears before start marker".into(),
                ));
            }
            let line_len = content[end_line..].split('\n').next().map_or(0, str::len);
            Ok(Some((start, end_line + line_len)))
        }
        _ => Err(FontError::Conflict(
            "managed GTK CSS block markers are duplicated or incomplete".into(),
        )),
    }
}

fn apply_block_to(existing: &str, block: &str) -> String {
    if existing.is_empty() {
        format!("{block}\n")
    } else if existing.ends_with('\n') {
        format!("{existing}{block}\n")
    } else {
        format!("{existing}\n{block}\n")
    }
}

fn remove_block_range(content: &str, start: usize, end: usize) -> String {
    let mut out = String::new();
    out.push_str(&content[..start]);
    let mut rest = &content[end..];
    if let Some(stripped) = rest.strip_prefix('\n') {
        rest = stripped;
    }
    out.push_str(rest);
    out
}

fn update_css_content(
    existing: Option<&[u8]>,
    block: Option<&str>,
    backup: Option<&[u8]>,
) -> Result<Option<Vec<u8>>> {
    let content = match existing {
        Some(bytes) => String::from_utf8(bytes.to_vec())
            .map_err(|_| FontError::Conflict("existing gtk.css is not valid UTF-8".into()))?,
        None => String::new(),
    };
    let range = find_block(&content)?;
    let updated = match (range, block) {
        (None, None) => return Ok(existing.map(|b| b.to_vec())),
        (Some((start, end)), None) => {
            // If the file is exactly the original backup plus our managed block, restore the
            // exact original bytes (including trailing whitespace/newlines).
            let old_block = &content[start..end];
            if let Some(backup) = backup {
                if let Ok(backup_text) = String::from_utf8(backup.to_vec()) {
                    if apply_block_to(&backup_text, old_block) == content {
                        if backup_text.is_empty() {
                            return Ok(None);
                        }
                        return Ok(Some(backup_text.into_bytes()));
                    }
                }
            }
            remove_block_range(&content, start, end)
        }
        (Some((start, end)), Some(block)) => {
            let mut out = String::new();
            out.push_str(&content[..start]);
            out.push_str(block);
            out.push_str(&content[end..]);
            out
        }
        (None, Some(block)) => apply_block_to(&content, block),
    };
    if updated.is_empty() {
        Ok(None)
    } else {
        Ok(Some(updated.into_bytes()))
    }
}

fn parse_managed_css_tenths(content: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(content).ok()?;
    let range = find_block(text).ok()??;
    let block = &text[range.0..range.1];
    let idx = block.find("letter-spacing:")? + "letter-spacing:".len();
    let rest = block[idx..].trim_start();
    let value = rest.split("px").next()?.trim();
    let px = value.parse::<f64>().ok()?;
    if !px.is_finite() || px < 0.0 {
        return None;
    }
    let tenths = (px * 10.0).round();
    if !(0.0..=f64::from(MAX_LETTER_SPACING_TENTHS)).contains(&tenths) {
        return None;
    }
    Some(tenths as u16)
}

fn read_optional_regular(path: &Path) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(FontError::Conflict(format!(
                    "{} is not a regular file; refusing to edit it",
                    path.display()
                )));
            }
            if meta.len() > MAX_CSS_BYTES {
                return Err(FontError::Conflict(format!(
                    "{} exceeds the {} byte CSS limit",
                    path.display(),
                    MAX_CSS_BYTES
                )));
            }
            let mut data = Vec::new();
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(path)
                .and_then(|f| f.take(MAX_CSS_BYTES + 1).read_to_end(&mut data))
                .map_err(|e| FontError::Io(format!("cannot read {}: {e}", path.display())))?;
            if data.len() as u64 > MAX_CSS_BYTES {
                return Err(FontError::Conflict(format!(
                    "{} exceeds the {} byte CSS limit",
                    path.display(),
                    MAX_CSS_BYTES
                )));
            }
            Ok(Some(data))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(FontError::Io(format!(
            "cannot inspect {}: {err}",
            path.display()
        ))),
    }
}

fn ensure_parent_dirs(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Err(FontError::Invalid("path has no parent directory".into()));
    };
    let mut current = PathBuf::new();
    for comp in parent.components() {
        current.push(comp.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(FontError::Conflict(format!(
                        "path component is not a real directory: {}",
                        current.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|e| {
                    FontError::Io(format!("cannot create {}: {e}", current.display()))
                })?;
            }
            Err(err) => {
                return Err(FontError::Io(format!(
                    "cannot inspect {}: {err}",
                    current.display()
                )))
            }
        }
    }
    Ok(())
}

fn backup_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    path.with_file_name(format!("{name}.linuxtoolkit.bak"))
}

fn write_css_target(path: &Path, original: Option<&[u8]>, updated: Option<&[u8]>) -> Result<()> {
    ensure_parent_dirs(path)?;
    if let Some(original) = original {
        let already_managed = std::str::from_utf8(original)
            .map(|text| text.contains(GTK_BLOCK_START))
            .unwrap_or(false);
        let backup = backup_path(path);
        if !original.is_empty() && !already_managed && !backup.exists() {
            write_atomic(&backup, original, 0o600)?;
        }
    }
    match updated {
        Some(bytes) => write_atomic(path, bytes, 0o644),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(FontError::Io(format!(
                "cannot remove {}: {err}",
                path.display()
            ))),
        },
    }
}

fn rollback_css_writes(written: Vec<CssWritePlan>, error: FontError) -> FontError {
    let mut rollback_errors = Vec::new();
    for (done_path, before, _) in written.into_iter().rev() {
        if let Err(err) = restore_css_target(&done_path, before.as_deref()) {
            rollback_errors.push(err.to_string());
        }
    }
    if rollback_errors.is_empty() {
        error
    } else {
        FontError::Conflict(format!("{error}; rollback: {}", rollback_errors.join("; ")))
    }
}

fn restore_css_target(path: &Path, original: Option<&[u8]>) -> Result<()> {
    match original {
        Some(bytes) => {
            ensure_parent_dirs(path)?;
            write_atomic(path, bytes, 0o644)
        }
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(FontError::Io(format!(
                "cannot restore {}: {err}",
                path.display()
            ))),
        },
    }
}

/// Manager for the dedicated Fontconfig horizontal scaling file.
#[derive(Debug, Clone)]
pub struct FontconfigWidthManager {
    config_home: PathBuf,
}

impl FontconfigWidthManager {
    /// Creates a manager rooted at an explicit config home (tests/portable).
    pub fn new(config_home: PathBuf) -> Self {
        Self { config_home }
    }

    /// Creates a manager for the live user session.
    pub fn system() -> Result<Self> {
        Ok(Self {
            config_home: xdg_config_home()?,
        })
    }

    /// Returns the managed Fontconfig file path.
    pub fn path(&self) -> PathBuf {
        self.config_home
            .join("fontconfig")
            .join("conf.d")
            .join(FONTCONFIG_WIDTH_FILE)
    }

    /// Applies global horizontal glyph scaling (`100` removes the managed file).
    ///
    /// Verified feasible on Ubuntu 24.04 GTK3/GTK4/Pango: Fontconfig's `matrix` X scale changes
    /// rendered glyph widths without changing font height. Existing applications must be
    /// restarted to pick up the new Fontconfig configuration.
    pub fn apply(&self, percent: u8) -> Result<WidthStatus> {
        self.apply_scoped(percent, FontsWidthScope::Global, &[])
    }

    /// Applies scoped horizontal glyph scaling (`global` or explicit `families`; `100` removes).
    pub fn apply_scoped(
        &self,
        percent: u8,
        scope: FontsWidthScope,
        families: &[String],
    ) -> Result<WidthStatus> {
        if !(MIN_WIDTH_PERCENT..=100).contains(&percent) {
            return Err(FontError::Invalid(format!(
                "width percent {percent} is outside {MIN_WIDTH_PERCENT}..=100"
            )));
        }
        let normalized_families = if scope == FontsWidthScope::Families && percent < 100 {
            let list = normalize_width_families(families)
                .map_err(|e| FontError::Invalid(e.to_string()))?;
            if list.is_empty() {
                return Err(FontError::Invalid(
                    "at least one font family is required for family-scoped width scaling".into(),
                ));
            }
            list
        } else {
            Vec::new()
        };
        let path = self.path();
        ensure_parent_dirs(&path)?;
        let expected = fingerprint(&path)?;
        let existing = read_optional_regular(&path)?;
        if let Some(bytes) = &existing {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                FontError::Conflict("existing width config is not valid UTF-8".into())
            })?;
            if !text.contains(FONTCONFIG_WIDTH_MARKER) {
                return Err(FontError::Conflict(format!(
                    "{} exists but was not created by LinuxToolKit; refusing to modify it",
                    path.display()
                )));
            }
        }
        if percent == 100 {
            if let Some(bytes) = existing {
                verify_unchanged(&path, expected)?;
                let backup = backup_path(&path);
                if !backup.exists() && !bytes.is_empty() {
                    write_atomic(&backup, &bytes, 0o600)?;
                }
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(FontError::Io(format!(
                            "cannot remove {}: {err}",
                            path.display()
                        )))
                    }
                }
            }
            return self.status();
        }
        verify_unchanged(&path, expected)?;
        if let Some(bytes) = existing {
            let backup = backup_path(&path);
            if !backup.exists() && !bytes.is_empty() {
                write_atomic(&backup, &bytes, 0o600)?;
            }
        }
        let xml = render_width_config(percent, scope, &normalized_families);
        write_atomic(&path, xml.as_bytes(), 0o644)?;
        self.status()
    }

    /// Reads the managed width percentage (`100` when no managed file exists).
    pub fn read_width_percent(&self) -> Result<u8> {
        match read_optional_regular(&self.path())? {
            Some(bytes) => Ok(parse_width_config(&bytes).map_or(100, |(percent, _, _)| percent)),
            None => Ok(100),
        }
    }

    /// Returns the Fontconfig width portion of the advanced status.
    pub fn status(&self) -> Result<WidthStatus> {
        let mut conflict = false;
        let mut width_percent = 100;
        let mut scope = FontsWidthScope::Global;
        let mut families = Vec::new();
        let config_present = self.path().exists();
        if let Some(bytes) = read_optional_regular(&self.path())? {
            match parse_width_config(&bytes) {
                Some((p, s, f)) => {
                    width_percent = p;
                    scope = s;
                    families = f;
                }
                None => conflict = true,
            }
        }
        let external_matrix_rules = detect_external_matrix_rules(&self.config_home);
        Ok(WidthStatus {
            width_percent,
            scope,
            families,
            config_present,
            conflict,
            external_matrix_rules,
        })
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_unescape(input: &str) -> Option<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 1..];
        let semi = after.find(';')?;
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => return None,
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Some(out)
}

fn render_width_config(percent: u8, scope: FontsWidthScope, families: &[String]) -> String {
    let scale = percent as f64 / 100.0;
    let mut out = format!(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n<!-- {FONTCONFIG_WIDTH_MARKER} -->\n<fontconfig>\n"
    );
    match scope {
        FontsWidthScope::Global => {
            out.push_str(&format!(
                "  <match target=\"font\">\n    <edit name=\"matrix\" mode=\"assign\">\n      <matrix>\n        <double>{scale:.3}</double><double>0</double>\n        <double>0</double><double>1</double>\n      </matrix>\n    </edit>\n  </match>\n"
            ));
        }
        FontsWidthScope::Families => {
            for family in families {
                let escaped = xml_escape(family);
                out.push_str(&format!(
                    "  <match target=\"font\">\n    <test name=\"family\" compare=\"eq\">\n      <string>{escaped}</string>\n    </test>\n    <edit name=\"matrix\" mode=\"assign\">\n      <matrix>\n        <double>{scale:.3}</double><double>0</double>\n        <double>0</double><double>1</double>\n      </matrix>\n    </edit>\n  </match>\n"
                ));
            }
        }
    }
    out.push_str("</fontconfig>\n");
    out
}

fn parse_matrix_percent(block: &str) -> Option<u8> {
    let idx = block.find("<matrix>")?;
    let after = &block[idx + "<matrix>".len()..];
    let end = after.find("</matrix>")?;
    let inner = &after[..end];
    let mut values = Vec::with_capacity(4);
    let mut rest = inner;
    while let Some(s) = rest.find("<double>") {
        let after_s = &rest[s + "<double>".len()..];
        let e = after_s.find("</double>")?;
        let val = after_s[..e].trim().parse::<f64>().ok()?;
        if !val.is_finite() {
            return None;
        }
        values.push(val);
        rest = &after_s[e + "</double>".len()..];
    }
    if values.len() != 4 {
        return None;
    }
    let (xx, xy, yx, yy) = (values[0], values[1], values[2], values[3]);
    // Pure horizontal scaling only: reject shear/rotation/vertical scaling.
    if xy.abs() > 1e-6 || yx.abs() > 1e-6 || (yy - 1.0).abs() > 1e-6 || xx <= 0.0 {
        return None;
    }
    let percent = (xx * 100.0).round();
    if !(f64::from(MIN_WIDTH_PERCENT)..=100.0).contains(&percent) {
        return None;
    }
    Some(percent as u8)
}

fn parse_width_config(content: &[u8]) -> Option<(u8, FontsWidthScope, Vec<String>)> {
    let text = std::str::from_utf8(content).ok()?;
    if !text.contains(FONTCONFIG_WIDTH_MARKER) {
        return None;
    }
    let stripped = strip_xml_comments(text);
    let mut rest = stripped.as_str();
    let mut percent: Option<u8> = None;
    let mut families: Vec<String> = Vec::new();
    let mut match_count = 0usize;
    let mut has_global = false;
    while let Some(start) = rest.find("<match") {
        let after_start = &rest[start..];
        let end_rel = after_start.find("</match>")?;
        let block = &after_start[..end_rel + "</match>".len()];
        if !block.contains("name=\"matrix\"") || !block.contains("mode=\"assign\"") {
            return None;
        }
        let block_percent = parse_matrix_percent(block)?;
        if let Some(expected) = percent {
            if expected != block_percent {
                return None;
            }
        } else {
            percent = Some(block_percent);
        }
        let test_count = block.matches("<test").count();
        if test_count > 1 {
            return None;
        }
        if test_count == 1 {
            let test_start = block.find("<test")?;
            let test_end = block[test_start..].find("</test>")? + test_start;
            let test_block = &block[test_start..test_end];
            if !test_block.contains("name=\"family\"")
                || !test_block.contains("compare=\"eq\"")
                || test_block.matches("<string>").count() != 1
            {
                return None;
            }
            let s_start = test_block.find("<string>")? + "<string>".len();
            let s_end = test_block[s_start..].find("</string>")? + s_start;
            let family = xml_unescape(test_block[s_start..s_end].trim())?;
            if family.is_empty() || family.chars().count() > MAX_WIDTH_FAMILY_CHARS {
                return None;
            }
            families.push(family);
        } else {
            has_global = true;
        }
        match_count += 1;
        rest = &after_start[end_rel + "</match>".len()..];
    }
    let percent = percent?;
    if match_count == 0 {
        return None;
    }
    if has_global && families.is_empty() && match_count == 1 {
        Some((percent, FontsWidthScope::Global, Vec::new()))
    } else if !has_global && !families.is_empty() && families.len() == match_count {
        let normalized = normalize_width_families(&families).ok()?;
        if normalized.is_empty() {
            return None;
        }
        Some((percent, FontsWidthScope::Families, normalized))
    } else {
        None
    }
}

fn strip_xml_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        match after.find("-->") {
            Some(end) => rest = &after[end + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// Scans `<config_home>/fontconfig/conf.d/*.conf` (read-only, bounded, `O_NOFOLLOW`) for other
/// user Fontconfig rules that assign a `matrix` transform (such as `99-yahei-width.conf`).
/// Never modifies or deletes external user files.
pub fn detect_external_matrix_rules(config_home: &Path) -> Vec<String> {
    inspect_external_matrix_rules(config_home)
        .into_iter()
        .map(|rule| rule.file)
        .collect()
}

fn contains_matrix_attr(xml: &str) -> bool {
    for (idx, _) in xml.match_indices("name") {
        if idx > 0 {
            let prev = xml[..idx].chars().next_back();
            if !prev.is_some_and(|c| c.is_ascii_whitespace()) {
                continue;
            }
        }
        let rest = xml[idx + "name".len()..].trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        let after_eq = after_eq.trim_start();
        let Some(quote) = after_eq.chars().next() else {
            continue;
        };
        if quote != '"' && quote != '\'' {
            continue;
        }
        let value_rest = &after_eq[quote.len_utf8()..];
        if value_rest
            .strip_prefix("matrix")
            .is_some_and(|tail| tail.starts_with(quote))
        {
            return true;
        }
    }
    false
}

/// Performs detailed read-only analysis of external Fontconfig `matrix` rules under `conf.d/`.
///
/// Inspects at most `MAX_EXTERNAL_CONF_FILES` regular non-symlink `.conf` files (prioritizing
/// higher-precedence filenames when capped). Call [`inspect_external_matrix_rules_report`] to
/// check whether the directory scan was truncated.
pub fn inspect_external_matrix_rules(config_home: &Path) -> Vec<ExternalMatrixRule> {
    inspect_external_matrix_rules_report(config_home).rules
}

/// Performs detailed read-only analysis of external Fontconfig `matrix` rules under `conf.d/`,
/// reporting whether the bounded directory scan skipped any candidate files.
pub fn inspect_external_matrix_rules_report(config_home: &Path) -> ExternalMatrixScan {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let conf_dir = config_home.join("fontconfig").join("conf.d");
    let entries = match fs::read_dir(&conf_dir) {
        Ok(entries) => entries,
        Err(_) => {
            return ExternalMatrixScan {
                rules: Vec::new(),
                truncated: false,
            };
        }
    };
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    let mut scan_overflow = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == FONTCONFIG_WIDTH_FILE || !name_str.ends_with(".conf") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.len() > MAX_EXTERNAL_CONF_BYTES
        {
            continue;
        }
        if candidates.len() >= MAX_EXTERNAL_SCAN_CANDIDATES {
            scan_overflow = true;
            break;
        }
        candidates.push((name_str.to_string(), path));
    }
    // Sort descending before bounding so higher-precedence Fontconfig files (e.g. `99-*`)
    // are inspected first when a directory exceeds MAX_EXTERNAL_CONF_FILES.
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    let truncated = scan_overflow || candidates.len() > MAX_EXTERNAL_CONF_FILES;
    let mut rules = Vec::new();
    for (name_str, path) in candidates.into_iter().take(MAX_EXTERNAL_CONF_FILES) {
        let mut buf = Vec::new();
        let read_ok = fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .and_then(|f| f.take(MAX_EXTERNAL_CONF_BYTES + 1).read_to_end(&mut buf));
        if read_ok.is_err() || buf.len() as u64 > MAX_EXTERNAL_CONF_BYTES {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            continue;
        };
        let stripped = strip_xml_comments(text);
        if !contains_matrix_attr(&stripped) {
            continue;
        }
        let sha256 = ltk_core::sha256_hex(&buf);
        let overrides_managed = name_str.as_str() > FONTCONFIG_WIDTH_FILE;
        rules.push(classify_external_matrix_rule(
            &name_str,
            &stripped,
            sha256,
            overrides_managed,
        ));
    }
    rules.sort_by(|a, b| a.file.cmp(&b.file));
    ExternalMatrixScan { rules, truncated }
}

fn xml_open_tag(input: &str) -> Option<&str> {
    if !input.starts_with('<') {
        return None;
    }
    let mut in_quote: Option<char> = None;
    for (idx, ch) in input.char_indices().skip(1) {
        match in_quote {
            Some(q) if ch == q => in_quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => in_quote = Some(ch),
            None if ch == '>' => return Some(&input[..=idx]),
            None => {}
        }
    }
    None
}

fn xml_parse_open_tag(tag: &str) -> Option<(&str, Vec<(&str, &str)>)> {
    let inner = tag.strip_prefix('<')?.strip_suffix('>')?;
    let inner = inner.strip_suffix('/').unwrap_or(inner).trim_start();
    let name_end = inner
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(inner.len());
    let name = &inner[..name_end];
    if name.is_empty() {
        return None;
    }
    let mut rest = &inner[name_end..];
    let mut attrs = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let eq = rest.find('=')?;
        let key = rest[..eq].trim();
        if key.is_empty() || key.contains(|c: char| c.is_ascii_whitespace()) {
            return None;
        }
        let after_eq = rest[eq + 1..].trim_start();
        let quote = after_eq.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let val_start = quote.len_utf8();
        let val_end = after_eq[val_start..].find(quote)? + val_start;
        attrs.push((key, &after_eq[val_start..val_end]));
        rest = &after_eq[val_end + quote.len_utf8()..];
    }
    Some((name, attrs))
}

fn xml_attr<'a>(attrs: &[(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| *val)
}

fn classify_external_matrix_rule(
    file: &str,
    stripped_xml: &str,
    sha256: String,
    overrides_managed: bool,
) -> ExternalMatrixRule {
    let complex = |reason: &str| ExternalMatrixRule {
        file: file.to_string(),
        kind: ExternalRuleKind::Complex,
        width_percent: None,
        families: Vec::new(),
        sha256: sha256.clone(),
        overrides_managed,
        reason: Some(reason.to_string()),
    };
    if stripped_xml.contains("<alias")
        || stripped_xml.contains("<selectfont")
        || stripped_xml.contains("<include")
        || stripped_xml.contains("<dir")
        || stripped_xml.contains("<cachedir")
        || stripped_xml.contains("<rescan")
        || stripped_xml.contains("<config")
        || stripped_xml.contains("<description")
        || stripped_xml.contains("<![CDATA[")
        || stripped_xml.contains("<!ENTITY")
        || stripped_xml.matches("<edit").count() != stripped_xml.matches("<match").count()
    {
        return complex("contains non-width Fontconfig directives; manual review required");
    }
    let mut rest = stripped_xml;
    let mut percent: Option<u8> = None;
    let mut families = Vec::new();
    let mut match_count = 0usize;
    let mut has_global = false;
    while let Some(start) = rest.find("<match") {
        let after = &rest[start..];
        let Some(end_rel) = after.find("</match>") else {
            return complex("malformed <match> element");
        };
        let block = &after[..end_rel + "</match>".len()];
        let Some(match_tag) = xml_open_tag(block) else {
            return complex("malformed <match> opening tag");
        };
        let Some((match_name, match_attrs)) = xml_parse_open_tag(match_tag) else {
            return complex("malformed <match> attributes");
        };
        if match_name != "match" || xml_attr(&match_attrs, "target") != Some("font") {
            return complex("unsupported match target or edit directive");
        }
        if block.matches("<edit").count() != 1 {
            return complex("unsupported match target or edit directive");
        }
        let Some(edit_start) = block.find("<edit") else {
            return complex("unsupported match target or edit directive");
        };
        let Some(edit_tag) = xml_open_tag(&block[edit_start..]) else {
            return complex("malformed <edit> opening tag");
        };
        let Some((edit_name, edit_attrs)) = xml_parse_open_tag(edit_tag) else {
            return complex("malformed <edit> attributes");
        };
        if edit_name != "edit"
            || xml_attr(&edit_attrs, "name") != Some("matrix")
            || xml_attr(&edit_attrs, "mode") != Some("assign")
        {
            return complex("unsupported match target or edit directive");
        }
        let Some(block_percent) = parse_matrix_percent(block) else {
            return complex("matrix scale is missing, non-finite, or outside 50..=100%");
        };
        if let Some(expected) = percent {
            if expected != block_percent {
                return complex("multiple <match> blocks use different horizontal scale values");
            }
        } else {
            percent = Some(block_percent);
        }
        let test_count = block.matches("<test").count();
        if test_count > 1 {
            return complex("multiple <test> conditions inside one <match> block");
        }
        if test_count == 1 {
            let Some(ts) = block.find("<test") else {
                return complex("malformed <test> block");
            };
            let Some(te) = block[ts..].find("</test>") else {
                return complex("unterminated <test> block");
            };
            let tblock = &block[ts..ts + te];
            let Some(test_tag) = xml_open_tag(tblock) else {
                return complex("malformed <test> opening tag");
            };
            let Some((test_name, test_attrs)) = xml_parse_open_tag(test_tag) else {
                return complex("malformed <test> attributes");
            };
            let has_unsupported_attr = test_attrs
                .iter()
                .any(|(k, _)| matches!(*k, "qual" | "ignore_case" | "mode" | "target"));
            if test_name != "test"
                || xml_attr(&test_attrs, "name") != Some("family")
                || xml_attr(&test_attrs, "compare") != Some("eq")
                || has_unsupported_attr
                || tblock.matches("<string>").count() != 1
            {
                return complex("unsupported <test> condition (only family == string supported)");
            }
            let Some(ss) = tblock.find("<string>") else {
                return complex("missing <string> value");
            };
            let ss = ss + "<string>".len();
            let Some(se) = tblock[ss..].find("</string>") else {
                return complex("unterminated <string> value");
            };
            let Some(fam) = xml_unescape(tblock[ss..ss + se].trim()) else {
                return complex("invalid XML entity in family name");
            };
            if fam.is_empty() || fam.chars().count() > MAX_WIDTH_FAMILY_CHARS {
                return complex("invalid family name length");
            }
            families.push(fam);
        } else {
            has_global = true;
        }
        match_count += 1;
        rest = &after[end_rel + "</match>".len()..];
    }
    let Some(width_percent) = percent else {
        return complex("no <match> matrix rule found");
    };
    if has_global && families.is_empty() && match_count == 1 {
        ExternalMatrixRule {
            file: file.to_string(),
            kind: ExternalRuleKind::SimpleGlobalWidth,
            width_percent: Some(width_percent),
            families: Vec::new(),
            sha256,
            overrides_managed,
            reason: None,
        }
    } else if !has_global && !families.is_empty() && families.len() == match_count {
        let Ok(normalized_fams) = normalize_width_families(&families) else {
            return complex("family list failed validation");
        };
        ExternalMatrixRule {
            file: file.to_string(),
            kind: ExternalRuleKind::SimpleFamilyWidth,
            width_percent: Some(width_percent),
            families: normalized_fams,
            sha256,
            overrides_managed,
            reason: None,
        }
    } else {
        complex("mixed global and family-scoped rules in one file")
    }
}

/// Computes the effective horizontal width percentage in Fontconfig filename sort order,
/// respecting `Global` vs `Families` rule scopes.
pub fn effective_width_percent(
    managed: &WidthStatus,
    external_rules: &[ExternalMatrixRule],
) -> Option<u8> {
    let mut sorted: Vec<&ExternalMatrixRule> = external_rules
        .iter()
        .filter(|rule| rule.width_percent.is_some())
        .collect();
    sorted.sort_by(|a, b| a.file.cmp(&b.file));

    if !managed.config_present || managed.conflict {
        return sorted
            .into_iter()
            .rfind(|rule| rule.kind == ExternalRuleKind::SimpleGlobalWidth)
            .and_then(|rule| rule.width_percent);
    }

    let mut effective = managed.width_percent;
    for rule in sorted {
        if rule.file.as_str() <= FONTCONFIG_WIDTH_FILE {
            continue;
        }
        let Some(pct) = rule.width_percent else {
            continue;
        };
        match (managed.scope, rule.kind) {
            (_, ExternalRuleKind::SimpleGlobalWidth) => {
                effective = pct;
            }
            (FontsWidthScope::Families, ExternalRuleKind::SimpleFamilyWidth)
                if !managed.families.is_empty()
                    && managed
                        .families
                        .iter()
                        .all(|mf| rule.families.iter().any(|rf| rf.eq_ignore_ascii_case(mf))) =>
            {
                effective = pct;
            }
            _ => {}
        }
    }
    Some(effective)
}

fn validate_conf_filename(filename: &str) -> Result<()> {
    if filename.is_empty()
        || filename == FONTCONFIG_WIDTH_FILE
        || !filename.ends_with(".conf")
        || filename.contains('/')
        || filename.contains('\\')
        || filename == "."
        || filename == ".."
        || filename.chars().any(char::is_control)
    {
        return Err(FontError::Invalid(format!(
            "invalid external Fontconfig file name: '{filename}'"
        )));
    }
    Ok(())
}

fn takeover_dir(config_home: &Path) -> PathBuf {
    config_home
        .join("fontconfig")
        .join("conf.d")
        .join(TAKEOVER_BACKUP_DIR)
}

fn manifest_path(config_home: &Path, filename: &str) -> PathBuf {
    takeover_dir(config_home).join(format!("{filename}.manifest.json"))
}

/// Lists all persisted external Fontconfig takeover manifests.
pub fn list_takeovers(config_home: &Path) -> Result<Vec<TakeoverManifest>> {
    let dir = takeover_dir(config_home);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(FontError::Io(format!("cannot read takeover dir: {err}"))),
    };
    let mut manifests = Vec::new();
    for entry in entries.take(MAX_EXTERNAL_CONF_FILES).flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".manifest.json") {
            continue;
        }
        if let Some(bytes) = read_optional_regular(&entry.path())? {
            if let Ok(m) = serde_json::from_slice::<TakeoverManifest>(&bytes) {
                if validate_conf_filename(&m.original_name).is_ok()
                    && m.backup_file == format!("{}.orig", m.original_name)
                {
                    manifests.push(m);
                }
            }
        }
    }
    manifests.sort_by(|a, b| a.original_name.cmp(&b.original_name));
    Ok(manifests)
}

/// Transactionally takes over a simple external Fontconfig width rule after explicit user consent.
///
/// Refuses `Complex` rules, symlinks, non-regular files, and SHA-256 mismatches. Saves an exact
/// backup + JSON manifest under `conf.d/.linuxtoolkit-takeover/` (`0o700`/`0o600`), writes the
/// managed `50-linuxtoolkit-width.conf`, verifies both, and only then removes the original file.
pub fn takeover_external_width_rule(
    config_home: &Path,
    filename: &str,
    expected_sha256: Option<&str>,
) -> Result<TakeoverResult> {
    validate_conf_filename(filename)?;
    let conf_dir = config_home.join("fontconfig").join("conf.d");
    let target_path = conf_dir.join(filename);
    let expected_fp = fingerprint(&target_path)?
        .ok_or_else(|| FontError::Io(format!("external rule not found: {filename}")))?;
    let bytes = read_optional_regular(&target_path)?
        .ok_or_else(|| FontError::Io(format!("external rule not found: {filename}")))?;
    let actual_sha = ltk_core::sha256_hex(&bytes);
    if let Some(expected) = expected_sha256 {
        if !actual_sha.eq_ignore_ascii_case(expected.trim()) {
            return Err(FontError::Conflict(
                "external rule SHA-256 changed; reload before taking over".into(),
            ));
        }
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| FontError::Conflict("external rule is not valid UTF-8".into()))?;
    let stripped = strip_xml_comments(text);
    let analysis = classify_external_matrix_rule(
        filename,
        &stripped,
        actual_sha.clone(),
        filename > FONTCONFIG_WIDTH_FILE,
    );
    let (migrated_percent, migrated_scope, migrated_families) = match analysis.kind {
        ExternalRuleKind::SimpleFamilyWidth => (
            analysis
                .width_percent
                .ok_or_else(|| FontError::Conflict("missing width percent".into()))?,
            FontsWidthScope::Families,
            analysis.families,
        ),
        ExternalRuleKind::SimpleGlobalWidth => (
            analysis
                .width_percent
                .ok_or_else(|| FontError::Conflict("missing width percent".into()))?,
            FontsWidthScope::Global,
            Vec::new(),
        ),
        ExternalRuleKind::Complex => {
            return Err(FontError::Conflict(format!(
                "refusing automatic takeover of complex rule '{filename}': {}",
                analysis
                    .reason
                    .unwrap_or_else(|| "manual editing required".into())
            )));
        }
    };

    let bdir = takeover_dir(config_home);
    ensure_parent_dirs(&bdir.join("placeholder"))?;
    let _ = fs::set_permissions(&bdir, fs::Permissions::from_mode(0o700));
    let backup_file = format!("{filename}.orig");
    let backup_full = bdir.join(&backup_file);
    let mpath = manifest_path(config_home, filename);
    if fs::symlink_metadata(&backup_full).is_ok() || fs::symlink_metadata(&mpath).is_ok() {
        return Err(FontError::Conflict(format!(
            "backup already exists for '{filename}'; restore or inspect it first"
        )));
    }
    let manager = FontconfigWidthManager::new(config_home.to_path_buf());
    let prev_managed = manager.status()?;
    let prev_managed_bytes = read_optional_regular(&manager.path())?;
    write_atomic(&backup_full, &bytes, 0o600)?;
    let verified_backup = read_optional_regular(&backup_full)?
        .ok_or_else(|| FontError::Io("backup verification read failed".into()))?;
    if ltk_core::sha256_hex(&verified_backup) != actual_sha {
        let _ = fs::remove_file(&backup_full);
        return Err(FontError::Io("backup SHA-256 verification failed".into()));
    }

    let manifest = TakeoverManifest {
        original_name: filename.to_string(),
        original_sha256: actual_sha,
        backup_file,
        migrated_percent,
        migrated_scope,
        migrated_families: migrated_families.clone(),
        had_previous_managed: prev_managed.config_present && !prev_managed.conflict,
        previous_managed_percent: prev_managed
            .config_present
            .then_some(prev_managed.width_percent),
        previous_managed_scope: prev_managed.config_present.then_some(prev_managed.scope),
        previous_managed_families: if prev_managed.config_present {
            prev_managed.families.clone()
        } else {
            Vec::new()
        },
        created_at: chrono::Utc::now().to_rfc3339(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| FontError::Io(format!("cannot serialize takeover manifest: {e}")))?;
    if let Err(err) = write_atomic(&mpath, &manifest_bytes, 0o600) {
        let _ = fs::remove_file(&backup_full);
        return Err(err);
    }

    let status = match manager.apply_scoped(migrated_percent, migrated_scope, &migrated_families) {
        Ok(s) => s,
        Err(err) => {
            let _ = fs::remove_file(&backup_full);
            let _ = fs::remove_file(&mpath);
            return Err(err);
        }
    };
    if let Err(err) = verify_unchanged(&target_path, Some(expected_fp)) {
        // Restore previous managed file and clean takeover backup.
        match prev_managed_bytes {
            Some(old) => {
                let _ = write_atomic(&manager.path(), &old, 0o644);
            }
            None if !prev_managed.config_present => {
                let _ = fs::remove_file(manager.path());
            }
            None => {}
        }
        let _ = fs::remove_file(&backup_full);
        let _ = fs::remove_file(&mpath);
        return Err(err);
    }
    if let Err(err) = fs::remove_file(&target_path) {
        match prev_managed_bytes {
            Some(old) => {
                let _ = write_atomic(&manager.path(), &old, 0o644);
            }
            None if !prev_managed.config_present => {
                let _ = fs::remove_file(manager.path());
            }
            None => {}
        }
        let _ = fs::remove_file(&backup_full);
        let _ = fs::remove_file(&mpath);
        return Err(FontError::Io(format!(
            "cannot move original external rule after backup: {err}"
        )));
    }
    Ok(TakeoverResult { manifest, status })
}

/// Restores a previously taken-over external Fontconfig rule from its verified backup.
pub fn restore_external_width_rule(
    config_home: &Path,
    filename: &str,
) -> Result<RestoreTakeoverResult> {
    validate_conf_filename(filename)?;
    let mpath = manifest_path(config_home, filename);
    let manifest_bytes = read_optional_regular(&mpath)?
        .ok_or_else(|| FontError::Io(format!("no takeover backup for '{filename}'")))?;
    let manifest: TakeoverManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| FontError::Conflict(format!("corrupt takeover manifest: {e}")))?;
    if manifest.original_name != filename {
        return Err(FontError::Conflict(
            "takeover manifest name mismatch".into(),
        ));
    }
    let expected_backup_name = format!("{filename}.orig");
    if manifest.backup_file != expected_backup_name
        || manifest.backup_file.contains('/')
        || manifest.backup_file.contains('\\')
        || manifest.backup_file.contains("..")
        || manifest.backup_file.chars().any(char::is_control)
    {
        return Err(FontError::Conflict(
            "invalid backup filename in takeover manifest".into(),
        ));
    }
    let backup_full = takeover_dir(config_home).join(&manifest.backup_file);
    let original_bytes = read_optional_regular(&backup_full)?
        .ok_or_else(|| FontError::Conflict("takeover backup file is missing".into()))?;
    let actual_sha = ltk_core::sha256_hex(&original_bytes);
    if actual_sha != manifest.original_sha256 {
        return Err(FontError::Conflict(
            "takeover backup SHA-256 mismatch; refusing to restore corrupted file".into(),
        ));
    }
    let target_path = config_home.join("fontconfig").join("conf.d").join(filename);
    if fs::symlink_metadata(&target_path).is_ok() {
        return Err(FontError::Conflict(format!(
            "cannot restore '{filename}': a file already exists at that path"
        )));
    }
    let prev_managed_plan = if !manifest.had_previous_managed {
        None
    } else if let (Some(prev_pct), Some(prev_scope)) = (
        manifest.previous_managed_percent,
        manifest.previous_managed_scope,
    ) {
        Some((prev_pct, prev_scope))
    } else {
        return Err(FontError::Conflict(
            "takeover manifest missing previous managed state".into(),
        ));
    };
    let manager = FontconfigWidthManager::new(config_home.to_path_buf());
    let cur = manager.status()?;
    let matches_migrated = cur.config_present
        && !cur.conflict
        && cur.width_percent == manifest.migrated_percent
        && cur.scope == manifest.migrated_scope
        && cur.families == manifest.migrated_families;

    write_atomic(&target_path, &original_bytes, 0o644)?;
    let check_bytes = read_optional_regular(&target_path)?
        .ok_or_else(|| FontError::Io("restored file verification failed".into()))?;
    if ltk_core::sha256_hex(&check_bytes) != manifest.original_sha256 {
        let _ = fs::remove_file(&target_path);
        return Err(FontError::Io("restored file SHA-256 mismatch".into()));
    }
    let restore_managed_res = if !matches_migrated {
        Ok(())
    } else if let Some((prev_pct, prev_scope)) = prev_managed_plan {
        manager
            .apply_scoped(prev_pct, prev_scope, &manifest.previous_managed_families)
            .map(|_| ())
    } else {
        manager.apply(100).map(|_| ())
    };
    if let Err(err) = restore_managed_res {
        let _ = fs::remove_file(&target_path);
        return Err(err);
    }
    let _ = fs::remove_file(&backup_full);
    let _ = fs::remove_file(&mpath);
    let _ = fs::remove_dir(takeover_dir(config_home));
    let status = manager.status()?;
    Ok(RestoreTakeoverResult {
        restored_file: filename.to_string(),
        sha256: actual_sha,
        status,
    })
}

/// Resets both managed advanced font mechanisms without touching user content.
pub fn reset_advanced(config_home: &Path) -> Result<AdvancedStatus> {
    let gtk = GtkCssManager::new(config_home.to_path_buf());
    gtk.apply_letter_spacing(0)?;
    let width = FontconfigWidthManager::new(config_home.to_path_buf());
    width.apply(100)?;
    combined_status(config_home)
}

/// Builds the combined advanced status for a config home.
pub fn combined_status(config_home: &Path) -> Result<AdvancedStatus> {
    let gtk = GtkCssManager::new(config_home.to_path_buf()).status()?;
    let fontconfig = FontconfigWidthManager::new(config_home.to_path_buf()).status()?;
    let backups_present = [
        backup_path(&GtkCssManager::new(config_home.to_path_buf()).gtk3_path()),
        backup_path(&GtkCssManager::new(config_home.to_path_buf()).gtk4_path()),
        backup_path(&FontconfigWidthManager::new(config_home.to_path_buf()).path()),
    ]
    .iter()
    .any(|path| path.is_file());
    Ok(AdvancedStatus {
        gtk,
        fontconfig,
        backups_present,
    })
}

/// Refreshes the Fontconfig cache with `fc-cache -f` (best-effort helper for CLI).
pub fn refresh_fontconfig_cache() -> Result<()> {
    let program = if crate::exec::executable_exists("/usr/bin/fc-cache") {
        "/usr/bin/fc-cache"
    } else {
        "fc-cache"
    };
    let output = crate::exec::run_bounded(
        program,
        &["-f"],
        std::time::Duration::from_secs(30),
        256 * 1024,
    )
    .map_err(FontError::Tool)?;
    if output.success {
        Ok(())
    } else {
        Err(FontError::Tool(format!(
            "fc-cache failed: {}",
            output.stderr.trim()
        )))
    }
}

/// Sets executable-looking permissions helper for tests.
pub fn css_mode(path: &Path) -> Option<u32> {
    fs::symlink_metadata(path)
        .ok()
        .map(|meta| meta.permissions().mode() & 0o777)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ltk-fonts-adv-{tag}-{}-{}",
            std::process::id(),
            ltk_core::random_hex_id().unwrap_or_else(|_| "0".into())
        ));
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("create temp home: {e}");
        }
        dir
    }

    #[test]
    fn gtk_css_preserves_user_css_and_removes_only_managed_block() {
        let home = temp_home("css");
        let manager = GtkCssManager::new(home.clone());
        if let Err(e) = fs::create_dir_all(home.join("gtk-3.0")) {
            panic!("mkdir: {e}");
        }
        let user_css = "window { background-color: #123456; }   \n\n";
        if let Err(e) = fs::write(manager.gtk3_path(), user_css) {
            panic!("write user css: {e}");
        }
        let status = match manager.apply_letter_spacing(5) {
            Ok(status) => status,
            Err(e) => panic!("apply css: {e}"),
        };
        assert_eq!(status.letter_spacing_tenths_px, 5);
        let content = fs::read_to_string(manager.gtk3_path()).unwrap_or_default();
        assert!(content.contains(user_css.trim()));
        assert!(content.contains("letter-spacing: 0.5px"));
        let backup = backup_path(&manager.gtk3_path());
        assert!(backup.is_file());
        assert_eq!(fs::read_to_string(&backup).unwrap_or_default(), user_css);
        assert!(manager.gtk4_path().is_file());
        let gtk4 = fs::read_to_string(manager.gtk4_path()).unwrap_or_default();
        assert!(content.contains("textview text { letter-spacing: 0.5px; }"));
        assert!(gtk4.contains("textview { letter-spacing: 0.5px; }"));
        let old_gtk4 = gtk4.replace("textview {", "textview text {");
        assert!(fs::write(manager.gtk4_path(), old_gtk4).is_ok());
        assert!(manager
            .status()
            .is_ok_and(|status| status.gtk4_legacy_selector));

        // Re-applying replaces the mark, never duplicates it.
        if let Err(e) = manager.apply_letter_spacing(10) {
            panic!("reapply: {e}");
        }
        let content = fs::read_to_string(manager.gtk3_path()).unwrap_or_default();
        assert_eq!(content.matches(GTK_BLOCK_START).count(), 1);
        assert!(content.contains("letter-spacing: 1px"));
        assert_eq!(manager.read_letter_spacing_tenths().ok(), Some(10));
        assert!(manager
            .status()
            .is_ok_and(|status| !status.gtk4_legacy_selector));

        // Clearing removes only the managed block and restores the absence of gtk4.css.
        if let Err(e) = manager.apply_letter_spacing(0) {
            panic!("clear: {e}");
        }
        let content = fs::read_to_string(manager.gtk3_path()).unwrap_or_default();
        assert_eq!(content, user_css);
        assert_eq!(
            fs::read_to_string(&backup).unwrap_or_default(),
            user_css,
            "backup must remain the original user CSS across re-applies"
        );
        assert!(!manager.gtk4_path().exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn gtk_status_detects_divergent_blocks_and_indented_markers_clear_cleanly() {
        let home = temp_home("divergent-css");
        let manager = GtkCssManager::new(home.clone());
        let installed = manager.apply_letter_spacing(5);
        assert!(installed.is_ok_and(|status| !status.conflict));
        let gtk4 = manager.gtk4_path();
        let managed = fs::read_to_string(&gtk4).unwrap_or_default();
        let user_css = "label { color: red; }\n";
        let changed = format!(
            "{}{user_css}",
            managed
                .replace("0.5px", "2px")
                .replace(GTK_BLOCK_END, &format!("  {GTK_BLOCK_END}  "))
        );
        assert!(fs::write(&gtk4, changed).is_ok());
        assert!(manager.status().is_ok_and(|status| status.conflict));
        assert!(manager.apply_letter_spacing(0).is_ok());
        assert_eq!(fs::read_to_string(&gtk4).unwrap_or_default(), user_css);
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn gtk_css_refuses_inconsistent_markers_and_symlinks() {
        let home = temp_home("cssbad");
        let manager = GtkCssManager::new(home.clone());
        if let Err(e) = fs::create_dir_all(home.join("gtk-3.0")) {
            panic!("mkdir: {e}");
        }
        if let Err(e) = fs::write(manager.gtk3_path(), format!("{GTK_BLOCK_START}\nbroken\n")) {
            panic!("write: {e}");
        }
        assert!(manager.apply_letter_spacing(5).is_err());

        let other = temp_home("csslink");
        if let Err(e) = fs::create_dir_all(other.join("gtk-3.0")) {
            panic!("mkdir: {e}");
        }
        let target = other.join("target.css");
        if let Err(e) = fs::write(&target, b"user") {
            panic!("write target: {e}");
        }
        if let Err(e) = std::os::unix::fs::symlink(&target, other.join("gtk-3.0").join("gtk.css")) {
            panic!("symlink: {e}");
        }
        let link_manager = GtkCssManager::new(other.clone());
        assert!(link_manager.apply_letter_spacing(5).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap_or_default(), "user");
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn fontconfig_width_file_roundtrip_and_foreign_refusal() {
        let home = temp_home("width");
        let manager = FontconfigWidthManager::new(home.clone());
        let status = match manager.apply(85) {
            Ok(status) => status,
            Err(e) => panic!("apply width: {e}"),
        };
        assert_eq!(status.width_percent, 85);
        assert!(status.config_present);
        let xml = fs::read_to_string(manager.path()).unwrap_or_default();
        assert!(xml.contains(FONTCONFIG_WIDTH_MARKER));
        assert!(xml.contains("<double>0.850</double>"));
        assert_eq!(manager.read_width_percent().ok(), Some(85));

        // 100 removes the managed file.
        if let Err(e) = manager.apply(100) {
            panic!("disable width: {e}");
        }
        assert!(!manager.path().exists());
        assert_eq!(manager.read_width_percent().ok(), Some(100));

        // Foreign file at the managed path must be refused.
        if let Err(e) = fs::create_dir_all(manager.path().parent().unwrap_or(&home)) {
            panic!("mkdir: {e}");
        }
        if let Err(e) = fs::write(manager.path(), b"<fontconfig>foreign</fontconfig>") {
            panic!("write foreign: {e}");
        }
        assert!(manager.apply(90).is_err());
        assert_eq!(
            fs::read_to_string(manager.path()).unwrap_or_default(),
            "<fontconfig>foreign</fontconfig>"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn validates_ranges() {
        let home = temp_home("range");
        let css = GtkCssManager::new(home.clone());
        assert!(css.apply_letter_spacing(41).is_err());
        let width = FontconfigWidthManager::new(home.clone());
        assert!(width.apply(49).is_err());
        assert!(width.apply(101).is_err());
        assert!(css.apply_letter_spacing(0).is_ok());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn flags_out_of_range_css_and_width_as_conflicts() {
        let home = temp_home("oor");
        let css = GtkCssManager::new(home.clone());
        let gtk3_dir = home.join("gtk-3.0");
        assert!(fs::create_dir_all(&gtk3_dir).is_ok());
        assert!(fs::write(
            css.gtk3_path(),
            format!(
                "{GTK_BLOCK_START}\ntextview text {{ letter-spacing: 5px; }}\n{GTK_BLOCK_END}\n"
            )
        )
        .is_ok());
        assert!(css.status().is_ok_and(|s| s.conflict));
        assert!(css
            .inspect()
            .is_ok_and(|(s, structural)| s.conflict && structural));

        let width = FontconfigWidthManager::new(home.clone());
        assert!(fs::create_dir_all(width.path().parent().unwrap_or(&home)).is_ok());
        for bad_scale in ["0.250", "1.500"] {
            let xml = format!(
                "<!-- {FONTCONFIG_WIDTH_MARKER} -->\n<fontconfig><match><edit name=\"matrix\"><matrix><double>{bad_scale}</double></matrix></edit></match></fontconfig>"
            );
            assert!(fs::write(width.path(), xml).is_ok());
            assert!(width.status().is_ok_and(|s| s.conflict));
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn family_scoped_width_roundtrip_and_xml_escaping() {
        let home = temp_home("width-family");
        let manager = FontconfigWidthManager::new(home.clone());
        let families = vec![
            "Microsoft YaHei".to_string(),
            "思源 & 黑体 <测试>".to_string(),
        ];
        assert!(manager
            .apply_scoped(90, FontsWidthScope::Families, &[])
            .is_err());

        let status = match manager.apply_scoped(88, FontsWidthScope::Families, &families) {
            Ok(s) => s,
            Err(e) => panic!("apply scoped width: {e}"),
        };
        assert_eq!(status.width_percent, 88);
        assert_eq!(status.scope, FontsWidthScope::Families);
        assert_eq!(status.families, families);
        assert!(!status.conflict);
        let xml = fs::read_to_string(manager.path()).unwrap_or_default();
        assert!(xml.contains("<string>Microsoft YaHei</string>"));
        assert!(xml.contains("<string>思源 &amp; 黑体 &lt;测试&gt;</string>"));

        let read_back = match manager.status() {
            Ok(s) => s,
            Err(e) => panic!("status: {e}"),
        };
        assert_eq!(read_back.width_percent, 88);
        assert_eq!(read_back.scope, FontsWidthScope::Families);
        assert_eq!(read_back.families, families);

        assert!(manager
            .apply_scoped(100, FontsWidthScope::Families, &[])
            .is_ok());
        assert!(!manager.path().exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn detects_external_matrix_rules_without_touching_them() {
        let home = temp_home("width-external");
        let conf_dir = home.join("fontconfig").join("conf.d");
        assert!(fs::create_dir_all(&conf_dir).is_ok());
        let yahei = conf_dir.join("99-yahei-width.conf");
        let yahei_content = "<fontconfig><match><edit name=\"matrix\" mode=\"assign\"><matrix><double>0.9</double></matrix></edit></match></fontconfig>";
        assert!(fs::write(&yahei, yahei_content).is_ok());
        // Commented-out matrix rule must not trigger a warning.
        assert!(fs::write(
            conf_dir.join("98-commented.conf"),
            "<fontconfig><!-- name=\"matrix\" --></fontconfig>"
        )
        .is_ok());
        let rules = detect_external_matrix_rules(&home);
        assert_eq!(rules, vec!["99-yahei-width.conf".to_string()]);
        assert_eq!(
            fs::read_to_string(&yahei).unwrap_or_default(),
            yahei_content
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn takeover_and_restore_simple_external_rule_and_refuse_complex() {
        let home = temp_home("width-takeover");
        let conf_dir = home.join("fontconfig").join("conf.d");
        assert!(fs::create_dir_all(&conf_dir).is_ok());

        // Simple family rule (matching real 99-yahei-width.conf shape).
        let simple_xml = r#"<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
    <match target="font">
        <test name="family" compare="eq">
            <string>Microsoft YaHei</string>
        </test>
        <edit name="matrix" mode="assign">
            <matrix>
                <double>0.90</double>
                <double>0</double>
                <double>0</double>
                <double>1.00</double>
            </matrix>
        </edit>
    </match>
</fontconfig>"#;
        let yahei = conf_dir.join("99-yahei-width.conf");
        assert!(fs::write(&yahei, simple_xml).is_ok());

        // Complex rule must be classified Complex and refused takeover.
        let complex_xml = r#"<fontconfig>
  <alias><family>sans-serif</family><prefer><family>Ubuntu</family></prefer></alias>
  <match target="font"><edit name="matrix" mode="assign"><matrix><double>0.9</double><double>0</double><double>0</double><double>1</double></matrix></edit></match>
</fontconfig>"#;
        let complex = conf_dir.join("99-complex.conf");
        assert!(fs::write(&complex, complex_xml).is_ok());

        let rules = inspect_external_matrix_rules(&home);
        assert_eq!(rules.len(), 2);
        let yahei_rule = rules.iter().find(|r| r.file == "99-yahei-width.conf");
        assert!(yahei_rule.is_some_and(|r| {
            r.kind == ExternalRuleKind::SimpleFamilyWidth
                && r.width_percent == Some(90)
                && r.families == vec!["Microsoft YaHei".to_string()]
                && r.overrides_managed
        }));
        assert!(takeover_external_width_rule(&home, "99-complex.conf", None).is_err());
        assert!(complex.exists());

        // Wrong SHA-256 must fail closed.
        assert!(takeover_external_width_rule(&home, "99-yahei-width.conf", Some("0000")).is_err());
        assert!(yahei.exists());

        // Valid takeover migrates to managed 50-linuxtoolkit-width.conf and backs up exact original.
        let sha = yahei_rule.map(|r| r.sha256.clone()).unwrap_or_default();
        let taken = match takeover_external_width_rule(&home, "99-yahei-width.conf", Some(&sha)) {
            Ok(res) => res,
            Err(e) => panic!("takeover failed: {e}"),
        };
        assert!(!yahei.exists());
        assert!(taken.status.config_present);
        assert_eq!(taken.status.width_percent, 90);
        assert_eq!(taken.status.scope, FontsWidthScope::Families);
        assert_eq!(taken.status.families, vec!["Microsoft YaHei".to_string()]);
        assert_eq!(list_takeovers(&home).unwrap_or_default().len(), 1);

        // Effective percent matches when no override remains.
        let remaining = inspect_external_matrix_rules(&home);
        assert_eq!(effective_width_percent(&taken.status, &remaining), Some(90));

        // Restore brings back byte-identical original file and clears manifest.
        let restored = match restore_external_width_rule(&home, "99-yahei-width.conf") {
            Ok(res) => res,
            Err(e) => panic!("restore failed: {e}"),
        };
        assert_eq!(restored.sha256, sha);
        assert_eq!(fs::read_to_string(&yahei).unwrap_or_default(), simple_xml);
        assert!(list_takeovers(&home).unwrap_or_default().is_empty());
        assert!(!restored.status.config_present);

        // Skewed / vertically scaled matrix must be classified Complex.
        let skew_xml = r#"<fontconfig><match target="font"><edit name="matrix" mode="assign"><matrix><double>0.9</double><double>0.2</double><double>0</double><double>1.0</double></matrix></edit></match></fontconfig>"#;
        let skew_file = conf_dir.join("99-skew.conf");
        assert!(fs::write(&skew_file, skew_xml).is_ok());
        assert!(takeover_external_width_rule(&home, "99-skew.conf", None).is_err());
        assert!(skew_file.exists());

        // Tampered backup_file traversal in manifest must fail closed.
        let outside_secret = home.join("secret.txt");
        assert!(fs::write(&outside_secret, b"do-not-touch").is_ok());
        let secret_sha = ltk_core::sha256_hex(b"do-not-touch");
        let bdir = takeover_dir(&home);
        assert!(fs::create_dir_all(&bdir).is_ok());
        let evil_manifest = TakeoverManifest {
            original_name: "99-evil.conf".into(),
            original_sha256: secret_sha,
            backup_file: "../../../secret.txt".into(),
            migrated_percent: 90,
            migrated_scope: FontsWidthScope::Global,
            migrated_families: Vec::new(),
            had_previous_managed: false,
            previous_managed_percent: None,
            previous_managed_scope: None,
            previous_managed_families: Vec::new(),
            created_at: "2026-12-28T00:00:00Z".into(),
        };
        assert!(fs::write(
            manifest_path(&home, "99-evil.conf"),
            serde_json::to_vec(&evil_manifest).unwrap_or_default()
        )
        .is_ok());
        assert!(restore_external_width_rule(&home, "99-evil.conf").is_err());
        assert!(outside_secret.exists());
        assert!(!conf_dir.join("99-evil.conf").exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn classify_preserves_apostrophes_and_handles_single_quoted_attrs() {
        let xml = r#"<fontconfig>
  <match target='font'>
    <test name='family' compare='eq'>
      <string>O'Reilly Sans</string>
    </test>
    <edit name='matrix' mode='assign'>
      <matrix>
        <double>0.85</double><double>0</double>
        <double>0</double><double>1</double>
      </matrix>
    </edit>
  </match>
</fontconfig>"#;
        let rule = classify_external_matrix_rule("99-oreilly.conf", xml, "abc".into(), true);
        assert_eq!(rule.kind, ExternalRuleKind::SimpleFamilyWidth);
        assert_eq!(rule.width_percent, Some(85));
        assert_eq!(rule.families, vec!["O'Reilly Sans".to_string()]);
    }

    #[test]
    fn effective_width_percent_respects_scopes() {
        let yahei_ext = ExternalMatrixRule {
            file: "99-yahei-width.conf".into(),
            kind: ExternalRuleKind::SimpleFamilyWidth,
            width_percent: Some(90),
            families: vec!["Microsoft YaHei".into()],
            sha256: "a".into(),
            overrides_managed: true,
            reason: None,
        };
        let global_ext = ExternalMatrixRule {
            file: "99-global-width.conf".into(),
            kind: ExternalRuleKind::SimpleGlobalWidth,
            width_percent: Some(92),
            families: Vec::new(),
            sha256: "b".into(),
            overrides_managed: true,
            reason: None,
        };

        let global_managed = WidthStatus {
            width_percent: 85,
            scope: FontsWidthScope::Global,
            families: Vec::new(),
            config_present: true,
            conflict: false,
            external_matrix_rules: vec!["99-yahei-width.conf".into()],
        };
        assert_eq!(
            effective_width_percent(&global_managed, std::slice::from_ref(&yahei_ext)),
            Some(85)
        );
        assert_eq!(
            effective_width_percent(&global_managed, &[yahei_ext.clone(), global_ext.clone()]),
            Some(92)
        );

        let ubuntu_managed = WidthStatus {
            width_percent: 85,
            scope: FontsWidthScope::Families,
            families: vec!["Ubuntu".into()],
            config_present: true,
            conflict: false,
            external_matrix_rules: vec!["99-yahei-width.conf".into()],
        };
        assert_eq!(
            effective_width_percent(&ubuntu_managed, std::slice::from_ref(&yahei_ext)),
            Some(85)
        );
        assert_eq!(
            effective_width_percent(&ubuntu_managed, std::slice::from_ref(&global_ext)),
            Some(92)
        );

        let yahei_managed = WidthStatus {
            width_percent: 85,
            scope: FontsWidthScope::Families,
            families: vec!["microsoft yahei".into()],
            config_present: true,
            conflict: false,
            external_matrix_rules: vec!["99-yahei-width.conf".into()],
        };
        assert_eq!(
            effective_width_percent(&yahei_managed, std::slice::from_ref(&yahei_ext)),
            Some(90)
        );

        let absent = WidthStatus {
            width_percent: 100,
            scope: FontsWidthScope::Global,
            families: Vec::new(),
            config_present: false,
            conflict: false,
            external_matrix_rules: Vec::new(),
        };
        assert_eq!(
            effective_width_percent(&absent, std::slice::from_ref(&yahei_ext)),
            None
        );
        assert_eq!(effective_width_percent(&absent, &[global_ext]), Some(92));
    }

    #[test]
    fn restore_skips_overwriting_drifted_managed_file_and_restores_when_unchanged() {
        let home = temp_home("width-restore-drift");
        let conf_dir = home.join("fontconfig").join("conf.d");
        assert!(fs::create_dir_all(&conf_dir).is_ok());

        let manager = FontconfigWidthManager::new(home.clone());
        assert!(manager
            .apply_scoped(80, FontsWidthScope::Families, &["Ubuntu".to_string()])
            .is_ok());

        let yahei_xml = r#"<fontconfig><match target="font"><test name="family" compare="eq"><string>Microsoft YaHei</string></test><edit name="matrix" mode="assign"><matrix><double>0.90</double><double>0</double><double>0</double><double>1.00</double></matrix></edit></match></fontconfig>"#;
        let yahei = conf_dir.join("99-yahei-width.conf");
        assert!(fs::write(&yahei, yahei_xml).is_ok());
        assert!(takeover_external_width_rule(&home, "99-yahei-width.conf", None).is_ok());

        // Drift: user changes the managed file after takeover.
        assert!(manager.apply(75).is_ok());
        let restored = match restore_external_width_rule(&home, "99-yahei-width.conf") {
            Ok(res) => res,
            Err(e) => panic!("restore failed: {e}"),
        };
        assert_eq!(restored.status.width_percent, 75);
        assert_eq!(restored.status.scope, FontsWidthScope::Global);
        assert_eq!(fs::read_to_string(&yahei).unwrap_or_default(), yahei_xml);
        assert!(list_takeovers(&home).unwrap_or_default().is_empty());

        // Clean round-trip without drift restores the previous managed 80% Ubuntu rule.
        assert!(manager
            .apply_scoped(80, FontsWidthScope::Families, &["Ubuntu".to_string()])
            .is_ok());
        assert!(takeover_external_width_rule(&home, "99-yahei-width.conf", None).is_ok());
        let restored_clean = match restore_external_width_rule(&home, "99-yahei-width.conf") {
            Ok(res) => res,
            Err(e) => panic!("clean restore failed: {e}"),
        };
        assert_eq!(restored_clean.status.width_percent, 80);
        assert_eq!(restored_clean.status.scope, FontsWidthScope::Families);
        assert_eq!(restored_clean.status.families, vec!["Ubuntu".to_string()]);
        assert!(list_takeovers(&home).unwrap_or_default().is_empty());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn restore_keeps_backup_and_manifest_on_corrupt_previous_state() {
        let home = temp_home("width-restore-corrupt");
        let conf_dir = home.join("fontconfig").join("conf.d");
        assert!(fs::create_dir_all(&conf_dir).is_ok());
        let yahei_xml = r#"<fontconfig><match target="font"><test name="family" compare="eq"><string>Microsoft YaHei</string></test><edit name="matrix" mode="assign"><matrix><double>0.90</double><double>0</double><double>0</double><double>1.00</double></matrix></edit></match></fontconfig>"#;
        let yahei = conf_dir.join("99-yahei-width.conf");
        assert!(fs::write(&yahei, yahei_xml).is_ok());
        let taken = match takeover_external_width_rule(&home, "99-yahei-width.conf", None) {
            Ok(res) => res,
            Err(e) => panic!("takeover failed: {e}"),
        };
        let mut bad_manifest = taken.manifest;
        bad_manifest.had_previous_managed = true;
        bad_manifest.previous_managed_percent = None;
        bad_manifest.previous_managed_scope = None;
        let mpath = manifest_path(&home, "99-yahei-width.conf");
        assert!(fs::write(
            &mpath,
            serde_json::to_vec(&bad_manifest).unwrap_or_default()
        )
        .is_ok());

        assert!(restore_external_width_rule(&home, "99-yahei-width.conf").is_err());
        assert!(!yahei.exists());
        assert!(mpath.exists());
        assert!(takeover_dir(&home)
            .join("99-yahei-width.conf.orig")
            .exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn gtk_status_does_not_follow_symlinks() {
        let home = temp_home("gtk-symlink");
        let target = home.join("real.css");
        assert!(fs::write(&target, b"/* user css */").is_ok());
        let gtk3_dir = home.join("gtk-3.0");
        assert!(fs::create_dir_all(&gtk3_dir).is_ok());
        assert!(std::os::unix::fs::symlink(&target, gtk3_dir.join("gtk.css")).is_ok());
        let manager = GtkCssManager::new(home.clone());
        // read_optional_regular refuses symlinks before constructing status.
        assert!(manager.status().is_err());
        assert!(!regular_file_exists_nofollow(&gtk3_dir.join("gtk.css")));
        assert!(regular_file_exists_nofollow(&target));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn inspect_external_matrix_rules_handles_attr_whitespace_and_reports_truncation() {
        let home = temp_home("ext-ws-trunc");
        let conf_dir = home.join("fontconfig").join("conf.d");
        assert!(fs::create_dir_all(&conf_dir).is_ok());

        let spaced_xml = r#"<fontconfig>
  <match target = "font">
    <test name = "family" compare = "eq">
      <string>Microsoft YaHei</string>
    </test>
    <edit name = "matrix" mode = "assign">
      <matrix>
        <double>0.88</double><double>0</double>
        <double>0</double><double>1.0</double>
      </matrix>
    </edit>
  </match>
</fontconfig>"#;
        let single_quoted_ws = "<fontconfig><match target='font'><edit name\t=\n'matrix' mode = 'assign'><matrix><double>0.92</double><double>0</double><double>0</double><double>1</double></matrix></edit></match></fontconfig>";
        let false_positive = r#"<fontconfig><dummy filename = "matrix"/></fontconfig>"#;
        assert!(fs::write(conf_dir.join("99-spaced.conf"), spaced_xml).is_ok());
        assert!(fs::write(conf_dir.join("98-tabbed.conf"), single_quoted_ws).is_ok());
        assert!(fs::write(conf_dir.join("97-false-positive.conf"), false_positive).is_ok());

        let report = inspect_external_matrix_rules_report(&home);
        assert!(!report.truncated);
        assert_eq!(report.rules.len(), 2);
        assert_eq!(report.rules[0].file, "98-tabbed.conf");
        assert_eq!(report.rules[0].kind, ExternalRuleKind::SimpleGlobalWidth);
        assert_eq!(report.rules[0].width_percent, Some(92));
        assert_eq!(report.rules[1].file, "99-spaced.conf");
        assert_eq!(report.rules[1].kind, ExternalRuleKind::SimpleFamilyWidth);
        assert_eq!(report.rules[1].width_percent, Some(88));
        assert_eq!(
            report.rules[1].families,
            vec!["Microsoft YaHei".to_string()]
        );

        // Adding enough dummy .conf files to exceed MAX_EXTERNAL_CONF_FILES must set `truncated`
        // while still prioritizing higher-precedence `99-*` / `98-*` rules.
        for i in 0..MAX_EXTERNAL_CONF_FILES {
            let path = conf_dir.join(format!("00-pad-{i:02}.conf"));
            assert!(fs::write(path, "<fontconfig/>").is_ok());
        }
        let capped = inspect_external_matrix_rules_report(&home);
        assert!(capped.truncated);
        assert_eq!(capped.rules.len(), 2);
        assert_eq!(capped.rules[0].file, "98-tabbed.conf");
        assert_eq!(capped.rules[1].file, "99-spaced.conf");

        let _ = fs::remove_dir_all(&home);
    }
}
