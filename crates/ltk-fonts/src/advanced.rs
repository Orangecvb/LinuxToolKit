//! Managed advanced font configuration: GTK CSS letter spacing and Fontconfig horizontal scale.
//!
//! Both mechanisms write only LinuxToolKit-marked files/blocks inside the user's XDG config
//! directory, keep a backup of previous content, refuse to overwrite foreign files, and can be
//! revoked without touching the user's own CSS/rules or any system-level files.

use crate::error::{FontError, Result};
use crate::import::write_atomic;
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

/// Status of the managed Fontconfig width configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WidthStatus {
    /// Managed horizontal scale percentage (`100` = disabled).
    pub width_percent: u8,
    /// Whether the managed Fontconfig file exists.
    pub config_present: bool,
    /// Whether the existing file is foreign/corrupt (not a valid managed config).
    pub conflict: bool,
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
            gtk3_present: self.gtk3_path().exists(),
            gtk4_present: self.gtk4_path().exists(),
            gtk4_legacy_selector,
            conflict: structural_conflict || spacing[0] != spacing[1],
        };
        Ok((status, structural_conflict))
    }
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

    /// Applies horizontal glyph scaling (`100` removes the managed file).
    ///
    /// Verified feasible on Ubuntu 24.04 GTK3/Pango: Fontconfig's `matrix` X scale changes
    /// rendered glyph widths without changing font height. Existing applications must be
    /// restarted to pick up the new Fontconfig configuration.
    pub fn apply(&self, percent: u8) -> Result<WidthStatus> {
        if !(MIN_WIDTH_PERCENT..=100).contains(&percent) {
            return Err(FontError::Invalid(format!(
                "width percent {percent} is outside {MIN_WIDTH_PERCENT}..=100"
            )));
        }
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
        let xml = render_width_config(percent);
        write_atomic(&path, xml.as_bytes(), 0o644)?;
        self.status()
    }

    /// Reads the managed width percentage (`100` when no managed file exists).
    pub fn read_width_percent(&self) -> Result<u8> {
        match read_optional_regular(&self.path())? {
            Some(bytes) => Ok(parse_width_config(&bytes).unwrap_or(100)),
            None => Ok(100),
        }
    }

    /// Returns the Fontconfig width portion of the advanced status.
    pub fn status(&self) -> Result<WidthStatus> {
        let mut conflict = false;
        if let Some(bytes) = read_optional_regular(&self.path())? {
            if parse_width_config(&bytes).is_none() {
                conflict = true;
            }
        }
        Ok(WidthStatus {
            width_percent: self.read_width_percent()?,
            config_present: self.path().exists(),
            conflict,
        })
    }
}

fn render_width_config(percent: u8) -> String {
    let scale = percent as f64 / 100.0;
    format!(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n<!-- {FONTCONFIG_WIDTH_MARKER} -->\n<fontconfig>\n  <match target=\"font\">\n    <edit name=\"matrix\" mode=\"assign\">\n      <matrix>\n        <double>{scale:.3}</double><double>0</double>\n        <double>0</double><double>1</double>\n      </matrix>\n    </edit>\n  </match>\n</fontconfig>\n"
    )
}

fn parse_width_config(content: &[u8]) -> Option<u8> {
    let text = std::str::from_utf8(content).ok()?;
    if !text.contains(FONTCONFIG_WIDTH_MARKER) {
        return None;
    }
    let idx = text.find("<matrix>")?;
    let after = &text[idx + "<matrix>".len()..];
    let end = after.find("</matrix>")?;
    let inner = &after[..end];
    let value_start = inner.find("<double>")? + "<double>".len();
    let value_end = inner[value_start..].find("</double>")? + value_start;
    let scale = inner[value_start..value_end].trim().parse::<f64>().ok()?;
    if !scale.is_finite() || scale <= 0.0 {
        return None;
    }
    let percent = (scale * 100.0).round();
    if !(f64::from(MIN_WIDTH_PERCENT)..=100.0).contains(&percent) {
        return None;
    }
    Some(percent as u8)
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
}
