//! Read-only KDE Plasma font configuration detector (`kdeglobals`).
//!
//! Reads `[General]` font entries using bounded `O_NOFOLLOW` I/O and parses Qt
//! `QFont::toString()` values. Never writes or modifies user `kdeglobals`.

use crate::advanced::xdg_config_home;
use ltk_core::safe_fs::read_file_bounded_nofollow;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Maximum size read from `kdeglobals` (256 KiB).
pub const MAX_KDEGLOBALS_BYTES: u64 = 256 * 1024;

/// `[General]` font keys inspected in `kdeglobals`.
pub const KDE_FONT_KEYS: &[&str] = &[
    "font",
    "fixed",
    "smallestReadableFont",
    "toolBarFont",
    "menuFont",
    "activeFont",
];

/// Structured representation of a Qt `QFont::toString()` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KdeFontSpec {
    /// Font family name (field 0).
    pub family: String,
    /// Point size (field 1), or `None` when negative/unset.
    pub point_size: Option<f64>,
    /// Pixel size (field 2), or `None` when negative/unset (`-1`).
    pub pixel_size: Option<i32>,
    /// Font weight (field 4; Qt5 uses `0..=99`, Qt6 uses `100..=900`).
    pub weight: Option<u16>,
    /// Whether italic style is enabled (field 5).
    pub italic: bool,
    /// Raw `QFont::toString()` value read from `kdeglobals`.
    pub raw: String,
}

/// Read-only snapshot of KDE Plasma font settings from `kdeglobals`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KdeFontReport {
    /// Resolved `kdeglobals` path, if available.
    pub path: Option<String>,
    /// Whether a regular, readable `kdeglobals` file was found.
    pub present: bool,
    /// Error message when reading failed (e.g. symlink refused, oversized, invalid UTF-8).
    pub error: Option<String>,
    /// Parsed `[General] font`.
    pub font: Option<KdeFontSpec>,
    /// Parsed `[General] fixed`.
    pub fixed: Option<KdeFontSpec>,
    /// Parsed `[General] smallestReadableFont`.
    pub smallest_readable_font: Option<KdeFontSpec>,
    /// Parsed `[General] toolBarFont`.
    pub toolbar_font: Option<KdeFontSpec>,
    /// Parsed `[General] menuFont`.
    pub menu_font: Option<KdeFontSpec>,
    /// Parsed `[General] activeFont`.
    pub active_font: Option<KdeFontSpec>,
    /// Known `[General]` font keys whose values failed `QFont` parsing.
    pub malformed_keys: Vec<String>,
    /// Always `true`: LinuxToolKit never writes or overwrites `kdeglobals`.
    pub read_only: bool,
}

impl KdeFontReport {
    fn empty(path: Option<String>, error: Option<String>) -> Self {
        Self {
            path,
            present: false,
            error,
            font: None,
            fixed: None,
            smallest_readable_font: None,
            toolbar_font: None,
            menu_font: None,
            active_font: None,
            malformed_keys: Vec::new(),
            read_only: true,
        }
    }
}

/// Parses a Qt `QFont::toString()` value such as
/// `Noto Sans,10,-1,5,400,0,0,0,0,0,0,0,0,0,0,1`.
///
/// Returns `None` for empty family names, missing point size, or unparseable numeric fields.
pub fn parse_qfont(raw: &str) -> Option<KdeFontSpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(',').collect();
    if parts.len() < 2 {
        return None;
    }
    let family = parts[0].trim();
    if family.is_empty() {
        return None;
    }
    let raw_pt = parts[1].trim().parse::<f64>().ok()?;
    if !raw_pt.is_finite() {
        return None;
    }
    let point_size = (raw_pt >= 0.0).then_some(raw_pt);

    let pixel_size = if let Some(field) = parts.get(2) {
        let parsed = field.trim().parse::<i32>().ok()?;
        (parsed >= 0).then_some(parsed)
    } else {
        None
    };

    let weight = if let Some(field) = parts.get(4) {
        let s = field.trim();
        if s.is_empty() {
            None
        } else {
            Some(s.parse::<u16>().ok()?)
        }
    } else {
        None
    };

    let italic = if let Some(field) = parts.get(5) {
        match field.trim().to_ascii_lowercase().as_str() {
            "1" | "true" => true,
            "0" | "false" => false,
            _ => return None,
        }
    } else {
        false
    };

    Some(KdeFontSpec {
        family: family.to_string(),
        point_size,
        pixel_size,
        weight,
        italic,
        raw: trimmed.to_string(),
    })
}

/// Probes `$XDG_CONFIG_HOME/kdeglobals` (or `<config_dir>/kdeglobals` when provided) read-only.
///
/// Uses bounded `O_NOFOLLOW` reading capped at [`MAX_KDEGLOBALS_BYTES`] and refuses symlinks.
pub fn probe_kde_fonts(config_dir: Option<&Path>) -> KdeFontReport {
    let dir = match config_dir {
        Some(dir) => dir.to_path_buf(),
        None => match xdg_config_home() {
            Ok(dir) => dir,
            Err(err) => return KdeFontReport::empty(None, Some(err.to_string())),
        },
    };
    let path = dir.join("kdeglobals");
    let path_str = Some(path.display().to_string());

    let bytes = match read_file_bounded_nofollow(&path, MAX_KDEGLOBALS_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return KdeFontReport::empty(path_str, None),
        Err(err) => return KdeFontReport::empty(path_str, Some(err.to_string())),
    };

    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(_) => {
            let mut report =
                KdeFontReport::empty(path_str, Some("kdeglobals is not valid UTF-8".to_string()));
            report.present = true;
            return report;
        }
    };

    let mut report = KdeFontReport::empty(path_str, None);
    report.present = true;
    let mut in_general = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(section) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_general = section == "General";
            continue;
        }
        if !in_general {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if !KDE_FONT_KEYS.contains(&key) {
            continue;
        }
        match parse_qfont(raw_val) {
            Some(spec) => match key {
                "font" => report.font = Some(spec),
                "fixed" => report.fixed = Some(spec),
                "smallestReadableFont" => report.smallest_readable_font = Some(spec),
                "toolBarFont" => report.toolbar_font = Some(spec),
                "menuFont" => report.menu_font = Some(spec),
                "activeFont" => report.active_font = Some(spec),
                _ => {}
            },
            None => {
                if !report.malformed_keys.iter().any(|k| k == key) {
                    report.malformed_keys.push(key.to_string());
                }
            }
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ltk-fonts-kde-{tag}-{}-{}",
            std::process::id(),
            ltk_core::random_hex_id().unwrap_or_else(|_| "0".into())
        ));
        if let Err(err) = fs::create_dir_all(&dir) {
            panic!("create temp dir: {err}");
        }
        dir
    }

    #[test]
    fn parses_valid_kdeglobals_entries_and_ignores_other_sections() {
        let dir = temp_dir("valid");
        let content = r#"[Other]
font=Wrong Font,99,-1,5,400,0,0,0,0,0,0,0,0,0,0,1

[General]
# Comment line
font=Noto Sans,10,-1,5,400,0,0,0,0,0,0,0,0,0,0,1
fixed=JetBrains Mono,9.5,-1,5,400,1,0,0,0,0,0,0,0,0,0,1
smallestReadableFont=Noto Sans,8,-1,5,50,0,0,0,0,0
toolBarFont=Noto Sans,-1,14,5,400,0,0,0,0,0,0,0,0,0,0,1
menuFont=Noto Sans,10,-1,5,700,0,0,0,0,0,0,0,0,0,0,1
activeFont=Ubuntu,11,-1,5,400,0,0,0,0,0,0,0,0,0,0,1
unrelated=value

[WM]
activeFont=Ignored,12,-1,5,400,0,0,0,0,0,0,0,0,0,0,1
"#;
        assert!(fs::write(dir.join("kdeglobals"), content).is_ok());

        let report = probe_kde_fonts(Some(&dir));
        assert!(report.present);
        assert!(report.read_only);
        assert!(report.error.is_none());
        assert!(report.malformed_keys.is_empty());

        let font = report.font.unwrap_or_else(|| panic!("missing font"));
        assert_eq!(font.family, "Noto Sans");
        assert_eq!(font.point_size, Some(10.0));
        assert_eq!(font.pixel_size, None);
        assert_eq!(font.weight, Some(400));
        assert!(!font.italic);

        let fixed = report.fixed.unwrap_or_else(|| panic!("missing fixed"));
        assert_eq!(fixed.family, "JetBrains Mono");
        assert_eq!(fixed.point_size, Some(9.5));
        assert!(fixed.italic);

        let toolbar = report
            .toolbar_font
            .unwrap_or_else(|| panic!("missing toolBarFont"));
        assert_eq!(toolbar.point_size, None);
        assert_eq!(toolbar.pixel_size, Some(14));

        let menu = report
            .menu_font
            .unwrap_or_else(|| panic!("missing menuFont"));
        assert_eq!(menu.weight, Some(700));

        let active = report
            .active_font
            .unwrap_or_else(|| panic!("missing activeFont"));
        assert_eq!(active.family, "Ubuntu");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reports_missing_file_cleanly() {
        let dir = temp_dir("missing");
        let report = probe_kde_fonts(Some(&dir));
        assert!(!report.present);
        assert!(report.read_only);
        assert!(report.error.is_none());
        assert!(report.font.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_symlink_kdeglobals() {
        let dir = temp_dir("symlink");
        let real = dir.join("real-kdeglobals");
        assert!(fs::write(
            &real,
            "[General]\nfont=Noto Sans,10,-1,5,400,0,0,0,0,0,0,0,0,0,0,1\n"
        )
        .is_ok());
        assert!(std::os::unix::fs::symlink(&real, dir.join("kdeglobals")).is_ok());

        let report = probe_kde_fonts(Some(&dir));
        assert!(!report.present);
        assert!(report.read_only);
        assert!(report
            .error
            .as_deref()
            .is_some_and(|e| e.contains("symlink")));
        assert!(report.font.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_malformed_lines_without_failing_valid_entries() {
        let dir = temp_dir("malformed");
        let content = r#"[General]
font=OnlyFamily
fixed=,10,-1,5,400,0
smallestReadableFont=Noto Sans,not-a-number,-1,5,400,0
toolBarFont=Noto Sans,10,-1,5,400,maybe
menuFont=Noto Sans,10,badpx,5,400,0
activeFont=Ubuntu,11,-1,5,400,0,0,0,0,0
"#;
        assert!(fs::write(dir.join("kdeglobals"), content).is_ok());

        let report = probe_kde_fonts(Some(&dir));
        assert!(report.present);
        assert!(report.error.is_none());
        assert!(report.font.is_none());
        assert!(report.fixed.is_none());
        assert!(report.smallest_readable_font.is_none());
        assert!(report.toolbar_font.is_none());
        assert!(report.menu_font.is_none());
        assert_eq!(
            report.active_font.map(|f| f.family),
            Some("Ubuntu".to_string())
        );
        assert_eq!(
            report.malformed_keys,
            vec![
                "font",
                "fixed",
                "smallestReadableFont",
                "toolBarFont",
                "menuFont",
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
