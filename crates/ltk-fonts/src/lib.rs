//! LinuxToolKit system font management (`C006 P8-T01-R04`/`P8-T01-R05`/`P8-T02-R10`).
//!
//! Pure Rust core with read-only probes and explicit user-initiated writes:
//! - Fontconfig catalog scan including TTC/OTC faces and English/Chinese family search
//! - GNOME GSettings font selection compatible with GNOME Tweaks (no dependency on Tweaks)
//! - User-level TTF/OTF/TTC import with SHA-256 duplicate detection and safe removal
//! - Managed GTK CSS letter-spacing block and Fontconfig horizontal matrix compression
//! - Honest per-desktop/application capability matrix

#![forbid(unsafe_code)]

pub mod advanced;
pub mod capabilities;
pub mod catalog;
pub mod error;
pub mod exec;
pub mod gnome;
pub mod gnome_watch;
pub mod import;
pub mod kde;
pub mod module;
pub mod profile;

pub use advanced::{
    combined_status, detect_external_matrix_rules, effective_width_percent,
    inspect_external_matrix_rules, inspect_external_matrix_rules_report, list_takeovers,
    normalize_width_families, refresh_fontconfig_cache, reset_advanced,
    restore_external_width_rule, takeover_external_width_rule, xdg_config_home, AdvancedStatus,
    ExternalMatrixRule, ExternalMatrixScan, ExternalRuleKind, FontconfigWidthManager,
    FontsWidthScope, GtkCssManager, GtkCssStatus, RestoreTakeoverResult, TakeoverManifest,
    TakeoverResult, WidthStatus, FONTCONFIG_WIDTH_FILE, GTK_BLOCK_END, GTK_BLOCK_START,
    MAX_LETTER_SPACING_TENTHS, MAX_WIDTH_FAMILIES, MAX_WIDTH_FAMILY_CHARS, MIN_WIDTH_PERCENT,
    TAKEOVER_BACKUP_DIR,
};
pub use capabilities::{
    gsettings_keys_complete, probe_capabilities, BackendSupport, FontCapabilities,
};
pub use catalog::{weight_name, FontCatalog, FontFace, FontFamily, MAX_CATALOG_FACES};
pub use error::{FontError, Result};
pub use gnome::{
    apply_for_profile, apply_for_profile_with_undo, apply_settings, apply_settings_with,
    parse_font_description, read_settings, read_settings_with, restore_for_profile,
    selection_to_description, validate_selection, FontSelection, FontSpec, GnomeFontSettings,
    GnomeFontUndo, GnomeSettingsBackend, GnomeSettingsPatch, SystemGsettings,
};
pub use import::{
    FontStore, ImportManifest, ImportResult, ImportedFont, FONT_EXTENSIONS, MAX_FONT_IMPORT_BYTES,
    MAX_IMPORTED_FONTS,
};
pub use kde::{
    parse_qfont, probe_kde_fonts, KdeFontReport, KdeFontSpec, KDE_FONT_KEYS, MAX_KDEGLOBALS_BYTES,
};
pub use module::{FontsModule, FONTS_MODULE_ID};
pub use profile::{FontProfile, WidthRequest};

/// Sample text used for Chinese/English preview in the settings UI/CLI.
pub const PREVIEW_TEXT_EN: &str = "The quick brown fox jumps over 13 lazy dogs.";
/// Sample Chinese preview text.
pub const PREVIEW_TEXT_ZH: &str = "中文字体预览：天地玄黄，宇宙洪荒。";
/// Maximum preview text length (characters).
pub const MAX_PREVIEW_CHARS: usize = 200;

/// Rendered preview metadata for one font selection.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FontPreview {
    /// Validated Pango font description.
    pub description: String,
    /// English sample text.
    pub english: String,
    /// Chinese sample text.
    pub chinese: String,
    /// Whether the family name looks like a CJK-capable font (informational).
    pub supports_chinese_hint: bool,
}

/// Builds a preview description for a family/size without changing any system setting.
pub fn preview(family: &str, size_pt: f64) -> Result<FontPreview> {
    let selection = FontSelection {
        family: family.to_string(),
        size_pt,
        weight: None,
        slant: None,
        stretch: None,
    };
    let description = selection_to_description(&selection)?;
    let sanitized_en: String = PREVIEW_TEXT_EN.chars().take(MAX_PREVIEW_CHARS).collect();
    let sanitized_zh: String = PREVIEW_TEXT_ZH.chars().take(MAX_PREVIEW_CHARS).collect();
    Ok(FontPreview {
        description,
        english: sanitized_en,
        chinese: sanitized_zh,
        supports_chinese_hint: family.contains("CJK")
            || family.contains("Hei")
            || family.contains("Song")
            || family.contains("Kai")
            || family.contains("Ming")
            || family
                .chars()
                .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_validates_and_marks_cjk_hint() {
        let rendered = match preview("Microsoft YaHei", 12.0) {
            Ok(rendered) => rendered,
            Err(err) => panic!("preview failed: {err}"),
        };
        assert_eq!(rendered.description, "Microsoft YaHei 12");
        assert!(rendered.supports_chinese_hint);
        assert!(rendered.chinese.contains("中文"));
        assert!(preview("", 12.0).is_err());
        assert!(preview("Ubuntu", 2.0).is_err());
    }
}
