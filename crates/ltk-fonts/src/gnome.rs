//! GNOME GSettings font read/write compatibility (GNOME Tweaks shares the same keys).

use crate::error::{FontError, Result};
use crate::exec::{executable_exists, run_bounded};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// GSettings schema holding interface, document and monospace fonts.
pub const INTERFACE_SCHEMA: &str = "org.gnome.desktop.interface";
/// GSettings schema holding the window titlebar font.
pub const WM_SCHEMA: &str = "org.gnome.desktop.wm.preferences";
/// Absolute path of `gsettings` on Ubuntu.
pub const GSETTINGS_PATH: &str = "/usr/bin/gsettings";
const TOOL_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_TOOL_BYTES: usize = 256 * 1024;

/// Valid hinting values accepted by `org.gnome.desktop.interface font-hinting`.
pub const HINTING_VALUES: &[&str] = &["none", "slight", "medium", "full"];
/// Valid antialiasing values accepted by `font-antialiasing`.
pub const ANTIALIASING_VALUES: &[&str] = &["none", "grayscale", "rgba"];
/// Valid subpixel order values accepted by `font-rgba-order`.
pub const RGBA_ORDER_VALUES: &[&str] = &["rgb", "bgr", "vrgb", "vbgr", "rgba"];

/// Backend abstraction for GSettings so tests never modify the real desktop session.
pub trait GnomeSettingsBackend {
    /// Reads one key (`gsettings get schema key`).
    fn get(&self, schema: &str, key: &str) -> Result<String>;
    /// Writes one key (`gsettings set schema key VALUE`).
    fn set(&self, schema: &str, key: &str, value: &str) -> Result<()>;
    /// Lists key names for a schema.
    fn list_keys(&self, schema: &str) -> Result<Vec<String>>;
}

/// Real GSettings CLI backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemGsettings;

impl SystemGsettings {
    fn program() -> &'static str {
        if executable_exists(GSETTINGS_PATH) {
            GSETTINGS_PATH
        } else {
            "gsettings"
        }
    }
}

impl GnomeSettingsBackend for SystemGsettings {
    fn get(&self, schema: &str, key: &str) -> Result<String> {
        let output = run_bounded(
            Self::program(),
            &["get", schema, key],
            TOOL_TIMEOUT,
            MAX_TOOL_BYTES,
        )
        .map_err(FontError::Tool)?;
        if !output.success {
            return Err(FontError::Tool(format!(
                "gsettings get {schema} {key} failed: {}",
                output.stderr.trim()
            )));
        }
        Ok(output.stdout.trim().to_string())
    }

    fn set(&self, schema: &str, key: &str, value: &str) -> Result<()> {
        let output = run_bounded(
            Self::program(),
            &["set", schema, key, value],
            TOOL_TIMEOUT,
            MAX_TOOL_BYTES,
        )
        .map_err(FontError::Tool)?;
        if !output.success {
            return Err(FontError::Tool(format!(
                "gsettings set {schema} {key} failed: {}",
                output.stderr.trim()
            )));
        }
        Ok(())
    }

    fn list_keys(&self, schema: &str) -> Result<Vec<String>> {
        let output = run_bounded(
            Self::program(),
            &["list-keys", schema],
            TOOL_TIMEOUT,
            MAX_TOOL_BYTES,
        )
        .map_err(FontError::Tool)?;
        if !output.success {
            return Err(FontError::Tool(format!(
                "gsettings list-keys {schema} failed: {}",
                output.stderr.trim()
            )));
        }
        Ok(output
            .stdout
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect())
    }
}

/// Parsed Pango font description as stored in a GNOME font GSettings key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FontSpec {
    /// Original string as returned by GSettings.
    pub raw: String,
    /// Family name portion (may contain spaces).
    pub family: String,
    /// Size value, when present.
    pub size_pt: Option<f64>,
    /// Whether the size was expressed in pixels (`12px`) rather than points.
    #[serde(default)]
    pub size_is_absolute: bool,
    /// Optional Pango weight keyword (e.g. `Bold`, `Semi-Bold`).
    pub weight: Option<String>,
    /// Optional Pango slant keyword (`Italic`/`Oblique`).
    pub slant: Option<String>,
    /// Optional Pango stretch keyword (e.g. `Condensed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stretch: Option<String>,
}

impl FontSpec {
    /// Re-renders the canonical Pango description.
    pub fn to_description(&self) -> String {
        let mut parts = vec![self.family.clone()];
        if let Some(ref slant) = self.slant {
            parts.push(slant.clone());
        }
        if let Some(ref weight) = self.weight {
            parts.push(weight.clone());
        }
        if let Some(ref stretch) = self.stretch {
            parts.push(stretch.clone());
        }
        if let Some(size) = self.size_pt {
            let mut text = format_size(size);
            if self.size_is_absolute {
                text.push_str("px");
            }
            parts.push(text);
        }
        parts.join(" ")
    }
}

/// User-selected font for one GNOME slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FontSelection {
    /// Family name.
    pub family: String,
    /// Size in points.
    pub size_pt: f64,
    /// Optional weight keyword (validated against Pango weight names).
    pub weight: Option<String>,
    /// Optional slant keyword (`Italic` or `Oblique`).
    pub slant: Option<String>,
}

/// Snapshot of all GNOME font-related settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GnomeFontSettings {
    /// Interface font (`font-name`).
    pub interface: FontSpec,
    /// Document font (`document-font-name`).
    pub document: FontSpec,
    /// Monospace font (`monospace-font-name`, left unchanged unless explicitly selected).
    pub monospace: FontSpec,
    /// Window titlebar font (`org.gnome.desktop.wm.preferences titlebar-font`).
    pub titlebar: FontSpec,
    /// Text scaling factor as a percentage (`105` = 1.05).
    pub text_scaling_percent: u16,
    /// Font antialiasing mode.
    pub antialiasing: String,
    /// Font hinting level.
    pub hinting: String,
    /// Subpixel rendering order.
    pub rgba_order: String,
}

/// Partial update applied only on explicit user action.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GnomeSettingsPatch {
    /// Interface font selection.
    pub interface: Option<FontSelection>,
    /// Document font selection.
    pub document: Option<FontSelection>,
    /// Monospace font selection.
    pub monospace: Option<FontSelection>,
    /// Window titlebar font selection.
    pub titlebar: Option<FontSelection>,
    /// Text scaling percentage (`50..=300`).
    pub text_scaling_percent: Option<u16>,
    /// Antialiasing enum value.
    pub antialiasing: Option<String>,
    /// Hinting enum value.
    pub hinting: Option<String>,
    /// Subpixel order enum value.
    pub rgba_order: Option<String>,
}

impl GnomeSettingsPatch {
    /// Returns whether no field is set.
    pub fn is_empty(&self) -> bool {
        self.interface.is_none()
            && self.document.is_none()
            && self.monospace.is_none()
            && self.titlebar.is_none()
            && self.text_scaling_percent.is_none()
            && self.antialiasing.is_none()
            && self.hinting.is_none()
            && self.rgba_order.is_none()
    }
}

fn format_size(size: f64) -> String {
    if (size - size.round()).abs() < 0.05 {
        format!("{}", size.round() as i64)
    } else {
        let text = format!("{size:.1}");
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Normalizes a weight keyword to its canonical Pango spelling (hyphenated form).
pub fn canonical_weight(raw: &str) -> Option<&'static str> {
    let normalized = raw.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match normalized.as_str() {
        "thin" => Some("Thin"),
        "extralight" | "ultralight" => Some("Ultra-Light"),
        "light" => Some("Light"),
        "semilight" => Some("Semi-Light"),
        "book" => Some("Book"),
        "regular" | "normal" => Some("Regular"),
        "medium" => Some("Medium"),
        "semibold" | "demibold" => Some("Semi-Bold"),
        "bold" => Some("Bold"),
        "extrabold" | "ultrabold" => Some("Ultra-Bold"),
        "black" | "heavy" => Some("Heavy"),
        "extrablack" | "ultraheavy" => Some("Ultra-Heavy"),
        _ => None,
    }
}

/// Normalizes a slant keyword to `Italic`/`Oblique`.
pub fn canonical_slant(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "italic" => Some("Italic"),
        "oblique" => Some("Oblique"),
        _ => None,
    }
}

/// Normalizes a stretch keyword to its canonical Pango spelling.
pub fn canonical_stretch(raw: &str) -> Option<&'static str> {
    let normalized = raw.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match normalized.as_str() {
        "ultracondensed" => Some("Ultra-Condensed"),
        "extracondensed" => Some("Extra-Condensed"),
        "condensed" => Some("Condensed"),
        "semicondensed" => Some("Semi-Condensed"),
        "semiexpanded" => Some("Semi-Expanded"),
        "expanded" => Some("Expanded"),
        "extraexpanded" => Some("Extra-Expanded"),
        "ultraexpanded" => Some("Ultra-Expanded"),
        _ => None,
    }
}

/// Validates and canonicalizes a user font selection.
pub fn validate_selection(selection: &FontSelection) -> Result<FontSelection> {
    let family = selection.family.trim();
    if family.is_empty() || family.len() > 128 {
        return Err(FontError::Invalid(
            "font family must be 1..=128 bytes".into(),
        ));
    }
    if family.chars().any(|c| c.is_control() || c == '\u{feff}') {
        return Err(FontError::Invalid(
            "font family must not contain control characters".into(),
        ));
    }
    if !selection.size_pt.is_finite() || !(4.0..=72.0).contains(&selection.size_pt) {
        return Err(FontError::Invalid(format!(
            "font size {} is outside 4..=72 pt",
            selection.size_pt
        )));
    }
    let weight = match selection.weight.as_deref() {
        Some(raw) => Some(
            canonical_weight(raw)
                .ok_or_else(|| FontError::Invalid(format!("unsupported weight {raw:?}")))?
                .to_string(),
        ),
        None => None,
    };
    let slant = match selection.slant.as_deref() {
        Some(raw) => Some(
            canonical_slant(raw)
                .ok_or_else(|| FontError::Invalid(format!("unsupported slant {raw:?}")))?
                .to_string(),
        ),
        None => None,
    };
    let mut normalized = selection.clone();
    normalized.family = family.to_string();
    normalized.size_pt = (selection.size_pt * 10.0).round() / 10.0;
    normalized.weight = weight;
    normalized.slant = slant;
    Ok(normalized)
}

/// Formats a validated selection into a Pango font description string.
pub fn selection_to_description(selection: &FontSelection) -> Result<String> {
    let normalized = validate_selection(selection)?;
    let spec = FontSpec {
        raw: String::new(),
        family: normalized.family,
        size_pt: Some(normalized.size_pt),
        size_is_absolute: false,
        weight: normalized.weight,
        slant: normalized.slant,
        stretch: None,
    };
    Ok(spec.to_description())
}

/// Parses a Pango font description string (e.g. `Microsoft YaHei Bold 12`,
/// `Cantarell Semi-Bold 12`, `Noto Sans 12px`, `Cantarell Condensed 11`).
pub fn parse_font_description(raw: &str) -> FontSpec {
    let trimmed = raw.trim();
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let mut end = tokens.len();
    let mut size_pt = None;
    let mut size_is_absolute = false;
    if let Some(last) = tokens.last() {
        let (numeric, absolute) = if let Some(value) = last.strip_suffix("px") {
            (value, true)
        } else if let Some(value) = last.strip_suffix("pt") {
            (value, false)
        } else {
            (*last, false)
        };
        if let Ok(size) = numeric.parse::<f64>() {
            if size.is_finite() && size > 0.0 {
                size_pt = Some(size);
                size_is_absolute = absolute;
                end -= 1;
            }
        }
    }
    let mut weight: Option<String> = None;
    let mut slant: Option<String> = None;
    let mut stretch: Option<String> = None;
    while end > 0 {
        let token = tokens[end - 1];
        if slant.is_none() {
            if let Some(canonical) = canonical_slant(token) {
                slant = Some(canonical.to_string());
                end -= 1;
                continue;
            }
        }
        if weight.is_none() {
            if let Some(canonical) = canonical_weight(token) {
                weight = Some(canonical.to_string());
                end -= 1;
                continue;
            }
        }
        if stretch.is_none() {
            if let Some(canonical) = canonical_stretch(token) {
                stretch = Some(canonical.to_string());
                end -= 1;
                continue;
            }
        }
        break;
    }
    let family = tokens[..end].join(" ");
    let family = if family.is_empty() {
        trimmed.to_string()
    } else {
        family
    };
    FontSpec {
        raw: trimmed.to_string(),
        family,
        size_pt,
        size_is_absolute,
        weight,
        slant,
        stretch,
    }
}

/// Parses a GVariant string literal such as `'Ubuntu 12'`.
pub fn parse_gvariant_string(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .ok_or_else(|| FontError::Tool(format!("unexpected gsettings string value: {raw:?}")))?;
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('\'') => out.push('\''),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Encodes a Rust string as a GVariant string literal.
pub fn encode_gvariant_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

fn parse_gnome_enum(raw: &str) -> Result<String> {
    parse_gvariant_string(raw)
}

/// Reads all GNOME font settings using `backend`.
pub fn read_settings_with(backend: &dyn GnomeSettingsBackend) -> Result<GnomeFontSettings> {
    let interface = parse_gvariant_string(&backend.get(INTERFACE_SCHEMA, "font-name")?)?;
    let document = parse_gvariant_string(&backend.get(INTERFACE_SCHEMA, "document-font-name")?)?;
    let monospace = parse_gvariant_string(&backend.get(INTERFACE_SCHEMA, "monospace-font-name")?)?;
    let titlebar = parse_gvariant_string(&backend.get(WM_SCHEMA, "titlebar-font")?)?;
    let scaling = backend
        .get(INTERFACE_SCHEMA, "text-scaling-factor")?
        .trim()
        .parse::<f64>()
        .map_err(|_| FontError::Tool("invalid text-scaling-factor value".into()))?;
    let text_scaling_percent = ((scaling * 100.0).round() as i64).clamp(50, 300) as u16;
    let antialiasing = parse_gnome_enum(&backend.get(INTERFACE_SCHEMA, "font-antialiasing")?)?;
    let hinting = parse_gnome_enum(&backend.get(INTERFACE_SCHEMA, "font-hinting")?)?;
    let rgba_order = parse_gnome_enum(&backend.get(INTERFACE_SCHEMA, "font-rgba-order")?)?;
    Ok(GnomeFontSettings {
        interface: parse_font_description(&interface),
        document: parse_font_description(&document),
        monospace: parse_font_description(&monospace),
        titlebar: parse_font_description(&titlebar),
        text_scaling_percent,
        antialiasing,
        hinting,
        rgba_order,
    })
}

/// Reads all GNOME font settings from the live desktop session.
pub fn read_settings() -> Result<GnomeFontSettings> {
    read_settings_with(&SystemGsettings)
}

/// Validates `patch` completely before any write and returns the ordered GSettings writes.
fn plan_writes(patch: &GnomeSettingsPatch) -> Result<Vec<(&'static str, &'static str, String)>> {
    if patch.is_empty() {
        return Err(FontError::Invalid(
            "no font setting changes requested".into(),
        ));
    }
    let mut writes: Vec<(&'static str, &'static str, String)> = Vec::new();
    for (slot, key) in [
        (&patch.interface, "font-name"),
        (&patch.document, "document-font-name"),
        (&patch.monospace, "monospace-font-name"),
    ] {
        if let Some(selection) = slot {
            writes.push((
                INTERFACE_SCHEMA,
                key,
                encode_gvariant_string(&selection_to_description(selection)?),
            ));
        }
    }
    if let Some(selection) = &patch.titlebar {
        writes.push((
            WM_SCHEMA,
            "titlebar-font",
            encode_gvariant_string(&selection_to_description(selection)?),
        ));
    }
    if let Some(percent) = patch.text_scaling_percent {
        if !(50..=300).contains(&percent) {
            return Err(FontError::Invalid(format!(
                "text scaling {percent}% is outside 50..=300%"
            )));
        }
        let value = format!("{}", percent as f64 / 100.0);
        writes.push((INTERFACE_SCHEMA, "text-scaling-factor", value));
    }
    if let Some(antialiasing) = &patch.antialiasing {
        if !ANTIALIASING_VALUES.contains(&antialiasing.as_str()) {
            return Err(FontError::Invalid(format!(
                "unsupported antialiasing {antialiasing:?}"
            )));
        }
        writes.push((
            INTERFACE_SCHEMA,
            "font-antialiasing",
            encode_gvariant_string(antialiasing),
        ));
    }
    if let Some(hinting) = &patch.hinting {
        if !HINTING_VALUES.contains(&hinting.as_str()) {
            return Err(FontError::Invalid(format!(
                "unsupported hinting {hinting:?}"
            )));
        }
        writes.push((
            INTERFACE_SCHEMA,
            "font-hinting",
            encode_gvariant_string(hinting),
        ));
    }
    if let Some(order) = &patch.rgba_order {
        if !RGBA_ORDER_VALUES.contains(&order.as_str()) {
            return Err(FontError::Invalid(format!(
                "unsupported rgba order {order:?}"
            )));
        }
        writes.push((
            INTERFACE_SCHEMA,
            "font-rgba-order",
            encode_gvariant_string(order),
        ));
    }
    Ok(writes)
}

/// Applies `patch` to GNOME settings using `backend`, verifying every written key.
///
/// Nothing is written unless the whole patch validates. If any write or verification fails, all
/// keys written so far are restored to their previous values (best effort).
pub fn apply_settings_with(
    backend: &dyn GnomeSettingsBackend,
    patch: &GnomeSettingsPatch,
) -> Result<GnomeFontSettings> {
    let writes = plan_writes(patch)?;
    let previous: Vec<(String, String)> = writes
        .iter()
        .map(|(schema, key, _)| Ok((schema.to_string(), backend.get(schema, key)?)))
        .collect::<Result<Vec<_>>>()?;
    let mut written = 0usize;
    let result = (|| -> Result<()> {
        for (schema, key, value) in &writes {
            backend.set(schema, key, value)?;
            written += 1;
        }
        for (index, (schema, key, value)) in writes.iter().enumerate() {
            let actual = backend.get(schema, key)?;
            let matches = if *key == "text-scaling-factor" {
                match (actual.trim().parse::<f64>(), value.trim().parse::<f64>()) {
                    (Ok(left), Ok(right)) => (left - right).abs() < 0.0001,
                    _ => false,
                }
            } else {
                actual.trim() == value.trim()
            };
            if !matches {
                return Err(FontError::Tool(format!(
                    "{schema} {key} did not retain the requested value (write {index})"
                )));
            }
        }
        Ok(())
    })();
    if let Err(err) = result {
        for (index, (schema, key, _)) in writes.iter().enumerate().take(written) {
            let old = &previous[index].1;
            let _ = backend.set(schema, key, old);
        }
        return Err(err);
    }
    read_settings_with(backend)
}

/// Applies `patch` to the live GNOME desktop session (explicit user action only).
pub fn apply_settings(patch: &GnomeSettingsPatch) -> Result<GnomeFontSettings> {
    apply_settings_with(&SystemGsettings, patch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MemoryGsettings {
        values: Mutex<HashMap<(String, String), String>>,
    }

    impl MemoryGsettings {
        fn gnome_default() -> Self {
            let mut map = HashMap::new();
            for (schema, key, value) in [
                (INTERFACE_SCHEMA, "font-name", "'Microsoft YaHei 12'"),
                (INTERFACE_SCHEMA, "document-font-name", "'Noto Sans 11'"),
                (
                    INTERFACE_SCHEMA,
                    "monospace-font-name",
                    "'Ubuntu Sans Mono 13'",
                ),
                (WM_SCHEMA, "titlebar-font", "'Microsoft YaHei Bold 12'"),
                (INTERFACE_SCHEMA, "text-scaling-factor", "1.05"),
                (INTERFACE_SCHEMA, "font-antialiasing", "'grayscale'"),
                (INTERFACE_SCHEMA, "font-hinting", "'slight'"),
                (INTERFACE_SCHEMA, "font-rgba-order", "'rgba'"),
            ] {
                map.insert((schema.to_string(), key.to_string()), value.to_string());
            }
            Self {
                values: Mutex::new(map),
            }
        }
    }

    impl GnomeSettingsBackend for MemoryGsettings {
        fn get(&self, schema: &str, key: &str) -> Result<String> {
            self.values
                .lock()
                .map_err(|_| FontError::Tool("lock poisoned".into()))?
                .get(&(schema.to_string(), key.to_string()))
                .cloned()
                .ok_or_else(|| FontError::Tool(format!("missing {schema} {key}")))
        }

        fn set(&self, schema: &str, key: &str, value: &str) -> Result<()> {
            self.values
                .lock()
                .map_err(|_| FontError::Tool("lock poisoned".into()))?
                .insert((schema.to_string(), key.to_string()), value.to_string());
            Ok(())
        }

        fn list_keys(&self, _schema: &str) -> Result<Vec<String>> {
            Ok(vec!["font-name".into()])
        }
    }

    #[test]
    fn parses_and_formats_font_descriptions() {
        let spec = parse_font_description("Microsoft YaHei Bold 12");
        assert_eq!(spec.family, "Microsoft YaHei");
        assert_eq!(spec.weight.as_deref(), Some("Bold"));
        assert_eq!(spec.size_pt, Some(12.0));

        let spec = parse_font_description("Cantarell Italic 10.5");
        assert_eq!(spec.family, "Cantarell");
        assert_eq!(spec.slant.as_deref(), Some("Italic"));
        assert_eq!(spec.size_pt, Some(10.5));

        let spec = parse_font_description("Ubuntu Sans Mono 13");
        assert_eq!(spec.family, "Ubuntu Sans Mono");
        assert_eq!(spec.size_pt, Some(13.0));

        let selection = FontSelection {
            family: "Noto Sans CJK SC".into(),
            size_pt: 12.0,
            weight: Some("SemiBold".into()),
            slant: None,
        };
        assert_eq!(
            selection_to_description(&selection).ok().as_deref(),
            Some("Noto Sans CJK SC Semi-Bold 12")
        );
        let spec = parse_font_description("Cantarell Semi-Bold 12");
        assert_eq!(spec.family, "Cantarell");
        assert_eq!(spec.weight.as_deref(), Some("Semi-Bold"));
        let spec = parse_font_description("Cantarell Ultra-Light 12");
        assert_eq!(spec.family, "Cantarell");
        assert_eq!(spec.weight.as_deref(), Some("Ultra-Light"));
        let spec = parse_font_description("Cantarell 12px");
        assert_eq!(spec.family, "Cantarell");
        assert_eq!(spec.size_pt, Some(12.0));
        assert!(spec.size_is_absolute);
        assert_eq!(spec.to_description(), "Cantarell 12px");
        let spec = parse_font_description("Cantarell Condensed 11");
        assert_eq!(spec.family, "Cantarell");
        assert_eq!(spec.stretch.as_deref(), Some("Condensed"));
        assert_eq!(spec.size_pt, Some(11.0));
    }

    fn ok<T>(result: Result<T>) -> T {
        match result {
            Ok(value) => value,
            Err(err) => panic!("unexpected font error: {err}"),
        }
    }

    #[test]
    fn reads_gnome_settings_without_writing() {
        let backend = MemoryGsettings::gnome_default();
        let settings = ok(read_settings_with(&backend));
        assert_eq!(settings.interface.family, "Microsoft YaHei");
        assert_eq!(settings.interface.size_pt, Some(12.0));
        assert_eq!(settings.titlebar.weight.as_deref(), Some("Bold"));
        assert_eq!(settings.text_scaling_percent, 105);
        assert_eq!(settings.antialiasing, "grayscale");
        assert_eq!(settings.hinting, "slight");
    }

    #[test]
    fn applies_only_requested_keys_after_validation() {
        let backend = MemoryGsettings::gnome_default();
        let patch = GnomeSettingsPatch {
            interface: Some(FontSelection {
                family: "Noto Sans CJK SC".into(),
                size_pt: 11.0,
                weight: None,
                slant: None,
            }),
            text_scaling_percent: Some(120),
            ..GnomeSettingsPatch::default()
        };
        let updated = ok(apply_settings_with(&backend, &patch));
        assert_eq!(updated.interface.family, "Noto Sans CJK SC");
        assert_eq!(updated.interface.size_pt, Some(11.0));
        assert_eq!(updated.text_scaling_percent, 120);
        // GVariant prints doubles in shortest form (1.2, not 1.20); verification compares values.
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "text-scaling-factor")),
            "1.2"
        );
        // Unspecified slots unchanged.
        assert_eq!(updated.monospace.family, "Ubuntu Sans Mono");

        // Invalid patches are rejected before any key is written.
        let before = ok(backend.get(INTERFACE_SCHEMA, "font-name"));
        let bad = GnomeSettingsPatch {
            interface: Some(FontSelection {
                family: " ".into(),
                size_pt: 12.0,
                weight: None,
                slant: None,
            }),
            text_scaling_percent: Some(999),
            ..GnomeSettingsPatch::default()
        };
        assert!(apply_settings_with(&backend, &bad).is_err());
        assert_eq!(ok(backend.get(INTERFACE_SCHEMA, "font-name")), before);

        let bad_enum = GnomeSettingsPatch {
            hinting: Some("ultra".into()),
            ..GnomeSettingsPatch::default()
        };
        assert!(apply_settings_with(&backend, &bad_enum).is_err());
    }

    struct FailingGsettings {
        inner: MemoryGsettings,
        fail_key: &'static str,
        failed: Mutex<bool>,
    }

    impl GnomeSettingsBackend for FailingGsettings {
        fn get(&self, schema: &str, key: &str) -> Result<String> {
            self.inner.get(schema, key)
        }

        fn set(&self, schema: &str, key: &str, value: &str) -> Result<()> {
            if key == self.fail_key
                && !*self
                    .failed
                    .lock()
                    .map_err(|_| FontError::Tool("lock".into()))?
            {
                *self
                    .failed
                    .lock()
                    .map_err(|_| FontError::Tool("lock".into()))? = true;
                return Err(FontError::Tool("simulated failure".into()));
            }
            self.inner.set(schema, key, value)
        }

        fn list_keys(&self, schema: &str) -> Result<Vec<String>> {
            self.inner.list_keys(schema)
        }
    }

    #[test]
    fn failed_batch_write_restores_previously_written_keys() {
        let backend = FailingGsettings {
            inner: MemoryGsettings::gnome_default(),
            fail_key: "text-scaling-factor",
            failed: Mutex::new(false),
        };
        let before = ok(backend.get(INTERFACE_SCHEMA, "font-name"));
        let patch = GnomeSettingsPatch {
            interface: Some(FontSelection {
                family: "Noto Sans".into(),
                size_pt: 11.0,
                weight: None,
                slant: None,
            }),
            text_scaling_percent: Some(120),
            ..GnomeSettingsPatch::default()
        };
        assert!(apply_settings_with(&backend, &patch).is_err());
        assert_eq!(ok(backend.get(INTERFACE_SCHEMA, "font-name")), before);
    }

    #[test]
    fn gvariant_string_roundtrip() {
        let encoded = encode_gvariant_string("A\\B 'C'\n");
        assert_eq!(
            parse_gvariant_string(&encoded).ok().as_deref(),
            Some("A\\B 'C'\n")
        );
        assert!(parse_gvariant_string("unquoted").is_err());
    }
}
