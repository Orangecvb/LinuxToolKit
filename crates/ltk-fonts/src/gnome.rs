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
    pub(crate) fn program() -> &'static str {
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
    /// Optional Pango stretch keyword, such as `Condensed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stretch: Option<String>,
}

/// Which GSettings font description to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GnomeFontSlot {
    /// Interface font.
    Interface,
    /// Document font.
    Document,
    /// Monospace font.
    Monospace,
    /// Window titlebar font.
    Titlebar,
}

impl GnomeFontSlot {
    const ALL: [Self; 4] = [
        Self::Interface,
        Self::Document,
        Self::Monospace,
        Self::Titlebar,
    ];

    fn setting(self) -> (&'static str, &'static str) {
        match self {
            Self::Interface => (INTERFACE_SCHEMA, "font-name"),
            Self::Document => (INTERFACE_SCHEMA, "document-font-name"),
            Self::Monospace => (INTERFACE_SCHEMA, "monospace-font-name"),
            Self::Titlebar => (WM_SCHEMA, "titlebar-font"),
        }
    }

    /// Borrows this slot's font description from the desktop snapshot.
    pub fn spec(self, settings: &GnomeFontSettings) -> &FontSpec {
        match self {
            Self::Interface => &settings.interface,
            Self::Document => &settings.document,
            Self::Monospace => &settings.monospace,
            Self::Titlebar => &settings.titlebar,
        }
    }
}

/// A font size change in the existing description's unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FontResize {
    /// Font slot to resize.
    pub slot: GnomeFontSlot,
    /// Size in points for a relative font, or pixels for an absolute font.
    pub size: f64,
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
    #[serde(skip)]
    text_scaling_factor: Option<f64>,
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
    /// Changes only the size of an existing font description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resize: Option<FontResize>,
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
            && self.resize.is_none()
            && self.text_scaling_percent.is_none()
            && self.antialiasing.is_none()
            && self.hinting.is_none()
            && self.rgba_order.is_none()
    }

    fn selection(&self, slot: GnomeFontSlot) -> Option<&FontSelection> {
        match slot {
            GnomeFontSlot::Interface => self.interface.as_ref(),
            GnomeFontSlot::Document => self.document.as_ref(),
            GnomeFontSlot::Monospace => self.monospace.as_ref(),
            GnomeFontSlot::Titlebar => self.titlebar.as_ref(),
        }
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
    normalized.stretch = selection
        .stretch
        .as_deref()
        .map(|raw| {
            canonical_stretch(raw)
                .map(str::to_owned)
                .ok_or_else(|| FontError::Invalid(format!("unsupported stretch {raw:?}")))
        })
        .transpose()?;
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
        stretch: normalized.stretch,
    };
    Ok(spec.to_description())
}

/// Parses a Pango font description string (e.g. `Microsoft YaHei Bold 12`,
/// `Cantarell Semi-Bold 12`, `Noto Sans 12px`, `Cantarell Condensed 11`).
pub fn parse_font_description(raw: &str) -> FontSpec {
    let trimmed = raw.trim();
    let (description, _) = split_variations(trimmed);
    let tokens: Vec<&str> = description.split_whitespace().collect();
    let mut end = tokens.len();
    let mut size_pt = None;
    let mut size_is_absolute = false;
    if let Some((size, absolute)) = tokens.last().and_then(|token| parse_size_token(token)) {
        size_pt = Some(size);
        size_is_absolute = absolute;
        end -= 1;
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

fn split_variations(description: &str) -> (&str, &str) {
    if let Some(token) = description.split_whitespace().next_back() {
        if token.starts_with('@') && token.contains('=') {
            if let Some(prefix) = description.strip_suffix(token) {
                return (prefix, token);
            }
        }
    }
    (description, "")
}

fn parse_size_token(token: &str) -> Option<(f64, bool)> {
    let (numeric, absolute) = if let Some(value) = token.strip_suffix("px") {
        (value, true)
    } else {
        (token.strip_suffix("pt").unwrap_or(token), false)
    };
    let size = numeric.parse::<f64>().ok()?;
    (size.is_finite() && size > 0.).then_some((size, absolute))
}

fn resize_description(description: &str, new_size: f64) -> Result<String> {
    let (body, variations) = split_variations(description.trim_end());
    let core = body.trim_end();
    let trailing = &body[core.len()..];
    let token = core.split_whitespace().next_back();
    let size_token = token.filter(|token| parse_size_token(token).is_some());
    let absolute = size_token.is_some_and(|token| token.ends_with("px"));
    let points = if absolute { new_size * 0.75 } else { new_size };
    if !(4. ..=72.).contains(&points) {
        return Err(FontError::Invalid(if absolute {
            "font size is outside the equivalent of 4..=72 pt (approximately 5.333..=96 px)".into()
        } else {
            "font size is outside 4..=72 pt".into()
        }));
    }
    if size_token
        .and_then(parse_size_token)
        .is_some_and(|(size, _)| size == new_size)
    {
        return Ok(description.to_owned());
    }
    let mut updated = String::new();
    if let Some(prefix) = size_token.and_then(|token| core.strip_suffix(token)) {
        updated.push_str(prefix);
    } else {
        updated.push_str(core);
        updated.push(' ');
    }
    if updated.trim().is_empty() {
        return Err(FontError::Invalid(
            "font description is missing its family".into(),
        ));
    }
    updated.push_str(&new_size.to_string());
    if absolute {
        updated.push_str("px");
    }
    updated.push_str(trailing);
    updated.push_str(variations);
    Ok(updated)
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
        text_scaling_factor: Some(scaling),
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
    for slot in GnomeFontSlot::ALL {
        if let Some(selection) = patch.selection(slot) {
            let (schema, key) = slot.setting();
            writes.push((
                schema,
                key,
                encode_gvariant_string(&selection_to_description(selection)?),
            ));
        }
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

#[derive(Debug, Clone)]
struct SettingChange {
    schema: &'static str,
    key: &'static str,
    before: String,
    after: String,
}

/// In-memory undo record for settings changed by one successful font apply.
#[derive(Debug, Clone)]
pub struct GnomeFontUndo(Vec<SettingChange>);

impl GnomeFontUndo {
    /// True when the requested values already matched the desktop.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Applies `patch` to GNOME settings using `backend`, verifying every written key.
///
/// Nothing is written unless the whole patch validates. On failure, rollback
/// restores keys whose current value still matches this operation's write.
pub fn apply_settings_with(
    backend: &dyn GnomeSettingsBackend,
    patch: &GnomeSettingsPatch,
) -> Result<GnomeFontSettings> {
    apply_with_undo(backend, patch, None).map(|(settings, _)| settings)
}

fn apply_with_undo(
    backend: &dyn GnomeSettingsBackend,
    patch: &GnomeSettingsPatch,
    baseline: Option<&GnomeFontSettings>,
) -> Result<(GnomeFontSettings, GnomeFontUndo)> {
    let mut changes = Vec::new();
    for (schema, key, after) in plan_writes(patch)? {
        let before = backend.get(schema, key)?;
        if let Some(baseline) = baseline {
            check_baseline(schema, key, &before, baseline)?;
        }
        if !same_setting(key, &before, &after) {
            changes.push(SettingChange {
                schema,
                key,
                before,
                after,
            });
        }
    }
    if let Some(resize) = &patch.resize {
        if patch.selection(resize.slot).is_some() {
            return Err(FontError::Invalid(
                "font replacement and resize target the same slot".into(),
            ));
        }
        let (schema, key) = resize.slot.setting();
        let before = backend.get(schema, key)?;
        let current = parse_gvariant_string(&before)?;
        if let Some(baseline) = baseline {
            check_baseline(schema, key, &before, baseline)?;
        }
        let after = encode_gvariant_string(&resize_description(&current, resize.size)?);
        if !same_setting(key, &before, &after) {
            changes.push(SettingChange {
                schema,
                key,
                before,
                after,
            });
        }
    }
    let settings = commit_changes(backend, &changes)?;
    Ok((settings, GnomeFontUndo(changes)))
}

fn check_baseline(
    schema: &str,
    key: &str,
    current: &str,
    baseline: &GnomeFontSettings,
) -> Result<()> {
    let matches = if let Some(slot) = GnomeFontSlot::ALL
        .into_iter()
        .find(|slot| slot.setting() == (schema, key))
    {
        parse_gvariant_string(current)?.trim() == slot.spec(baseline).raw
    } else {
        match key {
            "text-scaling-factor" => current.trim().parse::<f64>().is_ok_and(|current| {
                baseline.text_scaling_factor.map_or_else(
                    || (current * 100.).round() == f64::from(baseline.text_scaling_percent),
                    |expected| current == expected,
                )
            }),
            "font-antialiasing" => parse_gvariant_string(current)? == baseline.antialiasing,
            "font-hinting" => parse_gvariant_string(current)? == baseline.hinting,
            "font-rgba-order" => parse_gvariant_string(current)? == baseline.rgba_order,
            _ => {
                return Err(FontError::Invalid(format!(
                    "unknown font setting {schema} {key}"
                )))
            }
        }
    };
    if matches {
        Ok(())
    } else {
        Err(FontError::Conflict(format!(
            "{schema} {key} changed while you were editing"
        )))
    }
}

fn restore_with(
    backend: &dyn GnomeSettingsBackend,
    undo: &GnomeFontUndo,
) -> Result<GnomeFontSettings> {
    let mut reverse = undo.0.clone();
    for change in &mut reverse {
        std::mem::swap(&mut change.before, &mut change.after);
    }
    commit_changes(backend, &reverse)
}

fn check_current(backend: &dyn GnomeSettingsBackend, change: &SettingChange) -> Result<()> {
    let SettingChange {
        schema,
        key,
        before,
        ..
    } = change;
    if !same_setting(key, &backend.get(schema, key)?, before) {
        return Err(FontError::Conflict(format!(
            "{schema} {key} changed outside this operation"
        )));
    }
    Ok(())
}

fn commit_changes(
    backend: &dyn GnomeSettingsBackend,
    changes: &[SettingChange],
) -> Result<GnomeFontSettings> {
    // Check the whole batch before changing even one key.
    for change in changes {
        check_current(backend, change)?;
    }
    let mut written = 0;
    let result = (|| {
        for change in changes {
            check_current(backend, change)?;
            backend.set(change.schema, change.key, &change.after)?;
            written += 1;
        }
        for change in changes {
            let actual = backend.get(change.schema, change.key)?;
            if !same_setting(change.key, &actual, &change.after) {
                return Err(FontError::Conflict(format!(
                    "{} {} changed during the write",
                    change.schema, change.key
                )));
            }
        }
        read_settings_with(backend)
    })();
    if let Err(error) = result {
        let mut rollback_errors = Vec::new();
        for change in changes[..written].iter().rev() {
            match backend.get(change.schema, change.key) {
                Ok(actual) if same_setting(change.key, &actual, &change.after) => {
                    if let Err(err) = backend.set(change.schema, change.key, &change.before) {
                        rollback_errors.push(format!(
                            "failed to restore {} {}: {err}",
                            change.schema, change.key
                        ));
                    }
                }
                Ok(_) => rollback_errors.push(format!(
                    "{} {} changed during rollback",
                    change.schema, change.key
                )),
                Err(err) => rollback_errors.push(format!(
                    "failed to verify {} {} during rollback: {err}",
                    change.schema, change.key
                )),
            }
        }
        if rollback_errors.is_empty() {
            return Err(error);
        }
        return Err(FontError::Conflict(format!(
            "{error}; rollback: {}",
            rollback_errors.join("; ")
        )));
    }
    result
}

fn same_setting(key: &str, left: &str, right: &str) -> bool {
    let (left, right) = (left.trim(), right.trim());
    if left == right {
        return true;
    }
    key == "text-scaling-factor"
        && matches!((left.parse::<f64>(), right.parse::<f64>()),
            (Ok(left), Ok(right)) if left == right)
}

/// Applies `patch` to the live GNOME desktop session (explicit user action only).
pub fn apply_settings(patch: &GnomeSettingsPatch) -> Result<GnomeFontSettings> {
    apply_settings_with(&SystemGsettings, patch)
}

/// Applies a validated patch from LinuxToolKit settings to the current desktop.
///
/// Portable profiles cannot change desktop GSettings. If a baseline is supplied,
/// reject changes to fields that have been edited outside LinuxToolKit.
pub fn apply_for_profile(
    paths: &ltk_core::AppPaths,
    config_file: &std::path::Path,
    patch: &GnomeSettingsPatch,
    baseline: Option<&GnomeFontSettings>,
) -> Result<GnomeFontSettings> {
    apply_for_profile_with_undo(paths, config_file, patch, baseline).map(|(settings, _)| settings)
}

/// Applies a profile patch and returns an undo record containing only changed keys.
pub fn apply_for_profile_with_undo(
    paths: &ltk_core::AppPaths,
    config_file: &std::path::Path,
    patch: &GnomeSettingsPatch,
    baseline: Option<&GnomeFontSettings>,
) -> Result<(GnomeFontSettings, GnomeFontUndo)> {
    if paths.portable {
        return Err(FontError::Invalid(
            "system GSettings writes are unavailable in portable mode".into(),
        ));
    }
    let _lock = acquire_gsettings_lock(paths)?;
    require_system_writes(paths, config_file)?;
    let selections = [
        &patch.interface,
        &patch.document,
        &patch.monospace,
        &patch.titlebar,
    ];
    if selections.iter().any(|font| font.is_some()) {
        let catalog = crate::FontCatalog::scan()?;
        for selection in selections.into_iter().flatten() {
            if !catalog.faces.iter().any(|face| {
                face.family.eq_ignore_ascii_case(selection.family.trim())
                    || face
                        .families
                        .iter()
                        .any(|alias| alias.eq_ignore_ascii_case(selection.family.trim()))
            }) {
                return Err(FontError::Invalid(format!(
                    "font family {:?} is not installed",
                    selection.family
                )));
            }
        }
    }
    apply_with_undo(&SystemGsettings, patch, baseline)
}

/// Restores only the recorded keys if they still match the values LinuxToolKit wrote.
///
/// The original GVariant values are used so units, styles and fractional scaling
/// survive exactly. Unrelated changes made by other applications are preserved.
pub fn restore_for_profile(
    paths: &ltk_core::AppPaths,
    config_file: &std::path::Path,
    undo: &GnomeFontUndo,
) -> Result<GnomeFontSettings> {
    if paths.portable {
        return Err(FontError::Invalid(
            "system GSettings writes are unavailable in portable mode".into(),
        ));
    }
    let _lock = acquire_gsettings_lock(paths)?;
    require_system_writes(paths, config_file)?;
    restore_with(&SystemGsettings, undo)
}

fn acquire_gsettings_lock(paths: &ltk_core::AppPaths) -> Result<ltk_core::SingleInstanceLock> {
    ltk_core::SingleInstanceLock::acquire(paths.runtime_dir.join("font-gsettings.lock")).map_err(
        |error| match error {
            ltk_core::CoreError::AlreadyRunning { .. } => {
                FontError::Conflict("another font setting change is already in progress".into())
            }
            other => FontError::Io(other.to_string()),
        },
    )
}

fn require_system_writes(paths: &ltk_core::AppPaths, config_file: &std::path::Path) -> Result<()> {
    if paths.portable {
        return Err(FontError::Invalid(
            "system GSettings writes are unavailable in portable mode".into(),
        ));
    }
    let config = ltk_core::ConfigStore::new(config_file)
        .load()
        .map_err(|error| FontError::Io(error.to_string()))?
        .config;
    if !config.fonts.enabled {
        return Err(FontError::Disabled);
    }
    Ok(())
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
            stretch: Some("condensed".into()),
        };
        assert_eq!(
            selection_to_description(&selection).ok().as_deref(),
            Some("Noto Sans CJK SC Semi-Bold Condensed 12")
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
    fn portable_apply_stops_before_loading_settings_or_calling_gsettings() {
        let paths = ltk_core::AppPaths::from_root("/nonexistent/linuxtoolkit-portable");
        let patch = GnomeSettingsPatch {
            text_scaling_percent: Some(125),
            ..GnomeSettingsPatch::default()
        };
        assert!(matches!(
            apply_for_profile(&paths, &paths.config_file(), &patch, None),
            Err(FontError::Invalid(error)) if error.contains("portable mode")
        ));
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
                stretch: None,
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
                stretch: None,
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

    #[test]
    fn undo_restores_exact_units_and_leaves_unrelated_changes() {
        let backend = MemoryGsettings::gnome_default();
        ok(backend.set(INTERFACE_SCHEMA, "font-name", "'Cantarell Condensed 12px'"));
        ok(backend.set(INTERFACE_SCHEMA, "text-scaling-factor", "1.0375"));
        let patch = GnomeSettingsPatch {
            interface: Some(FontSelection {
                family: "Noto Sans".into(),
                size_pt: 12.0,
                weight: Some("Bold".into()),
                slant: None,
                stretch: None,
            }),
            text_scaling_percent: Some(120),
            ..GnomeSettingsPatch::default()
        };
        let (_, undo) = ok(apply_with_undo(&backend, &patch, None));
        ok(backend.set(INTERFACE_SCHEMA, "document-font-name", "'Noto Serif 13'"));
        ok(restore_with(&backend, &undo));
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "font-name")),
            "'Cantarell Condensed 12px'"
        );
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "text-scaling-factor")),
            "1.0375"
        );
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "document-font-name")),
            "'Noto Serif 13'"
        );
    }

    #[test]
    fn undo_refuses_the_whole_batch_after_an_external_edit() {
        let backend = MemoryGsettings::gnome_default();
        let (_, undo) = ok(apply_with_undo(
            &backend,
            &GnomeSettingsPatch {
                text_scaling_percent: Some(130),
                hinting: Some("full".into()),
                ..GnomeSettingsPatch::default()
            },
            None,
        ));
        ok(backend.set(INTERFACE_SCHEMA, "font-hinting", "'medium'"));
        assert!(matches!(
            restore_with(&backend, &undo),
            Err(FontError::Conflict(_))
        ));
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "text-scaling-factor")),
            "1.3"
        );
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "font-hinting")),
            "'medium'"
        );
    }

    #[test]
    fn apply_checks_exact_scaling_before_starting_a_batch() {
        let backend = MemoryGsettings::gnome_default();
        ok(backend.set(INTERFACE_SCHEMA, "text-scaling-factor", "1.0375"));
        let baseline = ok(read_settings_with(&backend));
        ok(backend.set(INTERFACE_SCHEMA, "text-scaling-factor", "1.039"));
        assert_eq!(
            ok(read_settings_with(&backend)).text_scaling_percent,
            baseline.text_scaling_percent
        );
        let patch = GnomeSettingsPatch {
            text_scaling_percent: Some(125),
            hinting: Some("full".into()),
            ..GnomeSettingsPatch::default()
        };
        assert!(matches!(
            apply_with_undo(&backend, &patch, Some(&baseline)),
            Err(FontError::Conflict(_))
        ));
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "text-scaling-factor")),
            "1.039"
        );
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "font-hinting")),
            "'slight'"
        );
    }

    #[test]
    fn resizing_preserves_style_and_units_in_all_four_slots() {
        for slot in GnomeFontSlot::ALL {
            let backend = MemoryGsettings::gnome_default();
            let (schema, key) = slot.setting();
            let original = "'Noto Sans  Condensed Bold Italic 12px @wght=650'";
            ok(backend.set(schema, key, original));
            let baseline = ok(read_settings_with(&backend));
            let (result, undo) = ok(apply_with_undo(
                &backend,
                &GnomeSettingsPatch {
                    resize: Some(FontResize { slot, size: 16.5 }),
                    ..GnomeSettingsPatch::default()
                },
                Some(&baseline),
            ));
            assert_eq!(
                ok(backend.get(schema, key)),
                "'Noto Sans  Condensed Bold Italic 16.5px @wght=650'"
            );
            assert_eq!(slot.spec(&result).family, "Noto Sans");
            assert_eq!(slot.spec(&result).size_pt, Some(16.5));
            assert!(slot.spec(&result).size_is_absolute);
            assert!(GnomeFontSlot::ALL
                .into_iter()
                .filter(|other| *other != slot)
                .all(|other| other.spec(&result) == other.spec(&baseline)));
            ok(restore_with(&backend, &undo));
            assert_eq!(ok(backend.get(schema, key)), original);
        }
    }

    #[test]
    fn relative_resize_rejects_an_invalid_size_or_external_font_change() {
        let backend = MemoryGsettings::gnome_default();
        let baseline = ok(read_settings_with(&backend));
        let mut patch = GnomeSettingsPatch {
            resize: Some(FontResize {
                slot: GnomeFontSlot::Interface,
                size: 13.,
            }),
            ..GnomeSettingsPatch::default()
        };
        ok(backend.set(INTERFACE_SCHEMA, "font-name", "'Noto Sans Bold 12'"));
        assert!(matches!(
            apply_with_undo(&backend, &patch, Some(&baseline)),
            Err(FontError::Conflict(_))
        ));
        ok(apply_with_undo(&backend, &patch, None));
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "font-name")),
            "'Noto Sans Bold 13'"
        );
        patch.resize = Some(FontResize {
            slot: GnomeFontSlot::Interface,
            size: 90.,
        });
        assert!(matches!(
            apply_with_undo(&backend, &patch, None),
            Err(FontError::Invalid(_))
        ));
        assert_eq!(
            ok(backend.get(INTERFACE_SCHEMA, "font-name")),
            "'Noto Sans Bold 13'"
        );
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
                stretch: None,
            }),
            text_scaling_percent: Some(120),
            ..GnomeSettingsPatch::default()
        };
        assert!(apply_settings_with(&backend, &patch).is_err());
        assert_eq!(ok(backend.get(INTERFACE_SCHEMA, "font-name")), before);
    }

    struct RollbackFailGsettings {
        inner: MemoryGsettings,
        fail_trigger_key: &'static str,
        fail_rollback_key: &'static str,
        rollback_triggered: Mutex<bool>,
    }

    impl GnomeSettingsBackend for RollbackFailGsettings {
        fn get(&self, schema: &str, key: &str) -> Result<String> {
            self.inner.get(schema, key)
        }

        fn set(&self, schema: &str, key: &str, value: &str) -> Result<()> {
            if key == self.fail_trigger_key {
                *self
                    .rollback_triggered
                    .lock()
                    .map_err(|_| FontError::Tool("lock".into()))? = true;
                return Err(FontError::Tool("primary write failed".into()));
            }
            if key == self.fail_rollback_key
                && *self
                    .rollback_triggered
                    .lock()
                    .map_err(|_| FontError::Tool("lock".into()))?
            {
                return Err(FontError::Tool("rollback write failed".into()));
            }
            self.inner.set(schema, key, value)
        }

        fn list_keys(&self, schema: &str) -> Result<Vec<String>> {
            self.inner.list_keys(schema)
        }
    }

    #[test]
    fn rollback_failure_is_surfaced_as_conflict() {
        let backend = RollbackFailGsettings {
            inner: MemoryGsettings::gnome_default(),
            fail_trigger_key: "text-scaling-factor",
            fail_rollback_key: "font-name",
            rollback_triggered: Mutex::new(false),
        };
        let patch = GnomeSettingsPatch {
            interface: Some(FontSelection {
                family: "Noto Sans".into(),
                size_pt: 11.0,
                weight: None,
                slant: None,
                stretch: None,
            }),
            text_scaling_percent: Some(120),
            ..GnomeSettingsPatch::default()
        };
        let err = apply_settings_with(&backend, &patch);
        assert!(matches!(
            err,
            Err(FontError::Conflict(msg))
                if msg.contains("primary write failed")
                    && msg.contains("rollback:")
                    && msg.contains("rollback write failed")
        ));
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
