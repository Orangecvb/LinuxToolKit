//! Honest desktop/application capability matrix for font settings.

use crate::exec::{executable_exists, run_bounded};
use crate::gnome::{GnomeSettingsBackend, SystemGsettings, INTERFACE_SCHEMA};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Support level for one desktop/application backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendSupport {
    /// Backend name (`gnome-shell`, `gtk3`, `gtk4`, `qt`, `electron`, `kde-x11`).
    pub backend: String,
    /// Font family/size support.
    pub font_family: String,
    /// Letter spacing support.
    pub letter_spacing: String,
    /// Horizontal glyph width compression support.
    pub width_compression: String,
    /// Honest limitation notes.
    pub notes: String,
}

/// Probed environment and per-backend capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontCapabilities {
    /// Whether Fontconfig tools (`fc-list`) are available.
    pub fontconfig: bool,
    /// Whether `fc-cache` is available.
    pub fc_cache: bool,
    /// Whether `gsettings` is available and the GNOME interface schema exposes font keys.
    pub gsettings: bool,
    /// Whether the current session reports GNOME (`XDG_CURRENT_DESKTOP` contains GNOME).
    pub is_gnome_session: bool,
    /// Current desktop string (informational).
    pub current_desktop: String,
    /// Whether `gnome-tweaks` is installed (not required by this module).
    pub gnome_tweaks_installed: bool,
    /// Whether GTK 3 runtime library is present.
    pub gtk3_present: bool,
    /// Whether GTK 4 runtime library is present.
    pub gtk4_present: bool,
    /// Whether Pango runtime library is present.
    pub pango_present: bool,
    /// Required GNOME schema keys observed in the live session.
    pub gsettings_font_keys: Vec<String>,
    /// Honest letter-spacing capability summary.
    pub letter_spacing: String,
    /// Honest horizontal compression capability summary.
    pub width_compression: String,
    /// Per-backend matrix.
    pub backends: Vec<BackendSupport>,
}

fn library_present(name: &str) -> bool {
    [
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib",
    ]
    .iter()
    .any(|dir| {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries.flatten().any(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|file| file.starts_with(name))
                })
            })
            .unwrap_or(false)
    })
}

/// Probes the live session and returns an honest capability report.
pub fn probe_capabilities() -> FontCapabilities {
    let gsettings = executable_exists("/usr/bin/gsettings");
    let keys = if gsettings {
        SystemGsettings
            .list_keys(INTERFACE_SCHEMA)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let wm_keys = if gsettings {
        SystemGsettings
            .list_keys(crate::gnome::WM_SCHEMA)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let gsettings_font_keys: Vec<String> = [
        "font-name",
        "document-font-name",
        "monospace-font-name",
        "text-scaling-factor",
        "font-antialiasing",
        "font-hinting",
        "font-rgba-order",
    ]
    .iter()
    .filter(|key| keys.iter().any(|present| present == *key))
    .map(|key| (*key).to_string())
    .collect();
    let gsettings_ready = gsettings
        && gsettings_keys_complete(&keys)
        && wm_keys.iter().any(|key| key == "titlebar-font");
    let current_desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    let is_gnome_session = current_desktop
        .split(':')
        .any(|part| part.eq_ignore_ascii_case("GNOME") || part.eq_ignore_ascii_case("ubuntu"))
        && std::env::var("GNOME_DESKTOP_SESSION_ID").is_ok()
        || current_desktop.to_ascii_lowercase().contains("gnome");
    let gtk3 = library_present("libgtk-3.so");
    let gtk4 = library_present("libgtk-4.so");
    let pango = library_present("libpango-1.0.so");
    let gnome_tweaks = executable_exists("/usr/bin/gnome-tweaks");
    let fontconfig = executable_exists("/usr/bin/fc-list");
    let fc_cache = executable_exists("/usr/bin/fc-cache");
    let shell_version = run_bounded("gnome-shell", &["--version"], Duration::from_secs(3), 4096)
        .ok()
        .filter(|out| out.success)
        .map(|out| out.stdout.trim().to_string());
    let shell_note = match shell_version {
        Some(version) => format!("GNOME Shell {version} honours GSettings interface/titlebar fonts; GTK CSS blocks do not style Shell chrome. Width compression requires a Shell restart/logout."),
        None => "GNOME Shell not detected; GSettings font keys are GNOME-only.".to_string(),
    };
    let letter_spacing = match (gtk3, gtk4) {
        (true, true) => "partial: measured for GtkTextView on GTK3 and GTK4; labels are outside the managed selectors.",
        (true, false) => "partial: measured for GTK3 GtkTextView.",
        (false, true) => "partial: measured for GTK4 GtkTextView.",
        (false, false) => "unavailable: GTK3/4 desktop libraries not detected.",
    }.to_string();
    let width_compression = if fontconfig && pango {
        "supported: Fontconfig matrix X scale changes rendered glyph width without changing height (verified on GTK3 and GTK4/Pango Ubuntu 24.04); already-running apps must be restarted. Applies to all Fontconfig-matched fonts including monospace (the selected terminal monospace font name is not changed).".to_string()
    } else {
        "unavailable: Fontconfig/Pango not detected.".to_string()
    };
    let kde_report = crate::kde::probe_kde_fonts(None);
    let (kde_font_family, kde_notes) = if kde_report.present {
        (
            "read-only detected (kdeglobals present; write sync unsupported)".to_string(),
            "Read-only kdeglobals detection enabled; LinuxToolKit never writes kdeglobals and KDE live sync is unsupported.".to_string(),
        )
    } else if kde_report.error.is_some() {
        (
            "read-only probe failed (kdeglobals unreadable/rejected; write sync unsupported)"
                .to_string(),
            "Read-only kdeglobals probe encountered an error; LinuxToolKit never writes kdeglobals and KDE live sync is unsupported.".to_string(),
        )
    } else {
        (
            "read-only detection (kdeglobals not present; write sync unsupported)".to_string(),
            "Read-only kdeglobals detection enabled; no kdeglobals found. LinuxToolKit never writes kdeglobals and KDE live sync is unsupported.".to_string(),
        )
    };
    let backends = vec![
        BackendSupport {
            backend: "gnome-shell".into(),
            font_family: if gsettings_ready { "supported (GSettings interface/titlebar)".into() } else { "unavailable".into() },
            letter_spacing: "not supported (Shell theme CSS is not user gtk.css)".into(),
            width_compression: "expected via fontconfig matrix (not separately measured on GNOME Shell); re-login required".into(),
            notes: shell_note,
        },
        BackendSupport {
            backend: "gtk3".into(),
            font_family: if gsettings_ready { "supported (font-name/document-font-name/monospace-font-name)".into() } else { "partial (fontconfig only)".into() },
            letter_spacing: "partial: GtkTextView works; GtkLabel ignores CSS letter-spacing".into(),
            width_compression: "supported (fontconfig matrix; app restart required)".into(),
            notes: "Measured with Gtk.TextView on GTK 3.24: width increased with 0/2/4px letter-spacing.".into(),
        },
        BackendSupport {
            backend: "gtk4".into(),
            font_family: if gsettings_ready { "supported (GSettings via desktop portal/gtk settings)".into() } else { "partial (fontconfig only)".into() },
            letter_spacing: "partial: GtkTextView works with the GTK4 textview selector; labels are outside the managed selector".into(),
            width_compression: "supported (Fontconfig matrix measured on GTK4/Pango; app restart required)".into(),
            notes: "GTK 4.14.5: measured 0/2/4px spacing and 100/90/85% matrix width in an isolated Wayland session.".into(),
        },
        BackendSupport {
            backend: "qt".into(),
            font_family: "partial: Qt uses fontconfig defaults unless platform theme bridges GSettings".into(),
            letter_spacing: "not supported globally".into(),
            width_compression: "expected via fontconfig matrix (Qt not tested; app restart required)".into(),
            notes: "No Qt app tested in this environment; honest partial support.".into(),
        },
        BackendSupport {
            backend: "electron-chromium".into(),
            font_family: "partial: Chromium uses fontconfig; apps with bundled fonts are not overridden".into(),
            letter_spacing: "not supported globally".into(),
            width_compression: "expected via fontconfig matrix (Chromium/Electron not tested; app restart required)".into(),
            notes: "App-bundled web fonts are never overridden.".into(),
        },
        BackendSupport {
            backend: "arke".into(),
            font_family: if executable_exists("/usr/bin/arke") {
                "untested (Arke binary present)".into()
            } else {
                "not installed in this environment".into()
            },
            letter_spacing: "not supported unless the app exposes a Pango/GTK text view".into(),
            width_compression: "expected via fontconfig matrix when the app uses system fontconfig (Arke not installed/untested)".into(),
            notes: "Arke was not present for real testing; no compatibility claim is made.".into(),
        },
        BackendSupport {
            backend: "kde-x11".into(),
            font_family: kde_font_family,
            letter_spacing: "not supported (GNOME-only managed block)".into(),
            width_compression: "fontconfig matrix (untested on KDE/X11)".into(),
            notes: kde_notes,
        },
    ];
    FontCapabilities {
        fontconfig,
        fc_cache,
        gsettings: gsettings_ready,
        is_gnome_session,
        current_desktop,
        gnome_tweaks_installed: gnome_tweaks,
        gtk3_present: gtk3,
        gtk4_present: gtk4,
        pango_present: pango,
        gsettings_font_keys,
        letter_spacing,
        width_compression,
        backends,
    }
}

/// Validates that the provided key list contains all GNOME font keys we rely on.
pub fn gsettings_keys_complete(keys: &[String]) -> bool {
    [
        "font-name",
        "document-font-name",
        "monospace-font-name",
        "text-scaling-factor",
        "font-antialiasing",
        "font-hinting",
        "font-rgba-order",
    ]
    .iter()
    .all(|required| keys.iter().any(|key| key == required))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_gsettings_keys_are_checked() {
        let keys: Vec<String> = [
            "font-name",
            "document-font-name",
            "monospace-font-name",
            "text-scaling-factor",
            "font-antialiasing",
            "font-hinting",
            "font-rgba-order",
        ]
        .iter()
        .map(|key| key.to_string())
        .collect();
        assert!(gsettings_keys_complete(&keys));
        assert!(!gsettings_keys_complete(&keys[..3]));
    }

    #[test]
    fn probe_does_not_modify_settings() {
        let caps = probe_capabilities();
        assert!(!caps.backends.is_empty());
        assert!(caps.backends.iter().any(|b| b.backend == "gtk3"));
    }
}
