//! Honest desktop compatibility matrix, permission notes, and GNOME extension version checks.

use crate::{CapabilityState, PlatformCapabilities, SessionKind};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Evidence level for a desktop-environment feature cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatrixSupport {
    /// Directly verified on the live session host.
    VerifiedLive,
    /// Available only via optional extension or fallback path.
    Degraded,
    /// Confirmed unsupported by the desktop/compositor/protocol.
    Unsupported,
    /// Not tested on real hardware in this run (never fabricated as passing).
    Untested,
}

/// One row of the cross-desktop compatibility matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityEntry {
    /// Feature identifier.
    pub feature: String,
    /// Required permission or user opt-in summary.
    pub permission_note: String,
    /// Ubuntu 24.04 GNOME Shell 46 Wayland status.
    pub gnome_wayland: MatrixSupport,
    /// KDE Plasma Wayland status.
    pub kde_wayland: MatrixSupport,
    /// Legacy X11 session status.
    pub x11: MatrixSupport,
    /// Fallback or degradation note.
    pub degradation_note: String,
}

/// Status of the optional `linuxtoolkit@linuxtoolkit.local` GNOME Shell extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionVersionStatus {
    /// Extension UUID.
    pub uuid: String,
    /// Bundled version from repo `metadata.json` when available.
    pub bundled_version: Option<String>,
    /// Installed user extension version from `~/.local/share/gnome-shell/extensions/...`.
    pub installed_version: Option<String>,
    /// Whether the extension directory is currently installed.
    pub installed: bool,
    /// Whether `gnome-extensions list --enabled` reports it enabled.
    pub enabled: bool,
    /// Whether `ubuntu-appindicators@ubuntu.com` is currently enabled (coexistence tracking).
    pub ubuntu_appindicator_enabled: bool,
    /// Actionable mismatch or coexistence note.
    pub note: String,
}

/// Full desktop compatibility report emitted by `ltk-daemon settings compat` / `probe-platform`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatibilityReport {
    /// Detected active session kind.
    pub active_session: SessionKind,
    /// Detected `XDG_CURRENT_DESKTOP`.
    pub active_desktop: Option<String>,
    /// Optional GNOME extension version & AppIndicator coexistence status.
    pub gnome_extension: ExtensionVersionStatus,
    /// Whether `~/.local/share/nautilus/scripts` exists (unprivileged right-click fallback).
    pub nautilus_scripts_dir: Option<PathBuf>,
    /// Detected Nautilus version if present.
    pub nautilus_version: Option<String>,
    /// Feature-by-feature honest compatibility matrix.
    pub matrix: Vec<CompatibilityEntry>,
}

/// Reads the `version` field from a GNOME extension `metadata.json` file if readable (bounded 64 KiB).
pub fn read_extension_version(dir: &Path) -> Option<String> {
    use std::io::Read;
    let meta_path = dir.join("metadata.json");
    let file = std::fs::File::open(meta_path).ok()?;
    let mut raw = String::new();
    file.take(64 * 1024).read_to_string(&mut raw).ok()?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    if let Some(v) = value.get("version").and_then(serde_json::Value::as_i64) {
        return Some(v.to_string());
    }
    value
        .get("version-name")
        .or_else(|| value.get("version"))
        .and_then(serde_json::Value::as_str)
        .map(String::from)
}

/// Probes GNOME extension version parity and Ubuntu AppIndicator coexistence without modifying state.
pub fn probe_gnome_extension(bundled_dir: Option<&Path>) -> ExtensionVersionStatus {
    let uuid = "linuxtoolkit@linuxtoolkit.local".to_string();
    let bundled_version = bundled_dir.and_then(read_extension_version);

    let data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/share"))
        });

    let installed_dir = data_home.map(|d| d.join("gnome-shell/extensions").join(&uuid));
    let installed = installed_dir.as_ref().is_some_and(|p| p.is_dir());
    let installed_version = installed_dir
        .as_deref()
        .filter(|p| p.is_dir())
        .and_then(read_extension_version);

    let enabled_list = Command::new("gnome-extensions")
        .args(["list", "--enabled"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let enabled = enabled_list.lines().any(|l| l.trim() == uuid);
    let ubuntu_appindicator_enabled = enabled_list
        .lines()
        .any(|l| l.trim() == "ubuntu-appindicators@ubuntu.com");

    let note = if !installed {
        "optional bridge extension is not installed; GNOME window tiling, drag-reorder tray, and input mappings are unavailable".to_string()
    } else if bundled_version.is_some() && installed_version != bundled_version {
        format!(
            "extension version mismatch: installed={} bundled={}; explicit user sync and relogin recommended",
            installed_version.as_deref().unwrap_or("unknown"),
            bundled_version.as_deref().unwrap_or("unknown")
        )
    } else if !enabled {
        "extension is installed but disabled; enable explicitly in GNOME Extensions if desired"
            .to_string()
    } else if ubuntu_appindicator_enabled {
        "coexisting with ubuntu-appindicators@ubuntu.com; watcher is never preempted and original extension stays enabled"
            .to_string()
    } else {
        "extension is installed and enabled".to_string()
    };

    ExtensionVersionStatus {
        uuid,
        bundled_version,
        installed_version,
        installed,
        enabled,
        ubuntu_appindicator_enabled,
        note,
    }
}

/// Builds an honest desktop compatibility report from live probed capabilities.
pub fn build_compatibility_report(
    caps: &PlatformCapabilities,
    bundled_extension_dir: Option<&Path>,
) -> CompatibilityReport {
    let gnome_extension = probe_gnome_extension(bundled_extension_dir);
    let is_gnome_wayland = caps.session_kind == SessionKind::Wayland
        && caps
            .desktop
            .as_deref()
            .is_some_and(|d| d.to_ascii_uppercase().contains("GNOME"));

    let live_state = |state: &CapabilityState| -> MatrixSupport {
        if !is_gnome_wayland {
            return MatrixSupport::Untested;
        }
        match state {
            CapabilityState::Available => MatrixSupport::VerifiedLive,
            CapabilityState::Degraded { .. } => MatrixSupport::Degraded,
            CapabilityState::Unavailable { .. } => MatrixSupport::Unsupported,
        }
    };

    let nautilus_scripts_dir = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/share"))
        })
        .map(|d| d.join("nautilus/scripts"));

    let nautilus_version = Command::new("nautilus")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let bridge_support = if is_gnome_wayland && gnome_extension.enabled {
        MatrixSupport::Degraded
    } else if is_gnome_wayland {
        MatrixSupport::Unsupported
    } else {
        MatrixSupport::Untested
    };

    let touchpad_report = crate::touchpad::probe_touchpad_report();
    let touchpad_gnome_status = if is_gnome_wayland
        && touchpad_report.gnome_schema_available
        && touchpad_report.gnome_settings.is_some()
    {
        MatrixSupport::VerifiedLive
    } else if is_gnome_wayland {
        MatrixSupport::Degraded
    } else {
        MatrixSupport::Untested
    };

    let matrix = vec![
        CompatibilityEntry {
            feature: "window_tiling_and_workspaces".into(),
            permission_note: "Requires opt-in GNOME Shell 46 bridge extension (no root)".into(),
            gnome_wayland: bridge_support,
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "KDE/X11 require separate compositor/EWMW backends; GNOME refuses actions when locked or in overview".into(),
        },
        CompatibilityEntry {
            feature: "global_shortcuts".into(),
            permission_note: "GNOME 46 lacks GlobalShortcuts portal; uses opt-in bridge extension".into(),
            gnome_wayland: if matches!(caps.portal_global_shortcuts, CapabilityState::Available) {
                MatrixSupport::VerifiedLive
            } else if is_gnome_wayland && gnome_extension.enabled {
                MatrixSupport::Degraded
            } else if is_gnome_wayland {
                MatrixSupport::Unsupported
            } else {
                MatrixSupport::Untested
            },
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "Conflicts are reported explicitly; emergency stop stays bound to <Super><Shift>F12".into(),
        },
        CompatibilityEntry {
            feature: "tray_sni_inspection".into(),
            permission_note: "Session D-Bus read-only; never preempts existing StatusNotifierWatcher".into(),
            gnome_wayland: live_state(&caps.tray_sni),
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "Coexists with ubuntu-appindicators; optional --bounded-tray requires free watcher name".into(),
        },
        CompatibilityEntry {
            feature: "tray_drag_reorder".into(),
            permission_note: "Minimal GPL-3.0-only GJS bridge authorized under C005; Shift+drag & keyboard fallback".into(),
            gnome_wayland: bridge_support,
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "Reverts icons to original host on service stop or extension disable".into(),
        },
        CompatibilityEntry {
            feature: "input_gesture_mapping".into(),
            permission_note: "Opt-in --enable-input; no evdev read or root required".into(),
            gnome_wayland: bridge_support,
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "Disabled by default; dropped on lock screen, overview, or focus change".into(),
        },
        CompatibilityEntry {
            feature: "portal_screenshot".into(),
            permission_note: "xdg-desktop-portal user confirmation".into(),
            gnome_wayland: live_state(&caps.portal_screenshot),
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "Falls back to user-cancelled error when portal permission denied".into(),
        },
        CompatibilityEntry {
            feature: "portal_screencast".into(),
            permission_note: "xdg-desktop-portal PipeWire consent".into(),
            gnome_wayland: live_state(&caps.portal_screencast),
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "Requires active PipeWire/WirePlumber session".into(),
        },
        CompatibilityEntry {
            feature: "portal_clipboard".into(),
            permission_note: "Wayland clipboard / portal".into(),
            gnome_wayland: live_state(&caps.portal_clipboard),
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "Respects excluded password-manager apps and encryption-at-rest defaults".into(),
        },
        CompatibilityEntry {
            feature: "secret_service".into(),
            permission_note: "Session D-Bus org.freedesktop.secrets".into(),
            gnome_wayland: live_state(&caps.secret_service),
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "Refuses storing plaintext credentials in config when unavailable".into(),
        },
        CompatibilityEntry {
            feature: "nautilus_right_click_send".into(),
            permission_note: "User-level ~/.local/share/nautilus/scripts/ (opt-in, no root)".into(),
            gnome_wayland: if nautilus_version.is_some() {
                MatrixSupport::Degraded
            } else {
                MatrixSupport::Unsupported
            },
            kde_wayland: MatrixSupport::Unsupported,
            x11: MatrixSupport::Untested,
            degradation_note: "Uses Nautilus Scripts fallback because nautilus-python is absent and /usr/lib extensions dir is root-owned".into(),
        },
        CompatibilityEntry {
            feature: "nearby_mta_ble_and_p2p".into(),
            permission_note: "BlueZ + NetworkManager D-Bus; default off, no silent service restart or single-NIC disconnect".into(),
            gnome_wayland: if is_gnome_wayland {
                MatrixSupport::Degraded
            } else {
                MatrixSupport::Untested
            },
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "MTA native sharing is complete and in maintenance mode (C004/C008/C008-R02 implemented; 5 GHz keep-network receive & BLE split-adv fallback active; 5 GHz GO send blocked by kernel NO_IR)".into(),
        },
        CompatibilityEntry {
            feature: "touchpad_settings".into(),
            permission_note: "Read-only sysfs metadata & reversible gsettings org.gnome.desktop.peripherals.touchpad (no evdev open or root)".into(),
            gnome_wayland: touchpad_gnome_status,
            kde_wayland: MatrixSupport::Untested,
            x11: MatrixSupport::Untested,
            degradation_note: "Pure-Rust inertia and gesture kinematics models stay opt-in; never opens /dev/input/event*".into(),
        },
    ];

    CompatibilityReport {
        active_session: caps.session_kind,
        active_desktop: caps.desktop.clone(),
        gnome_extension,
        nautilus_scripts_dir,
        nautilus_version,
        matrix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_never_fabricates_kde_or_x11_as_verified() {
        let caps = PlatformCapabilities {
            session_kind: SessionKind::Wayland,
            desktop: Some("ubuntu:GNOME".into()),
            wayland_display: Some("wayland-0".into()),
            gnome_shell_version: Some("GNOME Shell 46.0".into()),
            ime_env: vec![],
            tray_sni: CapabilityState::Available,
            secret_service: CapabilityState::Available,
            portal_screenshot: CapabilityState::Available,
            portal_screencast: CapabilityState::Available,
            portal_clipboard: CapabilityState::Available,
            portal_global_shortcuts: CapabilityState::Unavailable {
                reason: "missing".into(),
            },
            portal_input_capture: CapabilityState::Unavailable {
                reason: "missing".into(),
            },
            portal_remote_desktop: CapabilityState::Available,
            portal_interfaces: vec![],
        };
        let report = build_compatibility_report(&caps, None);
        assert!(!report.matrix.is_empty());
        for entry in &report.matrix {
            assert_ne!(entry.kde_wayland, MatrixSupport::VerifiedLive);
            assert_ne!(entry.x11, MatrixSupport::VerifiedLive);
        }
    }
}
