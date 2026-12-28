//! Platform abstraction traits and live Linux/GNOME Wayland capability probing.

pub mod compat;
pub mod touchpad;
pub use compat::{
    build_compatibility_report, probe_gnome_extension, read_extension_version, CompatibilityEntry,
    CompatibilityReport, ExtensionVersionStatus, MatrixSupport,
};
pub use touchpad::{
    apply_gnome_touchpad_patch, is_touchpad_name, probe_touchpad_devices, probe_touchpad_report,
    read_gnome_touchpad_settings, GestureSensitivityConfig, GnomeTouchpadSettings,
    ScrollInertiaConfig, TouchpadDeviceInfo, TouchpadProbeReport, TouchpadSettingsPatch,
    GNOME_TOUCHPAD_SCHEMA, MAX_TOUCHPAD_DEVICES,
};

use serde::{Deserialize, Serialize};
use std::process::Command;
use thiserror::Error;

/// Errors returned by platform backends or capability probes.
#[derive(Debug, Error)]
pub enum PlatformError {
    /// The capability is not supported in the active desktop environment.
    #[error("platform capability unavailable: {0}")]
    Unavailable(String),

    /// Permission was denied by the compositor, Portal, or OS.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Underlying backend error.
    #[error("platform error: {0}")]
    Backend(String),
}

/// Session display server protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// Native Wayland session.
    Wayland,
    /// Legacy X11 session.
    X11,
    /// Unknown or headless session.
    Unknown,
}

/// Availability status for a desktop integration feature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    /// Available and verified by runtime probe.
    Available,
    /// Present via an optional extension or fallback path.
    Degraded {
        /// Reason or limitation note.
        reason: String,
    },
    /// Not exposed by the active compositor or portal.
    Unavailable {
        /// Reason or blocker note.
        reason: String,
    },
}

/// Concrete capability snapshot collected from the live Linux host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    /// Session protocol (`wayland` / `x11` / `unknown`).
    pub session_kind: SessionKind,
    /// `XDG_CURRENT_DESKTOP` value if present.
    pub desktop: Option<String>,
    /// `WAYLAND_DISPLAY` value if present.
    pub wayland_display: Option<String>,
    /// GNOME Shell version when detectable.
    pub gnome_shell_version: Option<String>,
    /// Active input method framework hints (`GTK_IM_MODULE`, `QT_IM_MODULE`, `XMODIFIERS`).
    pub ime_env: Vec<String>,
    /// StatusNotifierWatcher D-Bus ownership (`org.kde.StatusNotifierWatcher`).
    pub tray_sni: CapabilityState,
    /// Secret Service D-Bus ownership (`org.freedesktop.secrets`).
    pub secret_service: CapabilityState,
    /// `org.freedesktop.portal.Screenshot` availability.
    pub portal_screenshot: CapabilityState,
    /// `org.freedesktop.portal.ScreenCast` availability.
    pub portal_screencast: CapabilityState,
    /// `org.freedesktop.portal.Clipboard` availability.
    pub portal_clipboard: CapabilityState,
    /// `org.freedesktop.portal.GlobalShortcuts` availability.
    pub portal_global_shortcuts: CapabilityState,
    /// `org.freedesktop.portal.InputCapture` availability.
    pub portal_input_capture: CapabilityState,
    /// `org.freedesktop.portal.RemoteDesktop` availability.
    pub portal_remote_desktop: CapabilityState,
    /// All discovered `org.freedesktop.portal.*` interfaces on the session bus.
    pub portal_interfaces: Vec<String>,
}

/// Platform trait for clipboard integration (implemented in P2).
pub trait ClipboardBackend: Send + Sync {
    /// Returns backend identifier.
    fn name(&self) -> &'static str;
    /// Reports whether passive clipboard monitoring is permitted by the session.
    fn can_monitor(&self) -> bool;
}

/// Platform trait for screenshot capture (implemented in P3).
pub trait ScreenshotBackend: Send + Sync {
    /// Returns backend identifier.
    fn name(&self) -> &'static str;
    /// Reports whether portal/compositor screenshot capture is available.
    fn is_available(&self) -> bool;
}

/// Platform trait for global shortcut registration (implemented in P6/P8).
pub trait GlobalShortcutBackend: Send + Sync {
    /// Returns backend identifier.
    fn name(&self) -> &'static str;
    /// Reports capability status (for example unavailable on GNOME 46 without extension).
    fn capability(&self) -> CapabilityState;
}

/// Platform trait for system tray integration.
pub trait TrayBackend: Send + Sync {
    /// Returns backend identifier.
    fn name(&self) -> &'static str;
    /// Reports whether a tray watcher is available on the session bus.
    fn is_available(&self) -> bool;
}

/// Platform trait for secret credential storage.
pub trait SecretStoreBackend: Send + Sync {
    /// Returns backend identifier.
    fn name(&self) -> &'static str;
    /// Reports whether an encrypted keyring service is active.
    fn is_available(&self) -> bool;
}

/// Platform trait for window management and tiling (implemented in P6/P8).
pub trait WindowManagerBackend: Send + Sync {
    /// Returns backend identifier.
    fn name(&self) -> &'static str;
    /// Reports whether window positioning/tiling requires a compositor extension.
    fn requires_extension(&self) -> bool;
}

/// Probes live session capabilities without modifying host state or requesting elevated privileges.
pub fn probe_linux_capabilities() -> PlatformCapabilities {
    let session_kind = match std::env::var("XDG_SESSION_TYPE").as_deref() {
        Ok("wayland") => SessionKind::Wayland,
        Ok("x11") => SessionKind::X11,
        _ => SessionKind::Unknown,
    };
    let desktop = non_empty_env("XDG_CURRENT_DESKTOP");
    let wayland_display = non_empty_env("WAYLAND_DISPLAY");
    let gnome_shell_version = cmd_stdout("gnome-shell", &["--version"]);

    let mut ime_env = Vec::new();
    for key in [
        "GTK_IM_MODULE",
        "QT_IM_MODULE",
        "SDL_IM_MODULE",
        "XMODIFIERS",
    ] {
        if let Some(val) = non_empty_env(key) {
            ime_env.push(format!("{key}={val}"));
        }
    }

    let portal_interfaces = probe_portal_interfaces();
    let has_portal = |iface: &str| {
        if portal_interfaces.iter().any(|item| item == iface) {
            CapabilityState::Available
        } else {
            CapabilityState::Unavailable {
                reason: format!("D-Bus interface {iface} is not exposed by current desktop portal"),
            }
        }
    };

    let tray_sni = if dbus_name_has_owner("org.kde.StatusNotifierWatcher") {
        CapabilityState::Available
    } else {
        CapabilityState::Unavailable {
            reason: "org.kde.StatusNotifierWatcher has no active owner".to_string(),
        }
    };

    let secret_service = if dbus_name_has_owner("org.freedesktop.secrets") {
        CapabilityState::Available
    } else {
        CapabilityState::Unavailable {
            reason: "org.freedesktop.secrets has no active owner".to_string(),
        }
    };

    PlatformCapabilities {
        session_kind,
        desktop,
        wayland_display,
        gnome_shell_version,
        ime_env,
        tray_sni,
        secret_service,
        portal_screenshot: has_portal("org.freedesktop.portal.Screenshot"),
        portal_screencast: has_portal("org.freedesktop.portal.ScreenCast"),
        portal_clipboard: has_portal("org.freedesktop.portal.Clipboard"),
        portal_global_shortcuts: has_portal("org.freedesktop.portal.GlobalShortcuts"),
        portal_input_capture: has_portal("org.freedesktop.portal.InputCapture"),
        portal_remote_desktop: has_portal("org.freedesktop.portal.RemoteDesktop"),
        portal_interfaces,
    }
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn dbus_name_has_owner(name: &str) -> bool {
    let out = cmd_stdout(
        "gdbus",
        &[
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.NameHasOwner",
            name,
        ],
    );
    out.is_some_and(|s| s.contains("true"))
}

fn probe_portal_interfaces() -> Vec<String> {
    let Some(out) = cmd_stdout(
        "gdbus",
        &[
            "introspect",
            "--session",
            "--dest",
            "org.freedesktop.portal.Desktop",
            "--object-path",
            "/org/freedesktop/portal/desktop",
        ],
    ) else {
        return Vec::new();
    };

    let mut interfaces: Vec<String> = out
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let rest = trimmed.strip_prefix("interface ")?;
            let name = rest.split_whitespace().next()?;
            if name.starts_with("org.freedesktop.portal.") {
                Some(name.to_string())
            } else {
                None
            }
        })
        .collect();
    interfaces.sort();
    interfaces.dedup();
    interfaces
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_capabilities_snapshot() {
        let caps = PlatformCapabilities {
            session_kind: SessionKind::Wayland,
            desktop: Some("ubuntu:GNOME".to_string()),
            wayland_display: Some("wayland-0".to_string()),
            gnome_shell_version: Some("GNOME Shell 46.0".to_string()),
            ime_env: vec!["XMODIFIERS=@im=fcitx".to_string()],
            tray_sni: CapabilityState::Available,
            secret_service: CapabilityState::Available,
            portal_screenshot: CapabilityState::Available,
            portal_screencast: CapabilityState::Available,
            portal_clipboard: CapabilityState::Available,
            portal_global_shortcuts: CapabilityState::Unavailable {
                reason: "not exposed on GNOME 46".to_string(),
            },
            portal_input_capture: CapabilityState::Available,
            portal_remote_desktop: CapabilityState::Available,
            portal_interfaces: vec!["org.freedesktop.portal.Screenshot".to_string()],
        };
        let json = serde_json::to_string(&caps);
        assert!(json.is_ok());
    }
}
