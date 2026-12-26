//! Slint Wayland desktop shell and `ksni` StatusNotifierItem tray integration.

use crate::{UiBackendKind, UiError, UiShell};
use ltk_platform::{CapabilityState, PlatformCapabilities, SessionKind};

/// Preferred rendering backend for the Slint desktop shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlintRenderer {
    /// CPU software renderer (`winit-software`), lowest idle memory footprint.
    Software,
    /// GPU-accelerated FemtoVG renderer (`winit-femtovg`), suited for canvas/image tools.
    FemtoVg,
}

impl SlintRenderer {
    /// Returns the `SLINT_BACKEND` environment value selecting this renderer.
    pub fn backend_env_value(self) -> &'static str {
        match self {
            Self::Software => "winit-software",
            Self::FemtoVg => "winit-femtovg",
        }
    }
}

/// Slint-backed desktop shell using `ksni` for StatusNotifierItem system tray support.
#[derive(Debug, Clone)]
pub struct SlintUiShell {
    renderer: SlintRenderer,
}

impl Default for SlintUiShell {
    fn default() -> Self {
        Self {
            renderer: SlintRenderer::Software,
        }
    }
}

impl SlintUiShell {
    /// Creates a new Slint shell configured with the given renderer.
    pub fn new(renderer: SlintRenderer) -> Self {
        Self { renderer }
    }

    /// Returns the configured renderer backend.
    pub fn renderer(&self) -> SlintRenderer {
        self.renderer
    }

    /// Reports whether the StatusNotifierItem tray backend is usable on this session.
    pub fn tray_available(caps: &PlatformCapabilities) -> bool {
        matches!(caps.tray_sni, CapabilityState::Available)
    }

    /// Returns the compiled Slint version string.
    pub fn slint_version() -> &'static str {
        let _ = std::any::type_name::<slint::PlatformError>();
        "1.19"
    }

    /// Returns the `ksni` StatusNotifierItem crate identifier when compiled with `desktop-gui`.
    pub fn tray_backend_name() -> &'static str {
        let _ = std::any::type_name::<ksni::Status>();
        "ksni-sni"
    }

    /// Returns the recommended `SLINT_BACKEND` environment value if not overridden by the user.
    pub fn resolved_backend_env(&self) -> String {
        std::env::var("SLINT_BACKEND")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| self.renderer.backend_env_value().to_string())
    }
}

impl UiShell for SlintUiShell {
    fn backend(&self) -> UiBackendKind {
        UiBackendKind::Slint
    }

    fn check_session(&self, caps: &PlatformCapabilities) -> Result<(), UiError> {
        match caps.session_kind {
            SessionKind::Wayland | SessionKind::X11 => Ok(()),
            SessionKind::Unknown => Err(UiError::BackendUnavailable(
                "no Wayland or X11 display session detected".to_string(),
            )),
        }
    }
}
