//! UI shell abstraction layer decoupling core/daemon from the chosen Rust GUI toolkit.

pub mod catalog;

use ltk_platform::PlatformCapabilities;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(feature = "desktop-gui")]
pub mod slint_shell;

#[cfg(feature = "desktop-gui")]
pub use slint_shell::{SlintRenderer, SlintUiShell};

/// Supported Rust UI toolkit candidates evaluated in P0-T01.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiBackendKind {
    /// Slint declarative UI toolkit (`GPL-3.0-only` compatible).
    Slint,
    /// GPUI GPU-accelerated toolkit (`Apache-2.0`).
    Gpui,
    /// Headless shell used for daemon-only or automated verification runs.
    Headless,
}

/// Errors raised by UI shell operations.
#[derive(Debug, Error)]
pub enum UiError {
    /// Selected backend is not enabled or missing required system development headers.
    #[error("UI backend unavailable: {0}")]
    BackendUnavailable(String),
}

/// Current recommended UI selection recorded in code for runtime inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSelection {
    /// Primary chosen backend.
    pub selected: UiBackendKind,
    /// Fallback/evaluated alternative.
    pub alternative: UiBackendKind,
    /// License identifier matching workspace licensing.
    pub license: String,
    /// Short summary of selection rationale.
    pub rationale: String,
}

/// Returns the current P0-T01 UI toolkit selection metadata.
pub fn current_ui_selection() -> UiSelection {
    UiSelection {
        selected: UiBackendKind::Slint,
        alternative: UiBackendKind::Gpui,
        license: "GPL-3.0-only".to_string(),
        rationale: "Exact GPL-3.0-only license match, native Wayland fcitx5 IME and multi-monitor 1x/2x verified, low idle footprint software renderer (RSS 49.2 MiB, Private_Dirty 5.4 MiB), and ksni SNI tray integration.".to_string(),
    }
}

/// Abstraction implemented by the active desktop UI shell.
pub trait UiShell: Send + Sync {
    /// Identifies the active UI backend.
    fn backend(&self) -> UiBackendKind;
    /// Evaluates whether the shell can run cleanly on the probed session.
    fn check_session(&self, caps: &PlatformCapabilities) -> Result<(), UiError>;
}

/// Minimal headless shell implementation used when no GUI backend is linked.
#[derive(Debug, Default)]
pub struct HeadlessUiShell;

impl UiShell for HeadlessUiShell {
    fn backend(&self) -> UiBackendKind {
        UiBackendKind::Headless
    }

    fn check_session(&self, _caps: &PlatformCapabilities) -> Result<(), UiError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_matches_gplv3_and_slint() {
        let sel = current_ui_selection();
        assert_eq!(sel.selected, UiBackendKind::Slint);
        assert_eq!(sel.license, "GPL-3.0-only");
    }
}
