//! Error types for the system font management module.

use thiserror::Error;

/// Errors returned by [`crate`] font management operations.
#[derive(Debug, Error)]
pub enum FontError {
    /// A required external tool (Fontconfig or GSettings) failed.
    #[error("external font tool failed: {0}")]
    Tool(String),
    /// A value failed validation (font name, percentage, path, ...).
    #[error("invalid font value: {0}")]
    Invalid(String),
    /// A managed file conflict was detected (foreign file / inconsistent markers).
    #[error("font configuration conflict: {0}")]
    Conflict(String),
    /// Filesystem I/O failed.
    #[error("font I/O error: {0}")]
    Io(String),
    /// The font module is disabled in configuration.
    #[error("font module is disabled; enable it with `ltk-daemon settings module fonts.manager --enabled true`")]
    Disabled,
}

/// Result alias for font management operations.
pub type Result<T> = std::result::Result<T, FontError>;
