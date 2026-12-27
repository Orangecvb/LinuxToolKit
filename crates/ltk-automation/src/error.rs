//! Error types for the automation and task management crate.

use thiserror::Error;

/// Unified error type for `ltk-automation`.
#[derive(Debug, Error)]
pub enum AutomationError {
    /// Validation failure (invalid DAG, schema, argument, regex, or path).
    #[error("validation error: {0}")]
    Validation(String),
    /// Requested item was not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Explicit permission or confirmation missing for a dangerous operation.
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    /// Import or state conflict.
    #[error("conflict: {0}")]
    Conflict(String),
    /// Lua sandbox syntax, runtime, or budget error.
    #[error("sandbox error: {0}")]
    Sandbox(String),
    /// Execution exceeded its configured timeout.
    #[error("timeout: {0}")]
    Timeout(String),
    /// Execution cancelled cooperatively.
    #[error("cancelled: {0}")]
    Cancelled(String),
    /// Serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// Core runtime error (`ltk-core`).
    #[error(transparent)]
    Core(#[from] ltk_core::CoreError),
    /// I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `ltk-automation`.
pub type Result<T> = std::result::Result<T, AutomationError>;
