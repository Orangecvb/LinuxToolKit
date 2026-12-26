//! Error types for `ltk-core`.

use std::path::PathBuf;
use thiserror::Error;

/// Unified error type returned by core runtime operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// An underlying I/O error occurred.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path associated with the failed operation.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Serialization or deserialization failed.
    #[error("config parse error: {0}")]
    ConfigParse(String),

    /// Configuration schema version is newer than supported.
    #[error("unsupported future config schema version {found} (max supported: {supported})")]
    UnsupportedConfigVersion {
        /// Schema version found in the file.
        found: u32,
        /// Maximum schema version supported by this build.
        supported: u32,
    },

    /// Another daemon instance already holds the runtime lock.
    #[error("another LinuxToolKit instance is already running (lock: {lock_path})")]
    AlreadyRunning {
        /// Lock file path held by the active instance.
        lock_path: PathBuf,
    },

    /// A module with the same identifier is already registered.
    #[error("module already registered: {0}")]
    DuplicateModule(String),

    /// The requested module does not exist in the registry.
    #[error("unknown module: {0}")]
    UnknownModule(String),

    /// A module dependency is missing or would create a cycle.
    #[error("invalid module dependency graph: {0}")]
    InvalidDependency(String),

    /// A module lifecycle transition is not valid from its current state.
    #[error("module {id} invalid state transition from {from} during {action}")]
    InvalidTransition {
        /// Module identifier.
        id: String,
        /// Current state.
        from: String,
        /// Attempted action.
        action: String,
    },

    /// A module operation exceeded its configured timeout.
    #[error("module {id} timed out after {timeout_ms}ms during {action}")]
    Timeout {
        /// Module identifier.
        id: String,
        /// Action that timed out.
        action: String,
        /// Timeout duration in milliseconds.
        timeout_ms: u64,
    },

    /// A module failed during start, stop, or health check.
    #[error("module {id} failed during {action}: {message}")]
    ModuleFailure {
        /// Module identifier.
        id: String,
        /// Action that failed.
        action: String,
        /// Diagnostic message (redacted).
        message: String,
    },

    /// Worker supervision error (spawn failure, circuit breaker open, etc.).
    #[error("worker {name} error: {message}")]
    Worker {
        /// Worker name.
        name: String,
        /// Diagnostic message.
        message: String,
    },

    /// Path validation failed (for example, missing HOME or XDG base directory).
    #[error("invalid path configuration: {0}")]
    InvalidPath(String),
}

/// Convenience result alias for `ltk-core`.
pub type Result<T> = std::result::Result<T, CoreError>;
