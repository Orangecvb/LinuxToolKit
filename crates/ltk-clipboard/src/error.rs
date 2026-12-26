//! Error types for clipboard history, text expansion, privacy, and secure storage.

use std::path::PathBuf;
use thiserror::Error;

/// Errors returned by `ltk-clipboard`.
#[derive(Debug, Error)]
pub enum ClipboardError {
    /// Filesystem or transport I/O error.
    #[error("clipboard I/O error at {path}: {source}")]
    Io {
        /// Affected path.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },

    /// JSON serialization or deserialization failed.
    #[error("clipboard codec error: {0}")]
    Codec(#[from] serde_json::Error),

    /// Another process already holds the exclusive clipboard store writer lock.
    #[error("clipboard store writer lock conflict at {0}")]
    LockConflict(PathBuf),

    /// Clipboard backend does not support the requested operation in this session.
    #[error("clipboard backend unavailable: {0}")]
    BackendUnavailable(String),

    /// Access denied by OS permissions, policy, or compositor rules.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Operation was blocked by privacy guard (excluded app, password hint, or paused state).
    #[error("blocked by privacy guard: {0}")]
    PrivacyBlocked(String),

    /// Capture or expansion was paused by the user.
    #[error("clipboard recording is paused")]
    Paused,

    /// Requested item or snippet ID does not exist.
    #[error("item or snippet not found: {0}")]
    NotFound(String),

    /// Payload or store exceeded configured size/count bounds.
    #[error("capacity exceeded: {0}")]
    CapacityExceeded(String),

    /// Caller supplied invalid input (empty trigger, malformed base64, invalid URI, etc.).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Regex compilation or resource-limit check failed.
    #[error("invalid regex trigger: {0}")]
    Regex(String),

    /// Authenticated encryption/decryption or key management failure.
    #[error("secure storage error: {0}")]
    Crypto(String),

    /// Core runtime error (atomic write, redaction, path handling).
    #[error("core error: {0}")]
    Core(#[from] ltk_core::CoreError),

    /// IPC error when forwarding commands to `ltk-daemon`.
    #[error("IPC error: {0}")]
    Ipc(#[from] ltk_ipc::IpcError),

    /// Internal lock poisoned.
    #[error("internal lock poisoned: {0}")]
    LockPoisoned(String),
}

/// Convenience result alias for `ltk-clipboard`.
pub type Result<T> = std::result::Result<T, ClipboardError>;
