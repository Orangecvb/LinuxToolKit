//! Error types for `ltk-nearby`.

use thiserror::Error;

/// Unified error type returned by `ltk-nearby`.
#[derive(Debug, Error)]
pub enum NearbyError {
    /// Invalid state transition or malformed protocol message.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Peer identity, replay guard, or consent policy rejected the operation.
    #[error("security policy rejected operation: {0}")]
    Security(String),

    /// File path validation, quota, symlink, or disk-space guard rejected the transfer.
    #[error("transfer safety violation: {0}")]
    FileSafety(String),

    /// Operation was cancelled via cooperative cancellation token or user action.
    #[error("nearby operation cancelled")]
    Cancelled,

    /// Operation exceeded its configured deadline.
    #[error("nearby operation timed out: {0}")]
    Timeout(String),

    /// Requested backend or hardware capability is unavailable in this environment.
    #[error("nearby capability unavailable: {0}")]
    Unavailable(String),

    /// Network transaction or rollback error requiring attention or manual recovery.
    #[error("network recovery error: {0}")]
    Network(String),

    /// Underlying filesystem or transport I/O error.
    #[error("I/O error: {0}")]
    Io(String),

    /// Core runtime/configuration error.
    #[error("core error: {0}")]
    Core(#[from] ltk_core::CoreError),
}

/// Convenience result alias for `ltk-nearby`.
pub type Result<T> = std::result::Result<T, NearbyError>;
