//! Error types for `ltk-search`.

use std::path::PathBuf;
use thiserror::Error;

/// Unified error type returned by indexing, search, preview, and MCP operations.
#[derive(Debug, Error)]
pub enum SearchError {
    /// Underlying filesystem or I/O error.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Associated filesystem path.
        path: PathBuf,
        /// OS error detail.
        #[source]
        source: std::io::Error,
    },

    /// Explicit permission denied error (never treated as corruption).
    #[error("permission denied at {path}: {source}")]
    PermissionDenied {
        /// Associated filesystem path.
        path: PathBuf,
        /// OS error detail.
        #[source]
        source: std::io::Error,
    },

    /// Path escapes all authorized root directories.
    #[error("unauthorized path outside allowed roots: {0}")]
    UnauthorizedPath(PathBuf),

    /// Path falls inside an excluded sensitive directory.
    #[error("path is excluded by privacy policy: {0}")]
    ExcludedPath(PathBuf),

    /// Directory is a symlink and rejected for safety.
    #[error("symlink directory rejected: {0}")]
    SymlinkRejected(PathBuf),

    /// Target index directory contains non-LTK files without an ownership marker.
    #[error("refusing to touch non-empty foreign directory without LinuxToolKit marker: {0}")]
    ForeignDirectory(PathBuf),

    /// Another process or service currently holds the exclusive index write lock.
    #[error("index write lock already held by another process: {0}")]
    IndexLockConflict(PathBuf),

    /// Configured root directory is currently offline or missing.
    #[error("root directory is offline or missing: {0}")]
    OfflineRoot(PathBuf),

    /// Query exceeded length, term count, offset, or complexity limits.
    #[error("invalid or overly complex query: {0}")]
    InvalidQuery(String),

    /// Operation was cancelled by the caller.
    #[error("search operation cancelled")]
    Cancelled,

    /// Operation exceeded its time budget.
    #[error("search operation timed out after {timeout_ms}ms")]
    Timeout {
        /// Timeout in milliseconds.
        timeout_ms: u64,
    },

    /// Persisted index file or Tantivy directory could not be parsed or had an incompatible version.
    #[error("corrupt or incompatible index: {0}")]
    CorruptIndex(String),

    /// Full-text index write, rebuild, purge, or query failure.
    #[error("full-text index error: {0}")]
    FullText(String),

    /// File watcher initialization or event error.
    #[error("watcher error: {0}")]
    Watcher(String),

    /// JSON/serialization error.
    #[error("serialization error: {0}")]
    Codec(#[from] serde_json::Error),

    /// Command execution requires explicit user confirmation.
    #[error("command execution requires explicit confirmation: {0}")]
    ConfirmationRequired(String),
}

/// Convenience result alias for `ltk-search`.
pub type Result<T> = std::result::Result<T, SearchError>;
