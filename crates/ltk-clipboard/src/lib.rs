//! Clipboard history management, text expansion, privacy guards, and encrypted local storage.

pub mod backend;
pub mod error;
pub mod history;
pub mod notifications;
pub mod privacy;
pub mod security;
pub mod service;
pub mod snippets;
pub mod types;
pub mod watcher;

pub use backend::{probe_clipboard_backend, ClipboardBackendProbe, SelectedClipboardBackend};
pub use error::{ClipboardError, Result};
pub use history::{ClipboardHistory, HistorySnapshot, RecordOutcome};
pub use privacy::{PrivacyGuard, SkipReason};
pub use security::{KeyProvider, StoreWriterLock};
pub use service::{ClipboardRpcRequest, ClipboardRpcResponse, ClipboardService};
pub use snippets::{ExpansionContext, ExpansionOutcome, Snippet, SnippetEngine, TriggerKind};
pub use types::{
    BackendKind, ClipboardHealth, ClipboardItem, ClipboardItemSummary, ClipboardKind,
    ClipboardPayload, ClipboardPolicy, HistoryQuery, HistorySearchResult,
};
