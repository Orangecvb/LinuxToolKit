//! Unified single-writer `ClipboardService` coordinating persistence, encryption,
//! privacy guards, history management, snippet expansion, and desktop backend probing.

use crate::backend::{ClipboardBackendProbe, SelectedClipboardBackend};
use crate::error::{ClipboardError, Result};
use crate::history::{ClipboardHistory, HistorySnapshot, RecordOutcome};
use crate::notifications;
use crate::privacy::{PrivacyGuard, SkipReason};
use crate::security::{
    load_plaintext_private, quarantine_corrupt_file, save_plaintext_private, KeyProvider,
    StoreWriterLock,
};
use crate::snippets::{ExpansionContext, ExpansionOutcome, Snippet, SnippetEngine};
use crate::types::{
    parse_uri_list, unix_now_secs, ClipboardHealth, ClipboardItem, ClipboardPayload,
    ClipboardPolicy, HistoryQuery, HistorySearchResult,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ltk_core::write_atomic_private_file;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;
use tokio::sync::Notify;
use zeroize::{Zeroize, Zeroizing};

/// Filename of the encrypted clipboard state file inside `state_dir`.
pub const STORE_FILENAME: &str = "clipboard-store.enc.json";
/// Filename of the plaintext clipboard state file (when encryption is explicitly disabled).
pub const PLAINTEXT_STORE_FILENAME: &str = "clipboard-store.json";
/// Filename of the `0o600` symmetric master key.
pub const KEY_FILENAME: &str = "clipboard.key";
/// Filename of the exclusive `flock(2)` writer lock.
pub const LOCK_FILENAME: &str = "clipboard.lock";

// Bound both encoded input and decoded image size independently of untrusted metadata.
fn validated_png(mime: &str, data_b64: &str) -> Result<(Zeroizing<Vec<u8>>, image::DynamicImage)> {
    const MAX_ENCODED: usize = 2 * 1024 * 1024;
    if mime != "image/png" || data_b64.len() > MAX_ENCODED {
        return Err(ClipboardError::InvalidInput(
            "only bounded PNG images are supported".into(),
        ));
    }
    let bytes = Zeroizing::new(
        BASE64
            .decode(data_b64)
            .map_err(|_| ClipboardError::InvalidInput("invalid PNG encoding".into()))?,
    );
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(ClipboardError::InvalidInput("invalid PNG signature".into()));
    }
    let mut reader = image::ImageReader::with_format(
        std::io::Cursor::new(bytes.as_slice()),
        image::ImageFormat::Png,
    );
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(2048);
    limits.max_image_height = Some(2048);
    limits.max_alloc = Some(24 * 1024 * 1024);
    reader.limits(limits);
    let decoded = reader.decode().map_err(|_| {
        ClipboardError::InvalidInput("PNG cannot be decoded within safety limits".into())
    })?;
    Ok((bytes, decoded))
}

/// Combined persisted clipboard + snippet state.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    schema_version: u32,
    paused: bool,
    #[serde(default)]
    private_mode: bool,
    excluded_apps: Vec<String>,
    history: HistorySnapshot,
    snippets: SnippetEngine,
}

#[derive(Debug, Deserialize)]
struct ImportDocument {
    schema_version: u32,
    #[serde(default)]
    items: Vec<ClipboardItem>,
    #[serde(default)]
    snippets: Vec<Snippet>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            schema_version: 1,
            paused: false,
            private_mode: false,
            excluded_apps: Vec::new(),
            history: HistorySnapshot::default(),
            snippets: SnippetEngine::new(),
        }
    }
}

struct InnerState {
    history: ClipboardHistory,
    snippets: SnippetEngine,
    last_error: Option<String>,
}

/// RPC request operations shared between `ltk-daemon` IPC and `ltk-clipboard` CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ClipboardRpcRequest {
    /// Returns live desktop backend capability probe.
    Probe,
    /// Returns full structured clipboard health snapshot.
    Health,
    /// Records UTF-8 text into clipboard history.
    RecordText {
        /// Text content.
        text: String,
        /// Optional MIME type.
        #[serde(default)]
        mime: Option<String>,
        /// Optional source app identifier.
        #[serde(default)]
        source_app: Option<String>,
        /// Optional password/secret MIME hint.
        #[serde(default)]
        mime_hint: Option<String>,
    },
    /// Records bounded base64-encoded image bytes.
    RecordImage {
        /// MIME type (e.g. `image/png`).
        mime: String,
        /// Base64-encoded raw bytes.
        data_b64: String,
        /// Optional width in pixels.
        #[serde(default)]
        width: Option<u32>,
        /// Optional height in pixels.
        #[serde(default)]
        height: Option<u32>,
        /// Optional source app identifier.
        #[serde(default)]
        source_app: Option<String>,
    },
    /// Records file references from `text/uri-list` or explicit paths.
    RecordFileRefs {
        /// Optional raw `text/uri-list` text.
        #[serde(default)]
        uri_list: Option<String>,
        /// Optional explicit file paths.
        #[serde(default)]
        paths: Vec<String>,
        /// Optional source app identifier.
        #[serde(default)]
        source_app: Option<String>,
    },
    /// Captures current text from the live desktop clipboard backend (when permitted).
    CaptureFromBackend {
        /// Caller-supplied live source identifier, not a static watcher label.
        #[serde(default)]
        source_app: Option<String>,
    },
    /// Copies a stored active item back to the supported desktop clipboard backend.
    CopyBack {
        /// Item ID.
        id: u64,
        /// Explicit opt-in required to copy back an item marked sensitive.
        #[serde(default)]
        allow_sensitive: bool,
    },
    /// Returns a bounded PNG thumbnail without exposing the original payload.
    ImageThumbnail {
        /// Active, non-sensitive item ID.
        id: u64,
    },
    /// Searches or lists history / recycle-bin entries.
    Search {
        /// Query parameters.
        #[serde(flatten)]
        query: HistoryQuery,
    },
    /// Fetches a single stored item by ID (redacts sensitive items unless `include_sensitive` is true).
    GetItem {
        /// Item ID.
        id: u64,
        /// Include raw sensitive content when explicitly requested.
        #[serde(default)]
        include_sensitive: bool,
    },
    /// Marks or unmarks an item as favorite.
    SetFavorite {
        /// Item ID.
        id: u64,
        /// Favorite state.
        favorite: bool,
    },
    /// Moves an item to the recycle bin.
    Delete {
        /// Item ID.
        id: u64,
    },
    /// Restores an item from the recycle bin.
    Restore {
        /// Item ID.
        id: u64,
    },
    /// Permanently wipes an item by ID.
    Purge {
        /// Item ID.
        id: u64,
    },
    /// Permanently wipes all recycle-bin items.
    EmptyRecycleBin,
    /// Clears history (and optionally favorites and rotates encryption key).
    ClearAll {
        /// Include favorited items.
        #[serde(default)]
        include_favorites: bool,
        /// Also rotate the at-rest encryption key.
        #[serde(default)]
        rotate_key: bool,
    },
    /// Enables or disables private mode (pauses capture, hides history, suppresses notifications).
    SetPrivateMode {
        /// Private mode state.
        enabled: bool,
    },
    /// Sets or clears a user-defined label on an item.
    SetLabel {
        /// Item ID.
        id: u64,
        /// New label (None or empty clears it).
        #[serde(default)]
        label: Option<String>,
    },
    /// Edits the text payload of an active text item.
    UpdateText {
        /// Item ID.
        id: u64,
        /// Replacement text.
        text: String,
    },
    /// Imports a bounded JSON export file, validating schema, sizes and paths.
    Import {
        /// Input JSON path (regular file, no symlinks).
        input_path: PathBuf,
        /// Import sensitive items when explicitly requested and storage policy permits.
        #[serde(default)]
        include_sensitive: bool,
    },
    /// Runs retention/capacity cleanup immediately and persists the result.
    Cleanup,
    /// Pauses clipboard recording and snippet expansion.
    Pause,
    /// Resumes clipboard recording and snippet expansion.
    Resume,
    /// Adds an app identifier to the exclusion list.
    ExcludeApp {
        /// Application ID.
        app_id: String,
    },
    /// Revokes permission for an app: adds to exclusion list and purges all stored items from it.
    RevokeApp {
        /// Application ID.
        app_id: String,
    },
    /// Lists excluded app patterns.
    ListExcludedApps,
    /// Exports history and snippets to a private `0o600` JSON file.
    Export {
        /// Output file path.
        output_path: PathBuf,
        /// Whether to include sensitive items (defaults to false).
        #[serde(default)]
        include_sensitive: bool,
        /// Whether to include recycle-bin items.
        #[serde(default)]
        include_deleted: bool,
    },
    /// Inserts or updates a text-expansion snippet.
    UpsertSnippet {
        /// Snippet definition.
        snippet: Snippet,
    },
    /// Removes a snippet by ID.
    RemoveSnippet {
        /// Snippet ID.
        id: String,
    },
    /// Lists all snippets.
    ListSnippets,
    /// Clears all snippets.
    ClearSnippets,
    /// Evaluates text expansion against the input buffer and context.
    Expand {
        /// Input buffer ending near the cursor.
        input: String,
        /// Evaluation context (target app, password flag, IME preedit flag, confirmation flag).
        #[serde(default)]
        context: ExpansionContext,
    },
}

/// Structured RPC response emitted by `ClipboardService`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClipboardRpcResponse {
    /// Capability probe snapshot.
    Probe(ClipboardBackendProbe),
    /// Health snapshot.
    Health(ClipboardHealth),
    /// Item recorded or deduplicated.
    Recorded(RecordOutcome),
    /// Capture skipped by privacy guard or pause state.
    Skipped {
        /// Blocking reason.
        reason: SkipReason,
    },
    /// Paginated history search result.
    History(HistorySearchResult),
    /// Single item payload.
    Item(ClipboardItem),
    /// Bounded RGBA thumbnail (base64), never the original image bytes.
    Thumbnail {
        /// Width in pixels.
        width: u32,
        /// Height in pixels.
        height: u32,
        /// Base64 RGBA bytes.
        rgba_b64: String,
    },
    /// Generic count acknowledgement (deleted/purged/cleared/exported).
    Count {
        /// Affected item count.
        count: usize,
        /// Human-readable message.
        message: String,
    },
    /// Generic acknowledgement.
    Ok {
        /// Human-readable status note.
        message: String,
    },
    /// Configured excluded apps.
    ExcludedApps {
        /// Normalized app exclusion list.
        apps: Vec<String>,
    },
    /// Snippet list.
    Snippets {
        /// Stored snippets.
        snippets: Vec<Snippet>,
    },
    /// Snippet expansion result.
    Expansion(ExpansionOutcome),
    /// Error response.
    Error {
        /// Stable error code.
        code: String,
        /// Redacted error detail.
        message: String,
    },
}

/// Thread-safe, single-writer clipboard & text-expansion service.
pub struct ClipboardService {
    store_path: PathBuf,
    policy: ClipboardPolicy,
    privacy: PrivacyGuard,
    backend: SelectedClipboardBackend,
    key_provider: Option<RwLock<KeyProvider>>,
    _writer_lock: StoreWriterLock,
    inner: Arc<RwLock<InnerState>>,
    transaction: Mutex<()>,
    expiry_wake: Arc<Notify>,
    expiry_persist_pending: AtomicBool,
    last_cleanup: AtomicU64,
}

impl ClipboardService {
    /// Opens or initializes a clipboard store under `state_dir`, acquiring an exclusive
    /// `flock(2)` writer lock and decrypting persisted state if encryption is enabled.
    pub fn open(state_dir: &Path, policy: ClipboardPolicy) -> Result<Self> {
        Self::open_with_backend(state_dir, policy, SelectedClipboardBackend::auto_detect())
    }

    /// Opens a long-lived service on a Tokio runtime and schedules sensitive expiry even without RPC.
    pub fn open_background(state_dir: &Path, policy: ClipboardPolicy) -> Result<Arc<Self>> {
        let service = Arc::new(Self::open(state_dir, policy)?);
        service.start_expiry_worker()?;
        Ok(service)
    }

    fn start_expiry_worker(self: &Arc<Self>) -> Result<()> {
        if self.policy.sensitive_ttl_secs == 0
            || (!self.policy.store_sensitive && self.next_sensitive_expiry_secs().is_none())
        {
            return Ok(());
        }

        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            ClipboardError::BackendUnavailable("sensitive expiry requires a Tokio runtime".into())
        })?;
        runtime.spawn(run_expiry_worker(
            Arc::downgrade(self),
            Arc::clone(&self.expiry_wake),
        ));
        Ok(())
    }

    /// Opens a store with an explicit backend (intended for deterministic tests).
    pub fn open_with_backend(
        state_dir: &Path,
        policy: ClipboardPolicy,
        backend: SelectedClipboardBackend,
    ) -> Result<Self> {
        ltk_core::paths::ensure_private_dir(state_dir)?;
        let lock_path = state_dir.join(LOCK_FILENAME);
        let writer_lock = StoreWriterLock::acquire(&lock_path)?;

        let store_path = if policy.encrypted_at_rest {
            state_dir.join(STORE_FILENAME)
        } else {
            state_dir.join(PLAINTEXT_STORE_FILENAME)
        };

        let key_provider = if policy.encrypted_at_rest {
            Some(RwLock::new(KeyProvider::load_or_create(
                &state_dir.join(KEY_FILENAME),
            )?))
        } else {
            None
        };

        let privacy = PrivacyGuard::new(policy.excluded_apps.clone(), policy.store_sensitive);
        let mut last_error: Option<String> = None;

        let loaded_bytes = if let Some(ref kp_lock) = key_provider {
            let kp = kp_lock
                .read()
                .map_err(|_| ClipboardError::LockPoisoned("key_provider".to_string()))?;
            match kp.load_encrypted(&store_path) {
                Ok(opt) => opt,
                Err(ClipboardError::PermissionDenied(msg)) => {
                    return Err(ClipboardError::PermissionDenied(msg));
                }
                Err(err @ ClipboardError::Io { .. }) => {
                    return Err(err);
                }
                Err(err) => {
                    let msg = format!("encrypted store load failed, quarantining: {err}");
                    tracing::warn!(error = %msg);
                    if store_path.exists() {
                        let q = quarantine_corrupt_file(&store_path)?;
                        last_error = Some(format!(
                            "{msg} (quarantined at {})",
                            q.file_name().and_then(|n| n.to_str()).unwrap_or("corrupt")
                        ));
                    } else {
                        last_error = Some(msg);
                    }
                    None
                }
            }
        } else {
            match load_plaintext_private(&store_path) {
                Ok(opt) => opt,
                Err(ClipboardError::PermissionDenied(msg)) => {
                    return Err(ClipboardError::PermissionDenied(msg));
                }
                Err(err @ ClipboardError::Io { .. }) => {
                    return Err(err);
                }
                Err(err) => {
                    let msg = format!("plaintext store load failed, quarantining: {err}");
                    tracing::warn!(error = %msg);
                    if store_path.exists() {
                        let q = quarantine_corrupt_file(&store_path)?;
                        last_error = Some(format!(
                            "{msg} (quarantined at {})",
                            q.file_name().and_then(|n| n.to_str()).unwrap_or("corrupt")
                        ));
                    } else {
                        last_error = Some(msg);
                    }
                    None
                }
            }
        };

        let state = match loaded_bytes {
            Some(raw) => match serde_json::from_slice::<PersistedState>(&raw) {
                Ok(ps) => ps,
                Err(err) => {
                    let msg = format!("corrupt store JSON, quarantining: {err}");
                    tracing::warn!(error = %msg);
                    if store_path.exists() {
                        let q = quarantine_corrupt_file(&store_path)?;
                        last_error = Some(format!(
                            "{msg} (quarantined at {})",
                            q.file_name().and_then(|n| n.to_str()).unwrap_or("corrupt")
                        ));
                    } else {
                        last_error = Some(msg);
                    }
                    PersistedState::default()
                }
            },
            None => PersistedState::default(),
        };

        privacy.set_paused(state.paused);
        privacy.set_private_mode(state.private_mode);
        for app in state.excluded_apps {
            privacy.exclude_app(&app);
        }

        let now = unix_now_secs();
        let mut history = ClipboardHistory::from_snapshot(state.history);
        let cleaned = history.enforce_limits(&policy, now);
        let svc = Self {
            store_path,
            policy,
            privacy,
            backend,
            key_provider,
            _writer_lock: writer_lock,
            inner: Arc::new(RwLock::new(InnerState {
                history,
                snippets: state.snippets,
                last_error,
            })),
            transaction: Mutex::new(()),
            expiry_wake: Arc::new(Notify::new()),
            expiry_persist_pending: AtomicBool::new(false),
            last_cleanup: AtomicU64::new(now),
        };
        if cleaned > 0 {
            svc.persist()?;
        }
        Ok(svc)
    }

    /// Serializes the current in-memory state into a zeroizing buffer.
    fn snapshot_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
        let ps = PersistedState {
            schema_version: 1,
            paused: self.privacy.is_paused(),
            private_mode: self.privacy.is_private_mode(),
            excluded_apps: self.privacy.excluded_apps(),
            history: guard
                .history
                .to_snapshot_filtered(self.policy.persist_favorites_only),
            snippets: guard.snippets.clone(),
        };
        Ok(Zeroizing::new(serde_json::to_vec(&ps)?))
    }

    /// Persists current state atomically using ChaCha20-Poly1305 (when enabled) and `0o600` mode.
    fn persist(&self) -> Result<()> {
        let payload = self.snapshot_bytes()?;
        let res = if let Some(ref kp_lock) = self.key_provider {
            let kp = kp_lock
                .read()
                .map_err(|_| ClipboardError::LockPoisoned("key_provider".to_string()))?;
            kp.save_encrypted(&self.store_path, &payload)
        } else {
            save_plaintext_private(&self.store_path, &payload)
        };

        if let Ok(mut guard) = self.inner.write() {
            match &res {
                Ok(()) => guard.last_error = None,
                Err(e) => guard.last_error = Some(e.to_string()),
            }
        }
        if res.is_ok() {
            self.expiry_persist_pending.store(false, Ordering::Relaxed);
            self.expiry_wake.notify_one();
        }
        res
    }

    /// Returns a live health and capability snapshot.
    pub fn health_snapshot(&self) -> ClipboardHealth {
        let probe = self.backend.probe();
        let (active_items, recycle_items, favorites, total_bytes, snippet_count, last_error) = self
            .inner
            .read()
            .map(|g| {
                let (a, r, f, b) = g.history.stats();
                (a, r, f, b, g.snippets.list().len(), g.last_error.clone())
            })
            .unwrap_or((0, 0, 0, 0, 0, Some("state lock poisoned".to_string())));

        let key_backend = self
            .key_provider
            .as_ref()
            .and_then(|kp| kp.read().ok().map(|k| k.backend_label().to_string()))
            .unwrap_or_else(|| "none".to_string());

        let warning = Some(match probe.warning.clone() {
            Some(mut warning) => {
                warning.push_str(
                    " Foreground app detection is unavailable without compositor permission; passive capture with unknown source is blocked while app exclusions are active. Explicit record operations remain available; with no exclusions, unknown-source capture still relies on MIME and credential checks.",
                );
                warning
            }
            None => "Foreground app detection is unavailable without compositor permission; passive capture with unknown source is blocked while app exclusions are active. Explicit record operations remain available; with no exclusions, unknown-source capture still relies on MIME and credential checks.".to_string(),
        });
        ClipboardHealth {
            backend: probe.backend_name.clone(),
            backend_kind: probe.backend_kind,
            can_monitor: probe.can_monitor && !self.privacy.has_configured_exclusions(),
            warning,
            paused: self.privacy.is_paused(),
            private_mode: self.privacy.is_private_mode(),
            foreground_app_detection: false,
            active_items,
            recycle_items,
            favorites,
            total_bytes,
            snippet_count,
            encrypted_at_rest: self.policy.encrypted_at_rest,
            key_backend,
            writer_lock_held: true,
            excluded_apps_count: self.privacy.excluded_apps().len(),
            preview_max_chars: self.policy.preview_max_chars,
            cleanup_interval_secs: self.policy.cleanup_interval_secs,
            persist_favorites_only: self.policy.persist_favorites_only,
            last_error,
        }
    }

    /// Runs periodic cleanup when the configured interval has elapsed.
    fn maybe_cleanup(&self) -> Result<()> {
        if self.policy.cleanup_interval_secs == 0 {
            return Ok(());
        }
        let now = unix_now_secs();
        let last = self.last_cleanup.load(Ordering::Relaxed);
        if now.saturating_sub(last) < self.policy.cleanup_interval_secs {
            return Ok(());
        }
        self.last_cleanup.store(now, Ordering::Relaxed);
        let evicted = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
            guard.history.enforce_limits(&self.policy, now)
        };
        if evicted > 0 {
            self.persist()?;
        }
        Ok(())
    }

    /// Runs an explicit cleanup immediately and returns the number of evicted items.
    fn cleanup_now(&self) -> Result<usize> {
        let now = unix_now_secs();
        self.last_cleanup.store(now, Ordering::Relaxed);
        let evicted = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
            guard.history.enforce_limits(&self.policy, now)
        };
        self.persist()?;
        Ok(evicted)
    }

    /// Immediately evicts expired sensitive items regardless of `cleanup_interval_secs`.
    fn expire_sensitive_now(&self) -> Result<()> {
        if self.policy.sensitive_ttl_secs == 0 {
            return Ok(());
        }
        let now = unix_now_secs();
        let evicted = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
            if guard.history.has_expired_sensitive(&self.policy, now) {
                guard.history.enforce_limits(&self.policy, now)
            } else {
                0
            }
        };
        if evicted > 0 {
            self.expiry_persist_pending.store(true, Ordering::Relaxed);
        }
        if self.expiry_persist_pending.load(Ordering::Relaxed) {
            self.persist()?;
        }
        Ok(())
    }

    /// Returns seconds until the next stored sensitive item expires (`Some(0)` if already
    /// expired), or `None` when no sensitive items exist or sensitive TTL is disabled.
    pub fn next_sensitive_expiry_secs(&self) -> Option<u64> {
        if self.expiry_persist_pending.load(Ordering::Relaxed) {
            return Some(0);
        }
        let guard = self.inner.read().ok()?;
        guard
            .history
            .next_sensitive_expiry_secs(&self.policy, unix_now_secs())
    }

    /// Executes an RPC request and returns a structured RPC response.
    pub fn handle_request(&self, req: ClipboardRpcRequest) -> ClipboardRpcResponse {
        let Ok(_transaction) = self.transaction.lock() else {
            let err = ClipboardError::LockPoisoned("clipboard transaction".into());
            return ClipboardRpcResponse::Error {
                code: error_code(&err).to_string(),
                message: err.to_string(),
            };
        };
        if let Err(err) = self.expire_sensitive_now() {
            if let Ok(mut guard) = self.inner.write() {
                guard.last_error = Some(err.to_string());
            }
        }
        if let Err(err) = self.maybe_cleanup() {
            if let Ok(mut guard) = self.inner.write() {
                guard.last_error = Some(err.to_string());
            }
        }
        match self.handle_request_inner(req) {
            Ok(resp) => resp,
            Err(err) => ClipboardRpcResponse::Error {
                code: error_code(&err).to_string(),
                message: err.to_string(),
            },
        }
    }

    fn handle_request_inner(&self, req: ClipboardRpcRequest) -> Result<ClipboardRpcResponse> {
        let history_mutation = matches!(
            &req,
            ClipboardRpcRequest::SetLabel { .. }
                | ClipboardRpcRequest::UpdateText { .. }
                | ClipboardRpcRequest::SetFavorite { .. }
                | ClipboardRpcRequest::Delete { .. }
                | ClipboardRpcRequest::Restore { .. }
                | ClipboardRpcRequest::Purge { .. }
                | ClipboardRpcRequest::EmptyRecycleBin
                | ClipboardRpcRequest::ClearAll { .. }
                | ClipboardRpcRequest::Import { .. }
        );
        if history_mutation && self.privacy.is_private_mode() {
            return Err(ClipboardError::PrivacyBlocked(
                "private mode hides clipboard history".to_string(),
            ));
        }
        match req {
            ClipboardRpcRequest::Probe => {
                Ok(ClipboardRpcResponse::Probe(self.backend.probe().clone()))
            }
            ClipboardRpcRequest::Health => Ok(ClipboardRpcResponse::Health(self.health_snapshot())),
            ClipboardRpcRequest::RecordText {
                text,
                mime,
                source_app,
                mime_hint,
            } => {
                let payload = ClipboardPayload::Text {
                    text,
                    mime: mime.unwrap_or_else(|| "text/plain;charset=utf-8".to_string()),
                };
                self.record_payload(payload, source_app, mime_hint)
            }
            ClipboardRpcRequest::RecordImage {
                mime,
                data_b64,
                width,
                height,
                source_app,
            } => {
                let mime_trimmed = mime.trim();
                if !mime_trimmed.starts_with("image/") || mime_trimmed.len() > 128 {
                    return Err(ClipboardError::InvalidInput(format!(
                        "invalid image MIME type: '{mime_trimmed}'"
                    )));
                }
                let max_b64_len = (self.policy.max_item_bytes / 3)
                    .saturating_mul(4)
                    .saturating_add(4);
                if data_b64.len() > max_b64_len {
                    return Err(ClipboardError::CapacityExceeded(format!(
                        "encoded image size {} exceeds policy limit",
                        data_b64.len()
                    )));
                }
                let decoded = BASE64.decode(data_b64.as_bytes()).map_err(|e| {
                    ClipboardError::InvalidInput(format!("invalid image base64: {e}"))
                })?;
                let byte_len = decoded.len();
                if byte_len.saturating_add(mime_trimmed.len()) > self.policy.max_item_bytes {
                    return Err(ClipboardError::CapacityExceeded(format!(
                        "decoded image size {byte_len} exceeds max_item_bytes {}",
                        self.policy.max_item_bytes
                    )));
                }
                let payload = ClipboardPayload::Image {
                    mime: mime_trimmed.to_string(),
                    width,
                    height,
                    data_b64,
                    byte_len,
                };
                self.record_payload(payload, source_app, None)
            }
            ClipboardRpcRequest::RecordFileRefs {
                uri_list,
                paths,
                source_app,
            } => {
                let (mut parsed_paths, uris) =
                    uri_list.as_deref().map(parse_uri_list).unwrap_or_default();
                for p in paths {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() && !parsed_paths.iter().any(|e| e == trimmed) {
                        parsed_paths.push(trimmed.to_string());
                    }
                }
                if parsed_paths.is_empty() && uris.is_empty() {
                    return Err(ClipboardError::InvalidInput(
                        "file_refs payload cannot be empty".to_string(),
                    ));
                }
                let payload = ClipboardPayload::FileRefs {
                    paths: parsed_paths,
                    uris,
                };
                self.record_payload(payload, source_app, None)
            }
            ClipboardRpcRequest::CaptureFromBackend { source_app } => {
                if let Some(reason) = self.privacy.backend_source_skip(source_app.as_deref()) {
                    return Ok(ClipboardRpcResponse::Skipped { reason });
                }
                // Fail closed when MIME target probing fails or overflows to prevent
                // capturing password-manager secrets without hint inspection.
                let mut types = self.backend.list_mime_types()?;
                if let Some(hint) = crate::backend::detect_password_hint_mime(&types) {
                    return Ok(ClipboardRpcResponse::Skipped {
                        reason: SkipReason::PasswordHint { hint },
                    });
                }
                let Some(target) = passive_mime_target(&types) else {
                    return Err(ClipboardError::BackendUnavailable(
                        "clipboard offers no supported MIME type".into(),
                    ));
                };
                let data =
                    Zeroizing::new(self.backend.read_mime(target, self.policy.max_item_bytes)?);
                let mut after = self.backend.list_mime_types()?;
                if let Some(hint) = crate::backend::detect_password_hint_mime(&after) {
                    return Ok(ClipboardRpcResponse::Skipped {
                        reason: SkipReason::PasswordHint { hint },
                    });
                }
                let target = target.to_string();
                types.sort_unstable();
                after.sort_unstable();
                if types != after {
                    return Err(ClipboardError::BackendUnavailable(
                        "clipboard targets changed during capture".into(),
                    ));
                }
                let payload = if target == "text/uri-list" {
                    let value = String::from_utf8_lossy(&data);
                    let (paths, uris) = parse_uri_list(&value);
                    if paths.is_empty() && uris.is_empty() {
                        return Err(ClipboardError::InvalidInput(
                            "clipboard URI list contains no file references".into(),
                        ));
                    }
                    ClipboardPayload::FileRefs { paths, uris }
                } else if target.starts_with("image/") {
                    ClipboardPayload::Image {
                        mime: target,
                        width: None,
                        height: None,
                        data_b64: BASE64.encode(data.as_slice()),
                        byte_len: data.len(),
                    }
                } else {
                    ClipboardPayload::Text {
                        text: String::from_utf8_lossy(&data).into_owned(),
                        mime: "text/plain;charset=utf-8".into(),
                    }
                };
                self.record_payload(payload, source_app, None)
            }
            ClipboardRpcRequest::CopyBack {
                id,
                allow_sensitive,
            } => {
                if self.privacy.is_private_mode() {
                    return Err(ClipboardError::PrivacyBlocked(
                        "private mode hides clipboard history".to_string(),
                    ));
                }
                enum CopyTarget {
                    Text(Zeroizing<String>),
                    Png(Zeroizing<Vec<u8>>),
                    FileRefs {
                        uris: Vec<String>,
                        fallback: Zeroizing<String>,
                    },
                }
                let target = {
                    let guard = self
                        .inner
                        .read()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    let item = guard
                        .history
                        .get(id)
                        .ok_or_else(|| ClipboardError::NotFound(format!("clipboard item {id}")))?;
                    if item.deleted_at.is_some() {
                        return Err(ClipboardError::NotFound(format!(
                            "clipboard item {id} is in the recycle bin; restore it before copying back"
                        )));
                    }
                    if item.is_sensitive && !allow_sensitive {
                        return Err(ClipboardError::PrivacyBlocked(format!(
                            "item {id} is marked sensitive; pass allow_sensitive=true to copy back"
                        )));
                    }
                    match &item.payload {
                        ClipboardPayload::Text { text, .. } => {
                            CopyTarget::Text(Zeroizing::new(text.clone()))
                        }
                        ClipboardPayload::FileRefs { paths, uris } => {
                            let fallback = if !uris.is_empty() {
                                uris.join("\n")
                            } else {
                                paths.join("\n")
                            };
                            CopyTarget::FileRefs {
                                uris: uris.clone(),
                                fallback: Zeroizing::new(fallback),
                            }
                        }
                        ClipboardPayload::Image { mime, data_b64, .. } => {
                            let (bytes, _) = validated_png(mime, data_b64)?;
                            CopyTarget::Png(bytes)
                        }
                    }
                };
                match target {
                    CopyTarget::Png(bytes) => {
                        self.backend.write_png(&bytes)?;
                        Ok(ClipboardRpcResponse::Ok {
                            message: "copied PNG to clipboard backend".into(),
                        })
                    }
                    CopyTarget::Text(text) => {
                        self.backend.write_text(&text)?;
                        Ok(ClipboardRpcResponse::Ok {
                            message: format!("copied item {id} back to clipboard"),
                        })
                    }
                    CopyTarget::FileRefs { uris, fallback } => {
                        if !uris.is_empty() {
                            match self.backend.write_uri_list(&uris) {
                                Ok(()) => {
                                    return Ok(ClipboardRpcResponse::Ok {
                                        message: format!("copied item {id} back as text/uri-list"),
                                    });
                                }
                                Err(err @ ClipboardError::BackendUnavailable(_)) => {
                                    self.backend.write_text(&fallback)?;
                                    return Ok(ClipboardRpcResponse::Ok {
                                        message: format!(
                                            "copied item {id} back as plain text fallback ({err})"
                                        ),
                                    });
                                }
                                Err(err) => return Err(err),
                            }
                        }
                        self.backend.write_text(&fallback)?;
                        Ok(ClipboardRpcResponse::Ok {
                            message: format!(
                                "copied item {id} back as plain text fallback (no file:// URIs)"
                            ),
                        })
                    }
                }
            }
            ClipboardRpcRequest::ImageThumbnail { id } => {
                if self.privacy.is_private_mode() {
                    return Err(ClipboardError::PrivacyBlocked(
                        "private mode hides clipboard history".into(),
                    ));
                }
                let guard = self
                    .inner
                    .read()
                    .map_err(|_| ClipboardError::LockPoisoned("inner".into()))?;
                let item = guard
                    .history
                    .get(id)
                    .ok_or_else(|| ClipboardError::NotFound("clipboard item".into()))?;
                if item.is_sensitive || item.deleted_at.is_some() {
                    return Err(ClipboardError::PrivacyBlocked(
                        "thumbnail not available for this item".into(),
                    ));
                }
                let ClipboardPayload::Image { mime, data_b64, .. } = &item.payload else {
                    return Err(ClipboardError::InvalidInput("not an image".into()));
                };
                let (_, decoded) = validated_png(mime, data_b64)?;
                let rgba = decoded.thumbnail(128, 128).to_rgba8();
                Ok(ClipboardRpcResponse::Thumbnail {
                    width: rgba.width(),
                    height: rgba.height(),
                    rgba_b64: BASE64.encode(rgba.as_raw()),
                })
            }
            ClipboardRpcRequest::Search { query } => {
                if self.privacy.is_private_mode() {
                    return Ok(ClipboardRpcResponse::History(HistorySearchResult {
                        items: Vec::new(),
                        total_matched: 0,
                        truncated: false,
                        offset: query.offset.min(crate::types::MAX_QUERY_OFFSET),
                        limit: query.limit.clamp(1, crate::types::MAX_QUERY_LIMIT),
                    }));
                }
                let guard = self
                    .inner
                    .read()
                    .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                Ok(ClipboardRpcResponse::History(
                    guard.history.search_checked(&query)?,
                ))
            }
            ClipboardRpcRequest::GetItem {
                id,
                include_sensitive,
            } => {
                if self.privacy.is_private_mode() {
                    return Err(ClipboardError::PrivacyBlocked(
                        "private mode hides clipboard history".to_string(),
                    ));
                }
                let guard = self
                    .inner
                    .read()
                    .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                let mut item = guard
                    .history
                    .get(id)
                    .cloned()
                    .ok_or_else(|| ClipboardError::NotFound(format!("clipboard item {id}")))?;
                if item.is_sensitive && !include_sensitive {
                    item.wipe();
                    item.preview = "[SENSITIVE REDACTED]".to_string();
                }
                Ok(ClipboardRpcResponse::Item(item))
            }
            ClipboardRpcRequest::SetFavorite { id, favorite } => {
                {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.history.set_favorite(id, favorite)?;
                }
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: format!("item {id} favorite={favorite}"),
                })
            }
            ClipboardRpcRequest::Delete { id } => {
                {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.history.soft_delete(id, unix_now_secs())?;
                }
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: format!("item {id} moved to recycle bin"),
                })
            }
            ClipboardRpcRequest::Restore { id } => {
                {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.history.restore(id, unix_now_secs())?;
                }
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: format!("item {id} restored"),
                })
            }
            ClipboardRpcRequest::Purge { id } => {
                {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.history.purge(id)?;
                }
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: format!("item {id} permanently wiped"),
                })
            }
            ClipboardRpcRequest::EmptyRecycleBin => {
                let count = {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.history.empty_recycle_bin()
                };
                self.persist()?;
                Ok(ClipboardRpcResponse::Count {
                    count,
                    message: format!("emptied {count} item(s) from recycle bin"),
                })
            }
            ClipboardRpcRequest::ClearAll {
                include_favorites,
                rotate_key,
            } => {
                let count = {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.history.clear_all(include_favorites)
                };
                if rotate_key {
                    if let Some(ref kp_lock) = self.key_provider {
                        let payload = self.snapshot_bytes()?;
                        let mut kp = kp_lock.write().map_err(|_| {
                            ClipboardError::LockPoisoned("key_provider".to_string())
                        })?;
                        let res = kp.rotate_and_save(&self.store_path, &payload);
                        if let Ok(mut guard) = self.inner.write() {
                            match &res {
                                Ok(()) => guard.last_error = None,
                                Err(e) => guard.last_error = Some(e.to_string()),
                            }
                        }
                        res?;
                    } else {
                        self.persist()?;
                    }
                } else {
                    self.persist()?;
                }
                Ok(ClipboardRpcResponse::Count {
                    count,
                    message: format!("cleared {count} item(s) (rotate_key={rotate_key})"),
                })
            }
            ClipboardRpcRequest::SetPrivateMode { enabled } => {
                self.privacy.set_private_mode(enabled);
                self.persist()?;
                notifications::notify_private_mode(&self.policy, enabled);
                Ok(ClipboardRpcResponse::Ok {
                    message: if enabled {
                        "private mode enabled; capture paused and history hidden".to_string()
                    } else {
                        "private mode disabled".to_string()
                    },
                })
            }
            ClipboardRpcRequest::SetLabel { id, label } => {
                {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.history.set_label(id, label)?;
                }
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: format!("item {id} label updated"),
                })
            }
            ClipboardRpcRequest::UpdateText { id, text } => {
                {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard
                        .history
                        .update_text(id, text, &self.policy, unix_now_secs())?;
                }
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: format!("item {id} text updated"),
                })
            }
            ClipboardRpcRequest::Import {
                input_path,
                include_sensitive,
            } => self.import_from_path(&input_path, include_sensitive),
            ClipboardRpcRequest::Cleanup => {
                let evicted = self.cleanup_now()?;
                Ok(ClipboardRpcResponse::Count {
                    count: evicted,
                    message: format!("cleanup removed {evicted} item(s)"),
                })
            }
            ClipboardRpcRequest::Pause => {
                self.privacy.set_paused(true);
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: "clipboard recording and expansion paused".to_string(),
                })
            }
            ClipboardRpcRequest::Resume => {
                self.privacy.set_paused(false);
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: "clipboard recording and expansion resumed".to_string(),
                })
            }
            ClipboardRpcRequest::ExcludeApp { app_id } => {
                if app_id.trim().is_empty() {
                    return Err(ClipboardError::InvalidInput(
                        "app_id cannot be empty".to_string(),
                    ));
                }
                self.privacy.exclude_app(&app_id);
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: format!("excluded app '{app_id}'"),
                })
            }
            ClipboardRpcRequest::RevokeApp { app_id } => {
                if app_id.trim().is_empty() {
                    return Err(ClipboardError::InvalidInput(
                        "app_id cannot be empty".to_string(),
                    ));
                }
                self.privacy.exclude_app(&app_id);
                let count = {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.history.purge_by_app(&app_id)
                };
                self.persist()?;
                Ok(ClipboardRpcResponse::Count {
                    count,
                    message: format!("revoked '{app_id}' and purged {count} item(s)"),
                })
            }
            ClipboardRpcRequest::ListExcludedApps => Ok(ClipboardRpcResponse::ExcludedApps {
                apps: self.privacy.excluded_apps(),
            }),
            ClipboardRpcRequest::Export {
                output_path,
                include_sensitive,
                include_deleted,
            } => {
                if self.privacy.is_private_mode() {
                    return Err(ClipboardError::PrivacyBlocked(
                        "private mode hides clipboard history".to_string(),
                    ));
                }
                // `expire_sensitive_now()` has already purged expired sensitive entries
                // from memory (and persisted the purge) at the start of `handle_request`,
                // so expired sensitive items can never leak into exported JSON even when
                // `include_sensitive` is true.
                let (items, snippets) = {
                    let guard = self
                        .inner
                        .read()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    (
                        guard
                            .history
                            .export_items(include_sensitive, include_deleted),
                        guard.snippets.list().to_vec(),
                    )
                };
                let count = items.len();
                let doc = serde_json::json!({
                    "schema_version": 1,
                    "exported_at": unix_now_secs(),
                    "include_sensitive": include_sensitive,
                    "items": items,
                    "snippets": snippets,
                });
                let mut bytes = serde_json::to_vec_pretty(&doc)?;
                write_atomic_private_file(&output_path, &bytes)?;
                bytes.zeroize();
                Ok(ClipboardRpcResponse::Count {
                    count,
                    message: format!("exported {count} item(s) to {}", output_path.display()),
                })
            }
            ClipboardRpcRequest::UpsertSnippet { snippet } => {
                let id = snippet.id.clone();
                {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.snippets.upsert(snippet, &self.policy)?;
                }
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: format!("saved snippet '{id}'"),
                })
            }
            ClipboardRpcRequest::RemoveSnippet { id } => {
                {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.snippets.remove(&id)?;
                }
                self.persist()?;
                Ok(ClipboardRpcResponse::Ok {
                    message: format!("removed snippet '{id}'"),
                })
            }
            ClipboardRpcRequest::ListSnippets => {
                let guard = self
                    .inner
                    .read()
                    .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                Ok(ClipboardRpcResponse::Snippets {
                    snippets: guard.snippets.list().to_vec(),
                })
            }
            ClipboardRpcRequest::ClearSnippets => {
                let count = {
                    let mut guard = self
                        .inner
                        .write()
                        .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                    guard.snippets.clear()
                };
                self.persist()?;
                Ok(ClipboardRpcResponse::Count {
                    count,
                    message: format!("cleared {count} snippet(s)"),
                })
            }
            ClipboardRpcRequest::Expand { input, context } => {
                let guard = self
                    .inner
                    .read()
                    .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
                let safe_clip = guard.history.latest_safe_text();
                let outcome = guard
                    .snippets
                    .expand(&input, &context, &self.privacy, safe_clip);
                Ok(ClipboardRpcResponse::Expansion(outcome))
            }
        }
    }

    fn import_from_path(
        &self,
        input_path: &Path,
        include_sensitive: bool,
    ) -> Result<ClipboardRpcResponse> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(input_path)
            .map_err(|_| {
                ClipboardError::InvalidInput(format!(
                    "cannot open import file {} (regular non-symlink file required)",
                    input_path.display()
                ))
            })?;
        let meta = file.metadata().map_err(|source| ClipboardError::Io {
            path: input_path.to_path_buf(),
            source,
        })?;
        if !meta.is_file() {
            return Err(ClipboardError::InvalidInput(
                "import path must be a regular file".to_string(),
            ));
        }
        let limit = self
            .policy
            .max_total_bytes
            .saturating_mul(2)
            .saturating_add(8 * 1024 * 1024)
            .clamp(1024 * 1024, 512 * 1024 * 1024) as u64;
        if meta.len() > limit {
            return Err(ClipboardError::CapacityExceeded(format!(
                "import file {} bytes exceeds limit {}",
                meta.len(),
                limit
            )));
        }
        let mut bytes = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| ClipboardError::Io {
                path: input_path.to_path_buf(),
                source,
            })?;
        if bytes.len() as u64 > limit {
            return Err(ClipboardError::CapacityExceeded(
                "import file grew beyond size limit".to_string(),
            ));
        }
        let doc: ImportDocument = serde_json::from_slice(&bytes)
            .map_err(|err| ClipboardError::InvalidInput(format!("invalid import JSON: {err}")))?;
        if doc.schema_version != 1 {
            return Err(ClipboardError::InvalidInput(format!(
                "unsupported import schema_version {}",
                doc.schema_version
            )));
        }
        if doc.items.len() > 50_000 || doc.snippets.len() > self.policy.max_snippets {
            return Err(ClipboardError::CapacityExceeded(
                "import contains too many items or snippets".to_string(),
            ));
        }
        let (old_history, old_snippets, imported) = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
            let old_history = guard.history.clone();
            let old_snippets = guard.snippets.clone();
            let mut staged_history = guard.history.clone();
            let imported = staged_history.import_items(
                doc.items,
                &self.policy,
                include_sensitive,
                unix_now_secs(),
            )?;
            let mut staged_snippets = guard.snippets.clone();
            for snippet in doc.snippets {
                staged_snippets.upsert(snippet, &self.policy)?;
            }
            guard.history = staged_history;
            guard.snippets = staged_snippets;
            (old_history, old_snippets, imported)
        };
        if let Err(err) = self.persist() {
            if let Ok(mut guard) = self.inner.write() {
                guard.history = old_history;
                guard.snippets = old_snippets;
            }
            return Err(err);
        }
        Ok(ClipboardRpcResponse::Count {
            count: imported,
            message: format!("imported {imported} item(s) from {}", input_path.display()),
        })
    }

    fn record_payload(
        &self,
        payload: ClipboardPayload,
        source_app: Option<String>,
        mime_hint: Option<String>,
    ) -> Result<ClipboardRpcResponse> {
        let (skip, is_sensitive) =
            self.privacy
                .evaluate_capture(source_app.as_deref(), mime_hint.as_deref(), &payload);
        if let Some(reason) = skip {
            return Ok(ClipboardRpcResponse::Skipped { reason });
        }
        let (outcome, preview) = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| ClipboardError::LockPoisoned("inner".to_string()))?;
            let outcome =
                guard
                    .history
                    .record_now(payload, source_app, is_sensitive, &self.policy)?;
            let preview = guard
                .history
                .get(outcome.item_id)
                .map(|item| item.preview.clone())
                .unwrap_or_default();
            (outcome, preview)
        };
        self.persist()?;
        notifications::notify_capture(
            &self.policy,
            &preview,
            self.privacy.is_private_mode() || self.privacy.is_paused(),
        );
        Ok(ClipboardRpcResponse::Recorded(outcome))
    }
}

fn passive_mime_target(types: &[String]) -> Option<&str> {
    [
        "text/uri-list",
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
        "text/plain;charset=utf-8",
        "UTF8_STRING",
        "text/plain",
    ]
    .iter()
    .find_map(|preferred| {
        types
            .iter()
            .find(|target| target.eq_ignore_ascii_case(preferred))
    })
    .map(String::as_str)
}

impl Drop for ClipboardService {
    fn drop(&mut self) {
        self.expiry_wake.notify_one();
    }
}

async fn run_expiry_worker(service: Weak<ClipboardService>, wake: Arc<Notify>) {
    // Recheck wall time while an expiry is pending, including after clock adjustments.
    // With no sensitive entries or outstanding write, there are no timed wakeups.
    const RECHECK: Duration = Duration::from_secs(60);
    loop {
        let next = match service.upgrade() {
            Some(service) => service.next_sensitive_expiry_secs(),
            None => return,
        };
        let delay = match next {
            Some(0) => {
                let service = service.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let Some(service) = service.upgrade() else {
                        return Ok(());
                    };
                    let _transaction = service.transaction.lock().map_err(|_| {
                        ClipboardError::LockPoisoned("clipboard transaction".into())
                    })?;
                    service.expire_sensitive_now()
                })
                .await;
                if matches!(result, Ok(Ok(()))) {
                    continue;
                }
                tracing::warn!("sensitive clipboard expiry could not be persisted");
                RECHECK
            }
            Some(seconds) => Duration::from_secs(seconds).min(RECHECK),
            None => {
                wake.notified().await;
                continue;
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = wake.notified() => {}
        }
    }
}

fn error_code(err: &ClipboardError) -> &'static str {
    match err {
        ClipboardError::Io { .. } => "io_error",
        ClipboardError::Codec(_) => "codec_error",
        ClipboardError::LockConflict(_) => "lock_conflict",
        ClipboardError::BackendUnavailable(_) => "backend_unavailable",
        ClipboardError::PermissionDenied(_) => "permission_denied",
        ClipboardError::PrivacyBlocked(_) => "privacy_blocked",
        ClipboardError::Paused => "paused",
        ClipboardError::NotFound(_) => "not_found",
        ClipboardError::CapacityExceeded(_) => "capacity_exceeded",
        ClipboardError::InvalidInput(_) => "invalid_input",
        ClipboardError::Regex(_) => "invalid_regex",
        ClipboardError::Crypto(_) => "crypto_error",
        ClipboardError::Core(_) => "core_error",
        ClipboardError::Ipc(_) => "ipc_error",
        ClipboardError::LockPoisoned(_) => "lock_poisoned",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn bounded_png_decoder_checks_dimensions_signature_and_pixels(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let pixels = vec![
            255u8, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255,
        ];
        let img = image::RgbaImage::from_raw(2, 2, pixels.clone()).ok_or("invalid fixture")?;
        let mut raw = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img).write_to(&mut raw, image::ImageFormat::Png)?;
        let encoded = super::BASE64.encode(raw.get_ref());
        let (_, decoded) = super::validated_png("image/png", &encoded)?;
        assert_eq!(decoded.to_rgba8().into_raw(), pixels);
        assert!(super::validated_png("image/jpeg", &encoded).is_err());
        assert!(super::validated_png("image/png", "!!!").is_err());
        let oversized = image::RgbaImage::new(2049, 1);
        let mut raw = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(oversized).write_to(&mut raw, image::ImageFormat::Png)?;
        assert!(super::validated_png("image/png", &super::BASE64.encode(raw.get_ref())).is_err());
        Ok(())
    }

    use super::*;
    use crate::types::BackendKind;
    use ltk_platform::SessionKind;

    fn manual_backend() -> SelectedClipboardBackend {
        SelectedClipboardBackend::from_probe(ClipboardBackendProbe {
            backend_kind: BackendKind::ManualOnly,
            backend_name: "manual-only".to_string(),
            session_kind: SessionKind::Unknown,
            desktop: None,
            has_wlr_data_control: false,
            has_ext_data_control: false,
            has_wl_clipboard_tools: false,
            has_xclip: false,
            has_xsel: false,
            has_portal_clipboard: false,
            can_monitor: false,
            can_direct_io: false,
            warning: None,
        })
    }

    #[test]
    fn unknown_passive_source_with_exclusions_is_blocked_before_backend_io() {
        let Ok(tmp) = tempfile::tempdir() else {
            panic!("failed to create temporary fixture");
        };
        let policy = ClipboardPolicy {
            excluded_apps: vec!["custom-vault".into()],
            encrypted_at_rest: false,
            cleanup_interval_secs: 0,
            ..ClipboardPolicy::default()
        };
        let Ok(svc) = ClipboardService::open_with_backend(tmp.path(), policy, manual_backend())
        else {
            panic!("failed to open manual backend service");
        };
        // Manual backend always fails when asked for MIME targets. A structured skip
        // therefore proves that neither target probing nor payload read was reached.
        for source_app in [None, Some(String::new()), Some("  ".into())] {
            let response =
                svc.handle_request(ClipboardRpcRequest::CaptureFromBackend { source_app });
            assert!(matches!(
                response,
                ClipboardRpcResponse::Skipped {
                    reason: SkipReason::UnknownSourceWithExclusions
                }
            ));
        }
        assert!(matches!(
            svc.handle_request(ClipboardRpcRequest::CaptureFromBackend {
                source_app: Some("custom-vault".into())
            }),
            ClipboardRpcResponse::Skipped {
                reason: SkipReason::ExcludedApp { .. }
            }
        ));
        assert_eq!(svc.health_snapshot().active_items, 0);
        assert!(matches!(
            svc.handle_request(ClipboardRpcRequest::CaptureFromBackend {
                source_app: Some("ordinary-editor".into())
            }),
            ClipboardRpcResponse::Error { .. }
        ));
        assert!(matches!(
            svc.handle_request(ClipboardRpcRequest::RecordText {
                text: "synthetic explicit record".into(),
                mime: None,
                source_app: None,
                mime_hint: None
            }),
            ClipboardRpcResponse::Recorded(_)
        ));
        assert_eq!(svc.health_snapshot().active_items, 1);

        let Ok(empty) = tempfile::tempdir() else {
            panic!("failed to create empty exclusion fixture");
        };
        let policy = ClipboardPolicy {
            excluded_apps: vec![],
            encrypted_at_rest: false,
            cleanup_interval_secs: 0,
            ..ClipboardPolicy::default()
        };
        let Ok(svc) = ClipboardService::open_with_backend(empty.path(), policy, manual_backend())
        else {
            panic!("failed to open manual backend service");
        };
        assert!(matches!(
            svc.handle_request(ClipboardRpcRequest::CaptureFromBackend { source_app: None }),
            ClipboardRpcResponse::Error { .. }
        ));
    }

    #[test]
    fn export_omits_expired_sensitive_items() {
        let Ok(tmp) = tempfile::tempdir() else {
            panic!("failed to create tempdir");
        };
        let policy = ClipboardPolicy {
            store_sensitive: true,
            sensitive_ttl_secs: 300,
            encrypted_at_rest: false,
            cleanup_interval_secs: 0,
            ..ClipboardPolicy::default()
        };
        let Ok(svc) =
            ClipboardService::open_with_backend(tmp.path(), policy.clone(), manual_backend())
        else {
            panic!("failed to open ClipboardService");
        };

        let now = unix_now_secs();
        {
            let Ok(mut guard) = svc.inner.write() else {
                panic!("inner lock poisoned");
            };
            // Insert the fresh non-sensitive item first, then the already-expired sensitive
            // item so `record()`'s internal `enforce_limits` runs at `now - 400` and keeps
            // both items in memory until `handle_request(Export)` triggers `expire_sensitive_now()`.
            assert!(guard
                .history
                .record(
                    ClipboardPayload::Text {
                        text: "safe exported text".to_string(),
                        mime: "text/plain".to_string(),
                    },
                    None,
                    false,
                    &policy,
                    now,
                )
                .is_ok());
            assert!(guard
                .history
                .record(
                    ClipboardPayload::Text {
                        text: "password=expired_secret_token_9999".to_string(),
                        mime: "text/plain".to_string(),
                    },
                    None,
                    true,
                    &policy,
                    now.saturating_sub(400),
                )
                .is_ok());
        }

        assert_eq!(svc.next_sensitive_expiry_secs(), Some(0));

        let export_path = tmp.path().join("export.json");
        let resp = svc.handle_request(ClipboardRpcRequest::Export {
            output_path: export_path.clone(),
            include_sensitive: true,
            include_deleted: true,
        });
        assert!(matches!(resp, ClipboardRpcResponse::Count { count: 1, .. }));
        assert_eq!(svc.next_sensitive_expiry_secs(), None);

        let Ok(raw) = std::fs::read_to_string(&export_path) else {
            panic!("failed to read exported JSON");
        };
        assert!(raw.contains("safe exported text"));
        assert!(!raw.contains("expired_secret_token_9999"));
    }
}
