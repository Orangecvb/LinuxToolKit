//! Core data types, policies, requests, and health snapshots for `ltk-clipboard`.

use ltk_core::{redact_text, ClipboardConfig, PrivacyConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Default maximum active clipboard items.
pub const DEFAULT_MAX_ITEMS: usize = 500;
/// Default maximum single-item payload size (4 MiB).
pub const DEFAULT_MAX_ITEM_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum total payload bytes across active + recycle items (32 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// Default retention for non-favorite active items (30 days).
pub const DEFAULT_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;
/// Default retention for recycle-bin items (7 days).
pub const DEFAULT_RECYCLE_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;
/// Default auto-expiry TTL for sensitive items (5 minutes).
pub const DEFAULT_SENSITIVE_TTL_SECS: u64 = 300;
/// Default maximum snippet count.
pub const DEFAULT_MAX_SNIPPETS: usize = 500;
/// Default maximum snippet template length (64 KiB).
pub const DEFAULT_MAX_SNIPPET_BYTES: usize = 64 * 1024;
/// Maximum search/list limit accepted from callers.
pub const MAX_QUERY_LIMIT: usize = 200;
/// Maximum search/list offset accepted from callers.
pub const MAX_QUERY_OFFSET: usize = 10_000;
/// Default maximum text preview length in chars.
pub const DEFAULT_PREVIEW_MAX_CHARS: usize = 120;
/// Default periodic cleanup interval in seconds (one hour).
pub const DEFAULT_CLEANUP_INTERVAL_SECS: u64 = 60 * 60;
/// Default shortcut hint for toggling the history panel.
pub const DEFAULT_SHORTCUT_TOGGLE: &str = "<Super>v";
/// Default shortcut hint for previous history item.
pub const DEFAULT_SHORTCUT_PREVIOUS: &str = "<Ctrl>Page_Up";
/// Default shortcut hint for next history item.
pub const DEFAULT_SHORTCUT_NEXT: &str = "<Ctrl>Page_Down";
/// Default shortcut hint for private mode.
pub const DEFAULT_SHORTCUT_PRIVATE: &str = "<Super>p";

/// Kind of clipboard content stored in history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardKind {
    /// Plain or rich UTF-8 text.
    Text,
    /// Image bytes stored base64-encoded (bounded by `max_item_bytes`).
    Image,
    /// One or more file paths / `file://` URI references.
    FileRefs,
}

/// Concrete clipboard item payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClipboardPayload {
    /// UTF-8 text payload.
    Text {
        /// Text content.
        text: String,
        /// MIME type (e.g. `text/plain;charset=utf-8`).
        #[serde(default = "default_text_mime")]
        mime: String,
    },
    /// Bounded image payload.
    Image {
        /// MIME type (e.g. `image/png`).
        mime: String,
        /// Optional pixel width.
        #[serde(default)]
        width: Option<u32>,
        /// Optional pixel height.
        #[serde(default)]
        height: Option<u32>,
        /// Base64-encoded raw image bytes.
        data_b64: String,
        /// Decoded byte length.
        byte_len: usize,
    },
    /// Local file reference list (`text/uri-list`).
    FileRefs {
        /// Normalized file paths when representable as local paths.
        paths: Vec<String>,
        /// Original `file://` URIs.
        uris: Vec<String>,
    },
}

fn default_text_mime() -> String {
    "text/plain;charset=utf-8".to_string()
}

impl ClipboardPayload {
    /// Returns the high-level item kind.
    pub fn kind(&self) -> ClipboardKind {
        match self {
            Self::Text { .. } => ClipboardKind::Text,
            Self::Image { .. } => ClipboardKind::Image,
            Self::FileRefs { .. } => ClipboardKind::FileRefs,
        }
    }

    /// Returns the canonical byte footprint counted against capacity budgets.
    pub fn byte_size(&self) -> usize {
        match self {
            Self::Text { text, mime } => text.len().saturating_add(mime.len()),
            Self::Image { mime, byte_len, .. } => mime.len().saturating_add(*byte_len),
            Self::FileRefs { paths, uris } => paths
                .iter()
                .chain(uris.iter())
                .map(|s| s.len())
                .fold(0usize, usize::saturating_add),
        }
    }

    /// Computes a deterministic SHA-256 hex digest for exact deduplication.
    pub fn content_digest(&self) -> String {
        let mut hasher = Sha256::new();
        match self {
            Self::Text { text, mime } => {
                hasher.update(b"text\0");
                hasher.update(mime.as_bytes());
                hasher.update(b"\0");
                hasher.update(text.as_bytes());
            }
            Self::Image { mime, data_b64, .. } => {
                hasher.update(b"image\0");
                hasher.update(mime.as_bytes());
                hasher.update(b"\0");
                hasher.update(data_b64.as_bytes());
            }
            Self::FileRefs { paths, uris } => {
                hasher.update(b"filerefs\0");
                for p in paths {
                    hasher.update(p.as_bytes());
                    hasher.update(b"\0");
                }
                hasher.update(b"\x01");
                for u in uris {
                    hasher.update(u.as_bytes());
                    hasher.update(b"\0");
                }
            }
        }
        hex_encode(&hasher.finalize())
    }

    /// Generates a redacted, single-line preview safe for display and diagnostic output.
    pub fn safe_preview(&self, is_sensitive: bool) -> String {
        self.safe_preview_with_limit(is_sensitive, DEFAULT_PREVIEW_MAX_CHARS)
    }

    /// Generates a redacted preview bounded to `max_chars` Unicode scalar values.
    pub fn safe_preview_with_limit(&self, is_sensitive: bool, max_chars: usize) -> String {
        if is_sensitive {
            return "[SENSITIVE REDACTED]".to_string();
        }
        let max_chars = max_chars.max(16);
        match self {
            Self::Text { text, .. } => {
                let single = text.replace(['\r', '\n', '\t'], " ");
                let redacted = redact_text(&single);
                truncate_chars(&redacted, max_chars)
            }
            Self::Image {
                mime,
                width,
                height,
                byte_len,
                ..
            } => match (width, height) {
                (Some(w), Some(h)) => format!("[image {mime} {w}x{h} {byte_len}B]"),
                _ => format!("[image {mime} {byte_len}B]"),
            },
            Self::FileRefs { paths, uris } => {
                let count = if !paths.is_empty() {
                    paths.len()
                } else {
                    uris.len()
                };
                let first = paths
                    .first()
                    .or_else(|| uris.first())
                    .map(String::as_str)
                    .unwrap_or("");
                if count <= 1 {
                    truncate_chars(&format!("[file] {first}"), max_chars)
                } else {
                    truncate_chars(&format!("[{count} files] {first}"), max_chars)
                }
            }
        }
    }

    /// Zeroizes sensitive heap buffers held inside this payload.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Text { text, mime } => {
                text.zeroize();
                mime.zeroize();
            }
            Self::Image {
                mime,
                data_b64,
                byte_len,
                ..
            } => {
                mime.zeroize();
                data_b64.zeroize();
                *byte_len = 0;
            }
            Self::FileRefs { paths, uris } => {
                for p in paths.iter_mut() {
                    p.zeroize();
                }
                for u in uris.iter_mut() {
                    u.zeroize();
                }
                paths.clear();
                uris.clear();
            }
        }
    }
}

/// Stored clipboard history entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardItem {
    /// Monotonically increasing item identifier.
    pub id: u64,
    /// SHA-256 deduplication digest.
    pub digest: String,
    /// Item kind.
    pub kind: ClipboardKind,
    /// Stored content payload.
    pub payload: ClipboardPayload,
    /// Source application ID / desktop class if supplied.
    #[serde(default)]
    pub source_app: Option<String>,
    /// Creation timestamp (Unix seconds).
    pub created_at: u64,
    /// Last copied/updated timestamp (Unix seconds).
    pub updated_at: u64,
    /// Number of times this item was copied or re-copied.
    pub use_count: u64,
    /// Whether this item is pinned/favorited (protected from auto-eviction).
    #[serde(default)]
    pub favorite: bool,
    /// Recycle-bin deletion timestamp (`Some` means item is in recycle bin).
    #[serde(default)]
    pub deleted_at: Option<u64>,
    /// Whether the content matched sensitive-data heuristics at capture time.
    #[serde(default)]
    pub is_sensitive: bool,
    /// Optional user-defined label (max 128 chars).
    #[serde(default)]
    pub label: Option<String>,
    /// Redacted preview summary.
    pub preview: String,
}

impl ClipboardItem {
    /// Returns the total accounted byte size of this item.
    pub fn byte_size(&self) -> usize {
        self.payload.byte_size()
    }

    /// Wipes sensitive payload buffers, preview, and digest before removal.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize;
        self.payload.wipe();
        self.preview.zeroize();
        self.digest.zeroize();
    }
}

/// Summary view returned in listings and searches (omits large image bytes by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardItemSummary {
    /// Item ID.
    pub id: u64,
    /// Item kind.
    pub kind: ClipboardKind,
    /// Source app ID if known.
    pub source_app: Option<String>,
    /// Creation Unix timestamp.
    pub created_at: u64,
    /// Last updated Unix timestamp.
    pub updated_at: u64,
    /// Reuse count.
    pub use_count: u64,
    /// Favorite flag.
    pub favorite: bool,
    /// Whether the item is currently in the recycle bin.
    pub deleted_at: Option<u64>,
    /// Sensitive marker.
    pub is_sensitive: bool,
    /// Byte size.
    pub byte_len: usize,
    /// User-defined label.
    #[serde(default)]
    pub label: Option<String>,
    /// Redacted preview text.
    pub preview: String,
}

impl From<&ClipboardItem> for ClipboardItemSummary {
    fn from(item: &ClipboardItem) -> Self {
        Self {
            id: item.id,
            kind: item.kind,
            source_app: item.source_app.clone(),
            created_at: item.created_at,
            updated_at: item.updated_at,
            use_count: item.use_count,
            favorite: item.favorite,
            deleted_at: item.deleted_at,
            is_sensitive: item.is_sensitive,
            byte_len: item.byte_size(),
            label: item.label.clone(),
            preview: item.preview.clone(),
        }
    }
}

/// Policy controlling capacity, retention, privacy, and encryption for `ltk-clipboard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardPolicy {
    /// Maximum active (non-deleted) items kept before oldest non-favorites are evicted.
    pub max_items: usize,
    /// Maximum single-item byte size.
    pub max_item_bytes: usize,
    /// Maximum total bytes across active and recycle-bin items.
    pub max_total_bytes: usize,
    /// Retention window for non-favorite active items in seconds.
    pub retention_secs: u64,
    /// Retention window for recycle-bin items in seconds.
    pub recycle_retention_secs: u64,
    /// Auto-expiry TTL for sensitive items in seconds (`0` disables TTL expiry).
    #[serde(default = "default_sensitive_ttl_secs")]
    pub sensitive_ttl_secs: u64,
    /// Maximum number of stored text-expansion snippets.
    pub max_snippets: usize,
    /// Maximum single snippet template byte length.
    pub max_snippet_bytes: usize,
    /// Application identifiers excluded from capture and expansion.
    pub excluded_apps: Vec<String>,
    /// Whether content flagged as sensitive (API keys, password hints, private keys) is stored.
    pub store_sensitive: bool,
    /// Whether persisted store files are AEAD-encrypted at rest (ChaCha20-Poly1305).
    pub encrypted_at_rest: bool,
    /// Maximum characters kept in stored previews.
    pub preview_max_chars: usize,
    /// Periodic cleanup interval in seconds (`0` disables periodic cleanup; startup cleanup still runs).
    pub cleanup_interval_secs: u64,
    /// Persist only favorited items while keeping non-favorites in memory for the current session.
    pub persist_favorites_only: bool,
    /// Whether capture notifications are enabled.
    pub notifications_enabled: bool,
    /// Whether notification bodies may include the item preview.
    pub notification_preview: bool,
    /// Configured shortcut hint for toggling the history panel.
    pub shortcut_toggle: String,
    /// Configured shortcut hint for previous history item.
    pub shortcut_previous: String,
    /// Configured shortcut hint for next history item.
    pub shortcut_next: String,
    /// Configured shortcut hint for private mode.
    pub shortcut_private: String,
}

impl Default for ClipboardPolicy {
    fn default() -> Self {
        let privacy = PrivacyConfig::default();
        Self {
            max_items: DEFAULT_MAX_ITEMS,
            max_item_bytes: DEFAULT_MAX_ITEM_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            retention_secs: DEFAULT_RETENTION_SECS,
            recycle_retention_secs: DEFAULT_RECYCLE_RETENTION_SECS,
            sensitive_ttl_secs: DEFAULT_SENSITIVE_TTL_SECS,
            max_snippets: DEFAULT_MAX_SNIPPETS,
            max_snippet_bytes: DEFAULT_MAX_SNIPPET_BYTES,
            excluded_apps: privacy.excluded_apps,
            store_sensitive: false,
            encrypted_at_rest: true,
            preview_max_chars: DEFAULT_PREVIEW_MAX_CHARS,
            cleanup_interval_secs: DEFAULT_CLEANUP_INTERVAL_SECS,
            persist_favorites_only: false,
            notifications_enabled: false,
            notification_preview: false,
            shortcut_toggle: DEFAULT_SHORTCUT_TOGGLE.to_string(),
            shortcut_previous: DEFAULT_SHORTCUT_PREVIOUS.to_string(),
            shortcut_next: DEFAULT_SHORTCUT_NEXT.to_string(),
            shortcut_private: DEFAULT_SHORTCUT_PRIVATE.to_string(),
        }
    }
}

impl ClipboardPolicy {
    /// Builds a policy from `ltk-core` config sections with safe clamping.
    pub fn from_config(cfg: &ClipboardConfig, privacy: &PrivacyConfig) -> Self {
        let mut excluded = privacy.excluded_apps.clone();
        for app in &cfg.extra_excluded_apps {
            if !excluded.iter().any(|e| e.eq_ignore_ascii_case(app)) {
                excluded.push(app.clone());
            }
        }
        let max_item_bytes = cfg.max_item_bytes.clamp(1024, 32 * 1024 * 1024);
        let max_total_bytes = cfg
            .max_total_bytes
            .clamp(4096, 256 * 1024 * 1024)
            .max(max_item_bytes);
        Self {
            max_items: cfg.max_items.clamp(1, 50_000),
            max_item_bytes,
            max_total_bytes,
            retention_secs: cfg.retention_days.clamp(1, 3650).saturating_mul(86_400),
            recycle_retention_secs: cfg
                .recycle_retention_days
                .clamp(1, 365)
                .saturating_mul(86_400),
            sensitive_ttl_secs: DEFAULT_SENSITIVE_TTL_SECS,
            max_snippets: DEFAULT_MAX_SNIPPETS,
            max_snippet_bytes: DEFAULT_MAX_SNIPPET_BYTES,
            excluded_apps: excluded,
            store_sensitive: cfg.store_sensitive,
            encrypted_at_rest: cfg.encrypted_at_rest,
            preview_max_chars: cfg.preview_max_chars.clamp(16, 1000),
            cleanup_interval_secs: cfg
                .cleanup_interval_minutes
                .min(7 * 24 * 60)
                .saturating_mul(60),
            persist_favorites_only: cfg.persist_favorites_only,
            notifications_enabled: cfg.notifications_enabled,
            notification_preview: cfg.notification_preview,
            shortcut_toggle: clean_shortcut(&cfg.shortcut_toggle, DEFAULT_SHORTCUT_TOGGLE),
            shortcut_previous: clean_shortcut(&cfg.shortcut_previous, DEFAULT_SHORTCUT_PREVIOUS),
            shortcut_next: clean_shortcut(&cfg.shortcut_next, DEFAULT_SHORTCUT_NEXT),
            shortcut_private: clean_shortcut(&cfg.shortcut_private, DEFAULT_SHORTCUT_PRIVATE),
        }
    }
}

fn default_sensitive_ttl_secs() -> u64 {
    DEFAULT_SENSITIVE_TTL_SECS
}

/// Selected Linux clipboard backend classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Wayland `zwlr_data_control_manager_v1` / `ext_data_control_manager_v1` with `wl-paste`/`wl-copy`.
    WlrDataControl,
    /// Legacy X11 selection via `xclip` or `xsel`.
    X11Selection,
    /// `org.freedesktop.portal.Clipboard` is present, but requires an explicit RemoteDesktop session.
    PortalSessionRequired,
    /// No passive clipboard monitoring backend is permitted/available in the current session.
    ManualOnly,
}

/// Query filter for searching clipboard history.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryQuery {
    /// Optional substring query (case-insensitive).
    #[serde(default)]
    pub query: String,
    /// Optional kind filter.
    #[serde(default)]
    pub kind: Option<ClipboardKind>,
    /// Return only favorited items when true.
    #[serde(default)]
    pub favorites_only: bool,
    /// Return recycle-bin items instead of active items when true.
    #[serde(default)]
    pub recycle_bin: bool,
    /// Pagination offset (clamped to [`MAX_QUERY_OFFSET`]).
    #[serde(default)]
    pub offset: usize,
    /// Pagination limit (clamped to `1..=MAX_QUERY_LIMIT`).
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Interpret `query` as a bounded regular expression (max 512 bytes, 64 KiB compiled).
    #[serde(default)]
    pub regex: bool,
}

fn default_limit() -> usize {
    50
}

/// Paginated search result for clipboard history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistorySearchResult {
    /// Matching item summaries in newest-first order.
    pub items: Vec<ClipboardItemSummary>,
    /// Total items matching the filter before pagination.
    pub total_matched: usize,
    /// Whether additional items remain after this page.
    pub truncated: bool,
    /// Offset applied.
    pub offset: usize,
    /// Limit applied.
    pub limit: usize,
}

/// Runtime health and capability snapshot for `clipboard.manager`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardHealth {
    /// Active backend name.
    pub backend: String,
    /// Backend kind enum.
    pub backend_kind: BackendKind,
    /// Whether passive monitoring is supported by the backend and allowed by current app-exclusion policy.
    pub can_monitor: bool,
    /// Explicit actionable warning when monitoring is unavailable or degraded.
    pub warning: Option<String>,
    /// Whether recording/expansion is currently paused.
    pub paused: bool,
    /// Whether private mode is active (pauses capture and hides history/notifications).
    pub private_mode: bool,
    /// Whether foreground application detection is reliable in this session.
    pub foreground_app_detection: bool,
    /// Active (non-deleted) item count.
    pub active_items: usize,
    /// Recycle-bin item count.
    pub recycle_items: usize,
    /// Favorite item count.
    pub favorites: usize,
    /// Total tracked payload bytes.
    pub total_bytes: usize,
    /// Total configured snippet count.
    pub snippet_count: usize,
    /// Whether persistence uses AEAD encryption at rest.
    pub encrypted_at_rest: bool,
    /// Active key backend (`private_key_file`, `secret_service`, or `none`).
    pub key_backend: String,
    /// Whether the exclusive writer lock is currently held by this service.
    pub writer_lock_held: bool,
    /// Current excluded app patterns count.
    pub excluded_apps_count: usize,
    /// Active preview character limit.
    pub preview_max_chars: usize,
    /// Periodic cleanup interval in seconds.
    pub cleanup_interval_secs: u64,
    /// Whether only favorites are persisted.
    pub persist_favorites_only: bool,
    /// Last persistence or backend error if any.
    pub last_error: Option<String>,
}

/// Returns current Unix timestamp in seconds.
pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Encodes raw bytes as lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Truncates a string to at most `max_chars` Unicode scalar values cleanly.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push('…');
    out
}

fn clean_shortcut(value: &str, fallback: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parses a `text/uri-list` payload into normalized local paths and raw URIs.
pub fn parse_uri_list(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut paths = Vec::new();
    let mut uris = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        uris.push(trimmed.to_string());
        if let Some(rest) = trimmed.strip_prefix("file://") {
            let without_host = rest.strip_prefix("localhost").unwrap_or(rest);
            if without_host.starts_with('/') {
                paths.push(percent_decode_lossy(without_host));
            }
        }
    }
    (paths, uris)
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
