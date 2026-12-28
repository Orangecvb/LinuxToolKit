//! Privacy guards for sensitive-app exclusion, password detection, and pause/resume control.

use crate::types::ClipboardPayload;
use ltk_core::redact_text;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

/// Baseline password-manager and keyring identifiers always recognized as sensitive.
const BUILTIN_SENSITIVE_APPS: &[&str] = &[
    "keepassxc",
    "bitwarden",
    "1password",
    "seahorse",
    "gnome-keyring",
    "enpass",
    "dashlane",
    "lastpass",
    "protonpass",
    "password-store",
];

/// Reason a clipboard capture or text expansion was skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum SkipReason {
    /// Recording is currently paused by the user.
    Paused,
    /// Private mode is active; capture is paused and history/notifications are hidden.
    PrivateMode,
    /// Passive capture has no verified live source while exclusions are active.
    UnknownSourceWithExclusions,
    /// Source or target application matches the exclusion list.
    ExcludedApp {
        /// Matched application identifier.
        app_id: String,
    },
    /// Clipboard MIME hint indicates a password manager secret.
    PasswordHint {
        /// Matched MIME hint.
        hint: String,
    },
    /// Target input field is marked as a password/secret field.
    PasswordField,
    /// Active IME composition (preedit) is in progress; deferring expansion to avoid corruption.
    ImeComposing,
    /// Text content matched high-confidence credential patterns.
    SensitiveContent,
    /// Rendered snippet expansion exceeded the safe output byte limit.
    OutputLimitExceeded {
        /// Configured maximum expanded bytes.
        max_bytes: usize,
    },
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Paused => write!(f, "recording is paused"),
            Self::PrivateMode => write!(f, "private mode is active"),
            Self::UnknownSourceWithExclusions => write!(f, "passive capture blocked: source application is unavailable while app exclusions are active"),
            Self::ExcludedApp { app_id } => write!(f, "excluded sensitive app '{app_id}'"),
            Self::PasswordHint { hint } => write!(f, "password manager hint '{hint}'"),
            Self::PasswordField => write!(f, "target input is a password field"),
            Self::ImeComposing => write!(f, "IME composition is active"),
            Self::SensitiveContent => write!(f, "content matched sensitive credential pattern"),
            Self::OutputLimitExceeded { max_bytes } => {
                write!(f, "expanded output exceeded max {max_bytes} bytes")
            }
        }
    }
}

/// Evaluates app exclusions, MIME password hints, credential heuristics, and pause state.
#[derive(Debug)]
pub struct PrivacyGuard {
    paused: AtomicBool,
    private_mode: AtomicBool,
    excluded_apps: RwLock<Vec<String>>,
    store_sensitive: AtomicBool,
}

impl PrivacyGuard {
    /// Creates a new guard initialized with `excluded_apps` and `store_sensitive`.
    pub fn new(excluded_apps: Vec<String>, store_sensitive: bool) -> Self {
        Self {
            paused: AtomicBool::new(false),
            private_mode: AtomicBool::new(false),
            excluded_apps: RwLock::new(normalize_app_list(excluded_apps)),
            store_sensitive: AtomicBool::new(store_sensitive),
        }
    }

    /// Returns whether capture/expansion is currently paused.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// Sets pause state.
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    /// Returns whether private mode is active.
    pub fn is_private_mode(&self) -> bool {
        self.private_mode.load(Ordering::Acquire)
    }

    /// Enables or disables private mode (capture pause + hidden history + suppressed notifications).
    pub fn set_private_mode(&self, enabled: bool) {
        self.private_mode.store(enabled, Ordering::Release);
    }

    /// Returns whether sensitive payloads are permitted in storage.
    pub fn store_sensitive(&self) -> bool {
        self.store_sensitive.load(Ordering::Acquire)
    }

    /// Returns a snapshot of configured excluded app identifiers.
    pub fn excluded_apps(&self) -> Vec<String> {
        self.excluded_apps
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Reports whether application rules require trustworthy event attribution.
    pub fn has_configured_exclusions(&self) -> bool {
        self.excluded_apps
            .read()
            .map(|apps| !apps.is_empty())
            .unwrap_or(true)
    }

    /// Decides whether a backend capture can inspect MIME/data using the supplied live source.
    /// A missing source cannot prove it is outside explicitly configured exclusions.
    pub fn backend_source_skip(&self, source_app: Option<&str>) -> Option<SkipReason> {
        if self.is_paused() {
            return Some(SkipReason::Paused);
        }
        if self.is_private_mode() {
            return Some(SkipReason::PrivateMode);
        }
        match source_app.map(str::trim).filter(|app| !app.is_empty()) {
            Some(app) if self.is_app_excluded(app) => Some(SkipReason::ExcludedApp {
                app_id: app.to_string(),
            }),
            Some(_) => None,
            None if self.has_configured_exclusions() => {
                Some(SkipReason::UnknownSourceWithExclusions)
            }
            None => None,
        }
    }

    /// Adds an app identifier to the exclusion list (idempotent, case-insensitive).
    pub fn exclude_app(&self, app_id: &str) -> bool {
        let trimmed = app_id.trim();
        if trimmed.is_empty() {
            return false;
        }
        let lower = trimmed.to_lowercase();
        if let Ok(mut guard) = self.excluded_apps.write() {
            if !guard.iter().any(|existing| existing == &lower) {
                guard.push(lower);
                return true;
            }
        }
        false
    }

    /// Removes an explicitly configured app identifier from the dynamic exclusion list.
    ///
    /// Built-in password manager patterns remain protected regardless.
    pub fn unexclude_app(&self, app_id: &str) -> bool {
        let lower = app_id.trim().to_lowercase();
        if let Ok(mut guard) = self.excluded_apps.write() {
            let before = guard.len();
            guard.retain(|existing| existing != &lower);
            return guard.len() != before;
        }
        false
    }

    /// Returns true if `app_id` matches either a built-in sensitive app or a configured exclusion.
    pub fn is_app_excluded(&self, app_id: &str) -> bool {
        let lower = app_id.trim().to_lowercase();
        if lower.is_empty() {
            return false;
        }
        if BUILTIN_SENSITIVE_APPS.iter().any(|pat| lower.contains(pat)) {
            return true;
        }
        self.excluded_apps
            .read()
            .map(|list| {
                list.iter()
                    .any(|pat| lower == *pat || lower.contains(pat.as_str()))
            })
            .unwrap_or(true)
    }

    /// Checks whether a text string looks like a high-confidence credential/secret.
    pub fn looks_sensitive_text(text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        let redacted = redact_text(text);
        redacted != text
    }

    /// Checks whether a MIME type or clipboard hint signals secret/password-manager data.
    pub fn is_password_mime_hint(mime: &str) -> bool {
        let lower = mime.to_lowercase();
        lower.contains("passwordmanagerhint")
            || lower.contains("x-kde-passwordmanager")
            || lower.contains("org.gnome.keyring")
            || lower.contains("application/x-password")
            || lower.contains("sensitive")
            || lower.contains("secret")
            || lower.contains("concealed")
    }

    /// Decides whether an incoming clipboard capture should be skipped or flagged as sensitive.
    ///
    /// Returns `(skip_reason, is_sensitive)`.
    pub fn evaluate_capture(
        &self,
        source_app: Option<&str>,
        mime_hint: Option<&str>,
        payload: &ClipboardPayload,
    ) -> (Option<SkipReason>, bool) {
        if self.is_paused() {
            return (Some(SkipReason::Paused), false);
        }
        if self.is_private_mode() {
            return (Some(SkipReason::PrivateMode), false);
        }

        if let Some(app) = source_app {
            if self.is_app_excluded(app) {
                return (
                    Some(SkipReason::ExcludedApp {
                        app_id: app.to_string(),
                    }),
                    true,
                );
            }
        }

        if let Some(hint) = mime_hint {
            if Self::is_password_mime_hint(hint) {
                return (
                    Some(SkipReason::PasswordHint {
                        hint: hint.to_string(),
                    }),
                    true,
                );
            }
        }

        let is_sensitive = match payload {
            ClipboardPayload::Text { text, mime } => {
                Self::is_password_mime_hint(mime) || Self::looks_sensitive_text(text)
            }
            ClipboardPayload::Image { mime, .. } => Self::is_password_mime_hint(mime),
            ClipboardPayload::FileRefs { paths, uris } => paths
                .iter()
                .chain(uris.iter())
                .any(|p| is_sensitive_path(p)),
        };

        if is_sensitive && !self.store_sensitive() {
            return (Some(SkipReason::SensitiveContent), true);
        }

        (None, is_sensitive)
    }

    /// Evaluates whether a text expansion may execute in the given target context.
    pub fn evaluate_expansion(
        &self,
        target_app: Option<&str>,
        is_password_field: bool,
        ime_composing: bool,
    ) -> Option<SkipReason> {
        if self.is_paused() {
            return Some(SkipReason::Paused);
        }
        if self.is_private_mode() {
            return Some(SkipReason::PrivateMode);
        }
        if ime_composing {
            return Some(SkipReason::ImeComposing);
        }
        if is_password_field {
            return Some(SkipReason::PasswordField);
        }
        if let Some(app) = target_app {
            if self.is_app_excluded(app) {
                return Some(SkipReason::ExcludedApp {
                    app_id: app.to_string(),
                });
            }
        }
        None
    }
}

fn normalize_app_list(list: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let lower = item.trim().to_lowercase();
        if !lower.is_empty() && !out.contains(&lower) {
            out.push(lower);
        }
    }
    out
}

pub(crate) fn is_sensitive_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.contains("/.ssh/")
        || lower.contains("/.gnupg/")
        || lower.contains("/.password-store/")
        || lower.contains("/keyrings/")
        || lower.ends_with(".kdbx")
        || lower.ends_with("id_rsa")
        || lower.ends_with("id_ed25519")
        || lower.ends_with("id_ecdsa")
        || lower.ends_with(".pem")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with("/.env")
        || lower.ends_with(".env")
}
