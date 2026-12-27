//! Safe text-expansion engine supporting literal Unicode/CJK prefixes, bounded regex triggers,
//! variable interpolation, IME composition guards, password-field blocking, and optional confirmation.

use crate::error::{ClipboardError, Result};
use crate::privacy::{PrivacyGuard, SkipReason};
use crate::types::ClipboardPolicy;
use chrono::Local;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum compiled regex size limit (64 KiB) to bound memory and prevent ReDoS.
const REGEX_SIZE_LIMIT: usize = 64 * 1024;

/// Maximum rendered snippet expansion output size (256 KiB) to prevent OOM amplification.
pub const MAX_EXPANDED_BYTES: usize = 256 * 1024;

/// Allowlisted environment variable names permitted inside `{{env:NAME}}`.
const SAFE_ENV_ALLOWLIST: &[&str] = &["USER", "HOME", "LANG", "HOSTNAME"];

/// Trigger definition for a text-expansion snippet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TriggerKind {
    /// Literal abbreviation trigger (supports ASCII, emoji, and CJK characters).
    Prefix {
        /// Trigger text matched at the end of the buffer.
        text: String,
    },
    /// Regular expression trigger anchored automatically to end-of-buffer (`(?:pattern)$`).
    Regex {
        /// Pattern body without trailing anchor requirements.
        pattern: String,
    },
}

/// Persistent snippet entry for text expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    /// Unique snippet identifier.
    pub id: String,
    /// Human-readable snippet title.
    pub name: String,
    /// Trigger rule (`prefix` or `regex`).
    pub trigger: TriggerKind,
    /// Replacement template supporting `{{date}}`, `{{time}}`, `{{datetime}}`, `{{clipboard}}`,
    /// `{{cursor}}`, `{{env:SAFE_VAR}}`, `{{var:key}}`, and regex captures (`$1`, `${name}`).
    pub template: String,
    /// Whether this snippet participates in expansion.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Require explicit confirmation before committing expansion.
    #[serde(default)]
    pub require_confirmation: bool,
    /// Enforce word boundary before literal triggers to avoid mid-word misfires.
    #[serde(default = "default_true")]
    pub word_boundary: bool,
    /// Optional app allowlist (empty means all non-excluded apps).
    #[serde(default)]
    pub allowed_apps: Vec<String>,
    /// Per-snippet app exclusions layered on top of global `PrivacyGuard`.
    #[serde(default)]
    pub excluded_apps: Vec<String>,
    /// Optional organizational tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_true() -> bool {
    true
}

/// Runtime context supplied when evaluating a text-expansion request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExpansionContext {
    /// Active target application ID / window class.
    #[serde(default)]
    pub target_app: Option<String>,
    /// True when the active input field is a password / secret entry box.
    #[serde(default)]
    pub is_password_field: bool,
    /// True when an IME (e.g. `fcitx5` / `ibus`) currently has uncommitted preedit composition.
    #[serde(default)]
    pub ime_composing: bool,
    /// True when the user has already confirmed an expansion gated by `require_confirmation`.
    #[serde(default)]
    pub confirmed: bool,
    /// Caller-supplied custom template variables (`{{var:key}}`).
    #[serde(default)]
    pub custom_vars: BTreeMap<String, String>,
}

/// Result of attempting to expand an input buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExpansionOutcome {
    /// No enabled snippet matched the current input buffer.
    NoMatch,
    /// Expansion was blocked by privacy, password-field, pause, or IME composition guard.
    Blocked {
        /// Blocking reason.
        reason: SkipReason,
    },
    /// Matching snippet requires explicit user confirmation before replacing text.
    NeedsConfirmation {
        /// Matched snippet ID.
        snippet_id: String,
        /// Byte range `(start, end)` in input that would be replaced.
        replace_range: (usize, usize),
        /// Rendered replacement preview.
        preview: String,
    },
    /// Input expanded cleanly.
    Expanded {
        /// Matched snippet ID.
        snippet_id: String,
        /// Resulting full text buffer after applying replacement.
        output: String,
        /// Rendered replacement segment alone.
        replacement: String,
        /// Optional UTF-8 byte offset within `output` where the cursor should be placed (`{{cursor}}`).
        cursor_offset: Option<usize>,
    },
}

/// Persistent snippet catalog and expansion evaluator.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnippetEngine {
    /// Stored snippets in user order.
    pub snippets: Vec<Snippet>,
}

impl SnippetEngine {
    /// Creates an empty snippet engine.
    pub fn new() -> Self {
        Self {
            snippets: Vec::new(),
        }
    }

    /// Validates and inserts or updates a snippet by ID.
    pub fn upsert(&mut self, snippet: Snippet, policy: &ClipboardPolicy) -> Result<()> {
        validate_snippet(&snippet, policy)?;
        if let Some(pos) = self.snippets.iter().position(|s| s.id == snippet.id) {
            self.snippets[pos] = snippet;
            return Ok(());
        }
        if self.snippets.len() >= policy.max_snippets {
            return Err(ClipboardError::CapacityExceeded(format!(
                "snippet count exceeds max_snippets {}",
                policy.max_snippets
            )));
        }
        self.snippets.push(snippet);
        Ok(())
    }

    /// Removes a snippet by ID.
    pub fn remove(&mut self, id: &str) -> Result<()> {
        let pos = self
            .snippets
            .iter()
            .position(|s| s.id == id)
            .ok_or_else(|| ClipboardError::NotFound(format!("snippet '{id}'")))?;
        self.snippets.remove(pos);
        Ok(())
    }

    /// Lists all configured snippets.
    pub fn list(&self) -> &[Snippet] {
        &self.snippets
    }

    /// Clears all snippets.
    pub fn clear(&mut self) -> usize {
        let n = self.snippets.len();
        self.snippets.clear();
        n
    }

    /// Evaluates `input` against enabled snippets using privacy, IME, password, and confirmation guards.
    pub fn expand(
        &self,
        input: &str,
        ctx: &ExpansionContext,
        privacy: &PrivacyGuard,
        clipboard_safe_text: Option<&str>,
    ) -> ExpansionOutcome {
        if let Some(reason) = privacy.evaluate_expansion(
            ctx.target_app.as_deref(),
            ctx.is_password_field,
            ctx.ime_composing,
        ) {
            return ExpansionOutcome::Blocked { reason };
        }

        // Prefer longest matching trigger to avoid short-prefix hijacking.
        type SnippetMatch<'a> = (&'a Snippet, usize, Vec<(String, String)>);
        let mut best: Option<SnippetMatch<'_>> = None;

        for snippet in &self.snippets {
            if !snippet.enabled {
                continue;
            }
            if !app_permitted(snippet, ctx.target_app.as_deref()) {
                continue;
            }

            if let Some((start_idx, captures)) = match_trigger(snippet, input) {
                let match_len = input.len().saturating_sub(start_idx);
                let replace_best = best
                    .as_ref()
                    .map(|(_, b_start, _)| match_len > input.len().saturating_sub(*b_start))
                    .unwrap_or(true);
                if replace_best {
                    best = Some((snippet, start_idx, captures));
                }
            }
        }

        let Some((snippet, start_idx, captures)) = best else {
            return ExpansionOutcome::NoMatch;
        };

        let Ok((rendered, cursor_in_replacement)) = render_template(
            &snippet.template,
            &captures,
            clipboard_safe_text,
            &ctx.custom_vars,
        ) else {
            return ExpansionOutcome::Blocked {
                reason: SkipReason::OutputLimitExceeded {
                    max_bytes: MAX_EXPANDED_BYTES,
                },
            };
        };

        if snippet.require_confirmation && !ctx.confirmed {
            return ExpansionOutcome::NeedsConfirmation {
                snippet_id: snippet.id.clone(),
                replace_range: (start_idx, input.len()),
                preview: rendered,
            };
        }

        let prefix = &input[..start_idx];
        let mut output = String::with_capacity(prefix.len() + rendered.len());
        output.push_str(prefix);
        output.push_str(&rendered);
        let cursor_offset = cursor_in_replacement.map(|off| start_idx + off);

        ExpansionOutcome::Expanded {
            snippet_id: snippet.id.clone(),
            output,
            replacement: rendered,
            cursor_offset,
        }
    }
}

fn validate_snippet(snippet: &Snippet, policy: &ClipboardPolicy) -> Result<()> {
    if snippet.id.trim().is_empty() {
        return Err(ClipboardError::InvalidInput(
            "snippet id cannot be empty".to_string(),
        ));
    }
    if snippet.name.trim().is_empty() {
        return Err(ClipboardError::InvalidInput(
            "snippet name cannot be empty".to_string(),
        ));
    }
    if snippet.template.len() > policy.max_snippet_bytes {
        return Err(ClipboardError::CapacityExceeded(format!(
            "snippet template {} bytes exceeds max_snippet_bytes {}",
            snippet.template.len(),
            policy.max_snippet_bytes
        )));
    }
    match &snippet.trigger {
        TriggerKind::Prefix { text } => {
            if text.is_empty() {
                return Err(ClipboardError::InvalidInput(
                    "prefix trigger text cannot be empty".to_string(),
                ));
            }
        }
        TriggerKind::Regex { pattern } => {
            if pattern.is_empty() {
                return Err(ClipboardError::InvalidInput(
                    "regex trigger pattern cannot be empty".to_string(),
                ));
            }
            let anchored = format!("(?:{pattern})$");
            RegexBuilder::new(&anchored)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map_err(|e| ClipboardError::Regex(e.to_string()))?;
        }
    }
    Ok(())
}

fn app_permitted(snippet: &Snippet, target_app: Option<&str>) -> bool {
    let lower = target_app.map(|s| s.trim().to_lowercase());
    if let Some(ref app) = lower {
        if snippet
            .excluded_apps
            .iter()
            .any(|ex| !ex.trim().is_empty() && app.contains(&ex.to_lowercase()))
        {
            return false;
        }
    }
    if snippet.allowed_apps.is_empty() {
        return true;
    }
    match lower {
        Some(ref app) => snippet
            .allowed_apps
            .iter()
            .any(|al| !al.trim().is_empty() && app.contains(&al.to_lowercase())),
        None => false,
    }
}

fn match_trigger(snippet: &Snippet, input: &str) -> Option<(usize, Vec<(String, String)>)> {
    match &snippet.trigger {
        TriggerKind::Prefix { text } => {
            if !input.ends_with(text.as_str()) {
                return None;
            }
            let start = input.len() - text.len();
            if snippet.word_boundary && !is_word_boundary(input, start, text) {
                return None;
            }
            Some((start, Vec::new()))
        }
        TriggerKind::Regex { pattern } => {
            let anchored = format!("(?:{pattern})$");
            let re = RegexBuilder::new(&anchored)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .build()
                .ok()?;
            let caps = re.captures(input)?;
            let whole = caps.get(0)?;
            let mut pairs = Vec::new();
            for (idx, m) in caps.iter().enumerate().skip(1) {
                if let Some(matched) = m {
                    pairs.push((idx.to_string(), matched.as_str().to_string()));
                }
            }
            for name in re.capture_names().flatten() {
                if let Some(matched) = caps.name(name) {
                    pairs.push((name.to_string(), matched.as_str().to_string()));
                }
            }
            Some((whole.start(), pairs))
        }
    }
}

/// Checks anti-misfire boundary right before a literal trigger.
///
/// Allows triggering when:
/// - at start of input, OR
/// - trigger starts with punctuation/symbol (e.g. `;addr`, `；日期`, `/sig`), OR
/// - preceding character is whitespace or punctuation.
fn is_word_boundary(input: &str, start_byte: usize, trigger: &str) -> bool {
    if start_byte == 0 {
        return true;
    }
    let Some(prev) = input[..start_byte].chars().next_back() else {
        return true;
    };
    let Some(first) = trigger.chars().next() else {
        return false;
    };
    // Explicit leader symbols (ASCII or fullwidth CJK punctuation like ； / ：) act as self-delimiting.
    if is_leader_symbol(first) {
        return !prev.is_ascii_alphanumeric();
    }
    prev.is_whitespace() || prev.is_ascii_punctuation() || is_cjk_punctuation(prev)
}

fn is_leader_symbol(c: char) -> bool {
    matches!(
        c,
        ';' | ':'
            | '/'
            | '\\'
            | '!'
            | '@'
            | '#'
            | '$'
            | ','
            | '.'
            | '；'
            | '：'
            | '！'
            | '、'
            | '。'
    )
}

fn is_cjk_punctuation(c: char) -> bool {
    matches!(
        c,
        '，' | '。'
            | '；'
            | '：'
            | '！'
            | '？'
            | '、'
            | '（'
            | '）'
            | '【'
            | '】'
            | '「'
            | '」'
            | '《'
            | '》'
            | '　'
    )
}

/// Helper enforcing [`MAX_EXPANDED_BYTES`] before extending the output buffer.
fn push_bounded(out: &mut String, chunk: &str) -> std::result::Result<(), ()> {
    if out.len().saturating_add(chunk.len()) > MAX_EXPANDED_BYTES {
        return Err(());
    }
    out.push_str(chunk);
    Ok(())
}

/// Renders template variables and capture groups in a single non-recursive, byte-bounded pass.
fn render_template(
    template: &str,
    captures: &[(String, String)],
    clipboard_safe_text: Option<&str>,
    custom_vars: &BTreeMap<String, String>,
) -> std::result::Result<(String, Option<usize>), ()> {
    let now = Local::now();
    let mut out = String::with_capacity(template.len().min(MAX_EXPANDED_BYTES));
    let mut cursor_pos: Option<usize> = None;
    let mut rest = template;

    while let Some(open) = rest.find("{{") {
        let prefix = &rest[..open];
        append_captures_bounded(&mut out, prefix, captures)?;
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            // Unclosed brace literal: emit verbatim.
            push_bounded(&mut out, "{{")?;
            append_captures_bounded(&mut out, after_open, captures)?;
            rest = "";
            break;
        };
        let token = after_open[..close].trim();
        match token {
            "date" => push_bounded(&mut out, &now.format("%Y-%m-%d").to_string())?,
            "time" => push_bounded(&mut out, &now.format("%H:%M:%S").to_string())?,
            "datetime" => push_bounded(&mut out, &now.format("%Y-%m-%d %H:%M:%S").to_string())?,
            "clipboard" => {
                if let Some(txt) = clipboard_safe_text {
                    push_bounded(&mut out, txt)?;
                }
            }
            "cursor" => {
                if cursor_pos.is_none() {
                    cursor_pos = Some(out.len());
                }
            }
            other if other.starts_with("env:") => {
                let key = &other[4..];
                if SAFE_ENV_ALLOWLIST.contains(&key) {
                    if let Ok(val) = std::env::var(key) {
                        push_bounded(&mut out, &val)?;
                    }
                }
            }
            other if other.starts_with("var:") => {
                let key = &other[4..];
                if let Some(val) = custom_vars.get(key) {
                    push_bounded(&mut out, val)?;
                }
            }
            unknown => {
                push_bounded(&mut out, "{{")?;
                push_bounded(&mut out, unknown)?;
                push_bounded(&mut out, "}}")?;
            }
        }
        rest = &after_open[close + 2..];
    }

    if !rest.is_empty() {
        append_captures_bounded(&mut out, rest, captures)?;
    }

    Ok((out, cursor_pos))
}

fn append_captures_bounded(
    out: &mut String,
    segment: &str,
    captures: &[(String, String)],
) -> std::result::Result<(), ()> {
    if captures.is_empty() || !segment.contains('$') {
        return push_bounded(out, segment);
    }
    let chars: Vec<char> = segment.chars().collect();
    let mut i = 0;
    let mut buf = [0u8; 4];
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '{' {
                if let Some(end_rel) = chars[i + 2..].iter().position(|c| *c == '}') {
                    let key: String = chars[i + 2..i + 2 + end_rel].iter().collect();
                    if let Some((_, val)) = captures.iter().find(|(k, _)| k == &key) {
                        push_bounded(out, val)?;
                        i += 2 + end_rel + 1;
                        continue;
                    }
                }
            } else if chars[i + 1].is_ascii_digit() {
                let mut end = i + 2;
                while end < chars.len() && chars[end].is_ascii_digit() {
                    end += 1;
                }
                let key: String = chars[i + 1..end].iter().collect();
                if let Some((_, val)) = captures.iter().find(|(k, _)| k == &key) {
                    push_bounded(out, val)?;
                    i = end;
                    continue;
                }
            }
        }
        let s = chars[i].encode_utf8(&mut buf);
        push_bounded(out, s)?;
        i += 1;
    }
    Ok(())
}
