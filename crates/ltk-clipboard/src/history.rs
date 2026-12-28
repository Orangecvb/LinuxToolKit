//! Persistent clipboard history manager with deduplication, search, favorites,
//! recycle bin, capacity/retention eviction, and permission-revocation purging.

use crate::error::{ClipboardError, Result};
use crate::privacy::PrivacyGuard;
use crate::types::{
    unix_now_secs, ClipboardItem, ClipboardItemSummary, ClipboardKind, ClipboardPayload,
    ClipboardPolicy, HistoryQuery, HistorySearchResult, MAX_QUERY_LIMIT, MAX_QUERY_OFFSET,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

/// Serializable clipboard history state persisted inside the encrypted store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistorySnapshot {
    /// Snapshot schema version.
    pub schema_version: u32,
    /// Next monotonically increasing item ID.
    pub next_id: u64,
    /// Stored items (active + recycle bin).
    pub items: Vec<ClipboardItem>,
}

impl Default for HistorySnapshot {
    fn default() -> Self {
        Self {
            schema_version: 1,
            next_id: 1,
            items: Vec::new(),
        }
    }
}

/// Outcome of recording a clipboard item into history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordOutcome {
    /// Assigned or reused item ID.
    pub item_id: u64,
    /// True when an existing item matched by SHA-256 digest and was promoted instead of duplicated.
    pub deduplicated: bool,
    /// Number of non-favorite items evicted to satisfy capacity/retention limits.
    pub evicted_count: usize,
}

/// In-memory history store enforcing dedup, favorites protection, recycle bin, and limits.
#[derive(Debug, Default, Clone)]
pub struct ClipboardHistory {
    next_id: u64,
    items: Vec<ClipboardItem>,
}

impl ClipboardHistory {
    /// Creates an empty history store.
    pub fn new() -> Self {
        Self {
            next_id: 1,
            items: Vec::new(),
        }
    }

    /// Restores history from a deserialized snapshot.
    pub fn from_snapshot(snap: HistorySnapshot) -> Self {
        let max_existing = snap.items.iter().map(|i| i.id).max().unwrap_or(0);
        Self {
            next_id: snap.next_id.max(max_existing.saturating_add(1)),
            items: snap.items,
        }
    }

    /// Exports a serializable snapshot of all history items.
    pub fn to_snapshot(&self) -> HistorySnapshot {
        self.to_snapshot_filtered(false)
    }

    /// Exports a snapshot, optionally keeping only favorited items for persistence.
    pub fn to_snapshot_filtered(&self, favorites_only: bool) -> HistorySnapshot {
        HistorySnapshot {
            schema_version: 1,
            next_id: self.next_id,
            items: self
                .items
                .iter()
                .filter(|item| !favorites_only || item.favorite)
                .cloned()
                .collect(),
        }
    }

    /// Records a new payload (deduplicating by SHA-256 digest) and enforces limits.
    pub fn record(
        &mut self,
        payload: ClipboardPayload,
        source_app: Option<String>,
        is_sensitive: bool,
        policy: &ClipboardPolicy,
        now: u64,
    ) -> Result<RecordOutcome> {
        let size = payload.byte_size();
        if size > policy.max_item_bytes {
            return Err(ClipboardError::CapacityExceeded(format!(
                "item size {size} bytes exceeds max_item_bytes {}",
                policy.max_item_bytes
            )));
        }
        let digest = payload.content_digest();

        if let Some(pos) = self.items.iter().position(|it| it.digest == digest) {
            let item = &mut self.items[pos];
            item.updated_at = now;
            item.use_count = item.use_count.saturating_add(1);
            item.deleted_at = None;
            if source_app.is_some() {
                item.source_app = source_app;
            }
            item.is_sensitive = item.is_sensitive || is_sensitive;
            item.preview = item
                .payload
                .safe_preview_with_limit(item.is_sensitive, policy.preview_max_chars);
            let id = item.id;
            let evicted = self.enforce_limits(policy, now);
            return Ok(RecordOutcome {
                item_id: id,
                deduplicated: true,
                evicted_count: evicted,
            });
        }

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let preview = payload.safe_preview_with_limit(is_sensitive, policy.preview_max_chars);
        let kind = payload.kind();

        self.items.push(ClipboardItem {
            id,
            digest,
            kind,
            payload,
            source_app,
            created_at: now,
            updated_at: now,
            use_count: 1,
            favorite: false,
            deleted_at: None,
            is_sensitive,
            label: None,
            preview,
        });

        let evicted = self.enforce_limits(policy, now);
        Ok(RecordOutcome {
            item_id: id,
            deduplicated: false,
            evicted_count: evicted,
        })
    }

    /// Searches and paginates active or recycle-bin items in newest-first order.
    ///
    /// Invalid regular expressions are handled by [`Self::search_checked`]; this convenience
    /// method returns an empty result for an invalid regex.
    pub fn search(&self, q: &HistoryQuery) -> HistorySearchResult {
        self.search_checked(q)
            .unwrap_or_else(|_| HistorySearchResult {
                items: Vec::new(),
                total_matched: 0,
                truncated: false,
                offset: q.offset.min(MAX_QUERY_OFFSET),
                limit: q.limit.clamp(1, MAX_QUERY_LIMIT),
            })
    }

    /// Searches and paginates history, propagating invalid regex errors.
    pub fn search_checked(&self, q: &HistoryQuery) -> Result<HistorySearchResult> {
        let needle = q.query.trim().to_lowercase();
        let regex = if q.regex && !needle.is_empty() {
            if q.query.trim().len() > 512 {
                return Err(ClipboardError::Regex(
                    "search regex exceeds 512 bytes".to_string(),
                ));
            }
            Some(
                RegexBuilder::new(q.query.trim())
                    .case_insensitive(true)
                    .size_limit(64 * 1024)
                    .dfa_size_limit(64 * 1024)
                    .build()
                    .map_err(|err| ClipboardError::Regex(err.to_string()))?,
            )
        } else {
            None
        };
        let offset = q.offset.min(MAX_QUERY_OFFSET);
        let limit = q.limit.clamp(1, MAX_QUERY_LIMIT);

        let mut matched: Vec<&ClipboardItem> = self
            .items
            .iter()
            .filter(|item| {
                let in_bin = item.deleted_at.is_some();
                if in_bin != q.recycle_bin {
                    return false;
                }
                if q.favorites_only && !item.favorite {
                    return false;
                }
                if let Some(kind) = q.kind {
                    if item.kind != kind {
                        return false;
                    }
                }
                if needle.is_empty() {
                    return true;
                }
                item_matches_query(item, &needle, regex.as_ref())
            })
            .collect();

        // Pinned/favorite items first, then newest updated, tie-break by highest ID.
        matched.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| b.id.cmp(&a.id))
        });

        let total_matched = matched.len();
        let page: Vec<ClipboardItemSummary> = matched
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(ClipboardItemSummary::from)
            .collect();
        let truncated = offset.saturating_add(page.len()) < total_matched;

        Ok(HistorySearchResult {
            items: page,
            total_matched,
            truncated,
            offset,
            limit,
        })
    }

    /// Returns a cloned item by ID.
    pub fn get(&self, id: u64) -> Option<&ClipboardItem> {
        self.items.iter().find(|it| it.id == id)
    }

    /// Returns the most recently updated non-deleted, non-sensitive text payload for `{{clipboard}}`.
    pub fn latest_safe_text(&self) -> Option<&str> {
        self.items
            .iter()
            .filter(|it| it.deleted_at.is_none() && !it.is_sensitive)
            .max_by(|a, b| {
                a.updated_at
                    .cmp(&b.updated_at)
                    .then_with(|| a.id.cmp(&b.id))
            })
            .and_then(|it| match &it.payload {
                ClipboardPayload::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
    }

    /// Sets or clears the favorite flag on an item.
    pub fn set_favorite(&mut self, id: u64, favorite: bool) -> Result<()> {
        let item = self
            .items
            .iter_mut()
            .find(|it| it.id == id)
            .ok_or_else(|| ClipboardError::NotFound(format!("clipboard item {id}")))?;
        item.favorite = favorite;
        Ok(())
    }

    /// Sets or clears a user-defined label (max 128 chars, no control characters).
    pub fn set_label(&mut self, id: u64, label: Option<String>) -> Result<()> {
        let normalized = match label {
            Some(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.chars().count() > 128 || trimmed.chars().any(char::is_control) {
                    return Err(ClipboardError::InvalidInput(
                        "label must be at most 128 chars without control characters".to_string(),
                    ));
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => None,
        };
        let item = self
            .items
            .iter_mut()
            .find(|it| it.id == id)
            .ok_or_else(|| ClipboardError::NotFound(format!("clipboard item {id}")))?;
        item.label = normalized;
        Ok(())
    }

    /// Edits the text payload of an active text item, refreshing digest/preview and sensitivity.
    pub fn update_text(
        &mut self,
        id: u64,
        text: String,
        policy: &ClipboardPolicy,
        now: u64,
    ) -> Result<()> {
        if text.is_empty() {
            return Err(ClipboardError::InvalidInput(
                "edited text cannot be empty".to_string(),
            ));
        }
        if text.len() > policy.max_item_bytes {
            return Err(ClipboardError::CapacityExceeded(format!(
                "edited text {} bytes exceeds max_item_bytes {}",
                text.len(),
                policy.max_item_bytes
            )));
        }
        let sensitive = PrivacyGuard::looks_sensitive_text(&text);
        if sensitive && !policy.store_sensitive {
            return Err(ClipboardError::PrivacyBlocked(
                "edited text matches sensitive credential pattern".to_string(),
            ));
        }
        let pos = self
            .items
            .iter()
            .position(|it| it.id == id)
            .ok_or_else(|| ClipboardError::NotFound(format!("clipboard item {id}")))?;
        if self.items[pos].deleted_at.is_some() {
            return Err(ClipboardError::NotFound(format!(
                "clipboard item {id} is in the recycle bin"
            )));
        }
        if self.items[pos].is_sensitive {
            return Err(ClipboardError::PrivacyBlocked(format!(
                "clipboard item {id} is sensitive and cannot be edited without explicit replacement"
            )));
        }
        let mime = match &self.items[pos].payload {
            ClipboardPayload::Text { mime, .. } => mime.clone(),
            _ => {
                return Err(ClipboardError::InvalidInput(format!(
                    "clipboard item {id} is not text"
                )))
            }
        };
        let payload = ClipboardPayload::Text { text, mime };
        let digest = payload.content_digest();
        if self
            .items
            .iter()
            .enumerate()
            .any(|(index, item)| index != pos && item.digest == digest)
        {
            return Err(ClipboardError::InvalidInput(
                "edited text duplicates another history item".to_string(),
            ));
        }
        let preview = payload.safe_preview_with_limit(sensitive, policy.preview_max_chars);
        let item = &mut self.items[pos];
        item.kind = ClipboardKind::Text;
        item.digest = digest;
        item.payload = payload;
        item.is_sensitive = sensitive;
        item.preview = preview;
        item.updated_at = now;
        Ok(())
    }

    /// Imports validated items with new IDs, deduplicating by content digest and enforcing policy.
    pub fn import_items(
        &mut self,
        items: Vec<ClipboardItem>,
        policy: &ClipboardPolicy,
        allow_sensitive: bool,
        now: u64,
    ) -> Result<usize> {
        let mut accepted = Vec::new();
        let mut imported_bytes = 0usize;
        for mut item in items {
            let detected_sensitive = match &item.payload {
                ClipboardPayload::Text { text, mime } => {
                    PrivacyGuard::is_password_mime_hint(mime)
                        || PrivacyGuard::looks_sensitive_text(text)
                }
                ClipboardPayload::Image { mime, .. } => PrivacyGuard::is_password_mime_hint(mime),
                ClipboardPayload::FileRefs { paths, uris } => paths
                    .iter()
                    .chain(uris.iter())
                    .any(|p| crate::privacy::is_sensitive_path(p)),
            };
            item.is_sensitive = item.is_sensitive || detected_sensitive;
            if item.is_sensitive && (!allow_sensitive || !policy.store_sensitive) {
                continue;
            }
            if matches!(item.payload, ClipboardPayload::Image { .. }) {
                let (mime, data_b64) = match &item.payload {
                    ClipboardPayload::Image { mime, data_b64, .. } => (mime, data_b64),
                    _ => unreachable!(),
                };
                if !mime.starts_with("image/") || mime.len() > 128 {
                    return Err(ClipboardError::InvalidInput(
                        "imported image has invalid MIME type".to_string(),
                    ));
                }
                let max_b64 = (policy.max_item_bytes / 3)
                    .saturating_mul(4)
                    .saturating_add(4);
                if data_b64.len() > max_b64 {
                    return Err(ClipboardError::CapacityExceeded(
                        "imported image base64 exceeds policy limit".to_string(),
                    ));
                }
                let decoded = BASE64.decode(data_b64.as_bytes()).map_err(|e| {
                    ClipboardError::InvalidInput(format!("imported image base64 invalid: {e}"))
                })?;
                if decoded.len().saturating_add(mime.len()) > policy.max_item_bytes {
                    return Err(ClipboardError::CapacityExceeded(
                        "imported image exceeds max_item_bytes".to_string(),
                    ));
                }
                if let ClipboardPayload::Image { byte_len, .. } = &mut item.payload {
                    *byte_len = decoded.len();
                }
            }
            let size = item.payload.byte_size();
            if size > policy.max_item_bytes {
                return Err(ClipboardError::CapacityExceeded(format!(
                    "imported item {} bytes exceeds max_item_bytes {}",
                    size, policy.max_item_bytes
                )));
            }
            let actual_kind = item.payload.kind();
            if item.kind != actual_kind {
                return Err(ClipboardError::InvalidInput(
                    "imported item kind does not match payload".to_string(),
                ));
            }
            if item.is_sensitive && !policy.store_sensitive {
                continue;
            }
            item.digest = item.payload.content_digest();
            item.preview = item
                .payload
                .safe_preview_with_limit(item.is_sensitive, policy.preview_max_chars);
            if item.label.as_deref().is_some_and(|label| {
                label.chars().count() > 128 || label.chars().any(char::is_control)
            }) {
                return Err(ClipboardError::InvalidInput(
                    "imported item has invalid label".to_string(),
                ));
            }
            if item
                .label
                .as_deref()
                .is_some_and(|label| label.trim().is_empty())
            {
                item.label = None;
            }
            item.deleted_at = item.deleted_at.map(|_| now);
            imported_bytes = imported_bytes.saturating_add(size);
            accepted.push(item);
        }
        if accepted.len() > policy.max_items || imported_bytes > policy.max_total_bytes {
            return Err(ClipboardError::CapacityExceeded(
                "import exceeds configured item/byte capacity".to_string(),
            ));
        }
        let mut imported = 0usize;
        for mut item in accepted {
            if let Some(existing) = self.items.iter_mut().find(|it| it.digest == item.digest) {
                existing.favorite = existing.favorite || item.favorite;
                existing.use_count = existing.use_count.max(item.use_count);
                existing.updated_at = existing.updated_at.max(item.updated_at);
                if existing.label.is_none() {
                    existing.label = item.label.take();
                }
                if existing.source_app.is_none() {
                    existing.source_app = item.source_app.take();
                }
                continue;
            }
            item.id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            self.items.push(item);
            imported += 1;
        }
        self.enforce_limits(policy, now);
        Ok(imported)
    }

    /// Moves an active item into the recycle bin (soft delete).
    pub fn soft_delete(&mut self, id: u64, now: u64) -> Result<()> {
        let item = self
            .items
            .iter_mut()
            .find(|it| it.id == id)
            .ok_or_else(|| ClipboardError::NotFound(format!("clipboard item {id}")))?;
        item.deleted_at = Some(now);
        Ok(())
    }

    /// Restores an item from the recycle bin back to active history.
    pub fn restore(&mut self, id: u64, now: u64) -> Result<()> {
        let item = self
            .items
            .iter_mut()
            .find(|it| it.id == id)
            .ok_or_else(|| ClipboardError::NotFound(format!("clipboard item {id}")))?;
        item.deleted_at = None;
        item.updated_at = now;
        Ok(())
    }

    /// Permanently removes and wipes an item by ID.
    pub fn purge(&mut self, id: u64) -> Result<()> {
        let pos = self
            .items
            .iter()
            .position(|it| it.id == id)
            .ok_or_else(|| ClipboardError::NotFound(format!("clipboard item {id}")))?;
        let mut removed = self.items.remove(pos);
        removed.wipe();
        Ok(())
    }

    /// Permanently wipes all items currently in the recycle bin.
    pub fn empty_recycle_bin(&mut self) -> usize {
        let mut removed = 0usize;
        let mut kept = Vec::with_capacity(self.items.len());
        for mut item in self.items.drain(..) {
            if item.deleted_at.is_some() {
                item.wipe();
                removed += 1;
            } else {
                kept.push(item);
            }
        }
        self.items = kept;
        removed
    }

    /// Clears history, wiping buffers; preserves favorites unless `include_favorites` is true.
    pub fn clear_all(&mut self, include_favorites: bool) -> usize {
        let mut removed = 0usize;
        let mut kept = Vec::new();
        for mut item in self.items.drain(..) {
            if include_favorites || !item.favorite {
                item.wipe();
                removed += 1;
            } else {
                kept.push(item);
            }
        }
        self.items = kept;
        removed
    }

    /// Purges all items (active + recycle bin) originating from `app_id` (case-insensitive substring).
    pub fn purge_by_app(&mut self, app_id: &str) -> usize {
        let needle = app_id.trim().to_lowercase();
        if needle.is_empty() {
            return 0;
        }
        let mut removed = 0usize;
        let mut kept = Vec::with_capacity(self.items.len());
        for mut item in self.items.drain(..) {
            let matches = item
                .source_app
                .as_deref()
                .is_some_and(|s| s.to_lowercase().contains(&needle));
            if matches {
                item.wipe();
                removed += 1;
            } else {
                kept.push(item);
            }
        }
        self.items = kept;
        removed
    }

    /// Returns `true` if any stored sensitive item has exceeded `policy.sensitive_ttl_secs`.
    pub fn has_expired_sensitive(&self, policy: &ClipboardPolicy, now: u64) -> bool {
        if policy.sensitive_ttl_secs == 0 {
            return false;
        }
        self.items.iter().any(|item| {
            item.is_sensitive && now.saturating_sub(item.updated_at) >= policy.sensitive_ttl_secs
        })
    }

    /// Returns seconds until the next stored sensitive item expires (`Some(0)` if already
    /// expired), or `None` when no sensitive items exist or `policy.sensitive_ttl_secs == 0`.
    ///
    /// A background expiry waiter can sleep for this exact deadline with zero polling CPU.
    pub fn next_sensitive_expiry_secs(&self, policy: &ClipboardPolicy, now: u64) -> Option<u64> {
        if policy.sensitive_ttl_secs == 0 {
            return None;
        }
        self.items
            .iter()
            .filter(|item| item.is_sensitive)
            .map(|item| {
                let elapsed = now.saturating_sub(item.updated_at);
                policy.sensitive_ttl_secs.saturating_sub(elapsed)
            })
            .min()
    }

    /// Enforces recycle-bin retention, sensitive-item TTL, active retention, `max_items`, and `max_total_bytes`.
    ///
    /// Favorited items are protected from normal active expiration and capacity eviction,
    /// but sensitive items still expire once `sensitive_ttl_secs` has elapsed.
    pub fn enforce_limits(&mut self, policy: &ClipboardPolicy, now: u64) -> usize {
        let mut evicted = 0usize;

        // 1. Expire recycle bin entries past recycle_retention_secs, sensitive entries past sensitive_ttl_secs,
        // and non-favorite active entries past retention_secs.
        let mut kept = Vec::with_capacity(self.items.len());
        for mut item in self.items.drain(..) {
            let expired_bin = item
                .deleted_at
                .is_some_and(|ts| now.saturating_sub(ts) > policy.recycle_retention_secs);
            let expired_sensitive = item.is_sensitive
                && policy.sensitive_ttl_secs > 0
                && now.saturating_sub(item.updated_at) >= policy.sensitive_ttl_secs;
            let expired_active = item.deleted_at.is_none()
                && !item.favorite
                && now.saturating_sub(item.updated_at) > policy.retention_secs;
            if expired_bin || expired_sensitive || expired_active {
                item.wipe();
                evicted += 1;
            } else {
                kept.push(item);
            }
        }
        self.items = kept;

        // 2. Evict oldest non-favorite active items when active count exceeds max_items.
        while self.active_count() > policy.max_items {
            if let Some(pos) = self.oldest_evictable_index(false) {
                let mut item = self.items.remove(pos);
                item.wipe();
                evicted += 1;
            } else {
                break;
            }
        }

        // 3. Evict oldest recycle-bin items first, then oldest non-favorite active items when total bytes exceed budget.
        while self.total_bytes() > policy.max_total_bytes {
            if let Some(pos) = self.oldest_evictable_index(true) {
                let mut item = self.items.remove(pos);
                item.wipe();
                evicted += 1;
            } else {
                break;
            }
        }

        evicted
    }

    /// Returns `(active_items, recycle_items, favorites, total_bytes)`.
    pub fn stats(&self) -> (usize, usize, usize, usize) {
        let mut active = 0usize;
        let mut recycle = 0usize;
        let mut favs = 0usize;
        let mut bytes = 0usize;
        for it in &self.items {
            if it.deleted_at.is_some() {
                recycle += 1;
            } else {
                active += 1;
            }
            if it.favorite {
                favs += 1;
            }
            bytes = bytes.saturating_add(it.byte_size());
        }
        (active, recycle, favs, bytes)
    }

    /// Returns a list of all items for controlled export (filtering sensitive items unless requested).
    pub fn export_items(
        &self,
        include_sensitive: bool,
        include_deleted: bool,
    ) -> Vec<ClipboardItem> {
        self.items
            .iter()
            .filter(|it| {
                (include_deleted || it.deleted_at.is_none())
                    && (include_sensitive || !it.is_sensitive)
            })
            .cloned()
            .collect()
    }

    /// Counts active (non-deleted) items.
    fn active_count(&self) -> usize {
        self.items
            .iter()
            .filter(|it| it.deleted_at.is_none())
            .count()
    }

    /// Totals payload byte footprint across active and recycle items.
    fn total_bytes(&self) -> usize {
        self.items
            .iter()
            .map(ClipboardItem::byte_size)
            .fold(0usize, usize::saturating_add)
    }

    /// Finds the oldest evictable non-favorite item.
    ///
    /// When `prefer_recycle_bin` is true, recycle-bin items are evicted before active items.
    fn oldest_evictable_index(&self, prefer_recycle_bin: bool) -> Option<usize> {
        if prefer_recycle_bin {
            if let Some((idx, _)) = self
                .items
                .iter()
                .enumerate()
                .filter(|(_, it)| it.deleted_at.is_some() && !it.favorite)
                .min_by_key(|(_, it)| (it.deleted_at.unwrap_or(0), it.id))
            {
                return Some(idx);
            }
        }
        self.items
            .iter()
            .enumerate()
            .filter(|(_, it)| it.deleted_at.is_none() && !it.favorite)
            .min_by_key(|(_, it)| (it.updated_at, it.id))
            .map(|(idx, _)| idx)
    }

    /// Convenience helper calling `record` with current wall clock time.
    pub fn record_now(
        &mut self,
        payload: ClipboardPayload,
        source_app: Option<String>,
        is_sensitive: bool,
        policy: &ClipboardPolicy,
    ) -> Result<RecordOutcome> {
        self.record(payload, source_app, is_sensitive, policy, unix_now_secs())
    }
}

fn item_matches_query(item: &ClipboardItem, needle: &str, regex: Option<&Regex>) -> bool {
    let matches = |value: &str| match regex {
        Some(re) => re.is_match(value),
        None => value.to_lowercase().contains(needle),
    };
    if item.source_app.as_deref().is_some_and(matches) || item.label.as_deref().is_some_and(matches)
    {
        return true;
    }
    if item.is_sensitive {
        // Never leak sensitive body via search queries; match only metadata.
        return false;
    }
    if matches(&item.preview) {
        return true;
    }
    match &item.payload {
        ClipboardPayload::Text { text, mime } => matches(text) || matches(mime),
        ClipboardPayload::Image { mime, .. } => matches(mime),
        ClipboardPayload::FileRefs { paths, uris } => {
            paths.iter().chain(uris.iter()).any(|p| matches(p))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_recomputes_sensitivity_instead_of_trusting_flag() {
        let now = 1_700_000_000u64;
        let policy_no_sensitive = ClipboardPolicy {
            store_sensitive: false,
            ..ClipboardPolicy::default()
        };
        let secret_text = "password=super_secret_token_123456";
        assert!(PrivacyGuard::looks_sensitive_text(secret_text));

        let payload_secret = ClipboardPayload::Text {
            text: secret_text.to_string(),
            mime: "text/plain".to_string(),
        };
        let forged_secret = ClipboardItem {
            id: 1,
            kind: ClipboardKind::Text,
            digest: payload_secret.content_digest(),
            payload: payload_secret,
            source_app: None,
            created_at: now,
            updated_at: now,
            use_count: 1,
            favorite: false,
            deleted_at: None,
            is_sensitive: false,
            label: None,
            preview: "innocent".to_string(),
        };

        let payload_mime = ClipboardPayload::Text {
            text: "plain value".to_string(),
            mime: "x-kde-passwordManagerHint".to_string(),
        };
        let forged_mime = ClipboardItem {
            id: 2,
            kind: ClipboardKind::Text,
            digest: payload_mime.content_digest(),
            payload: payload_mime,
            source_app: None,
            created_at: now,
            updated_at: now,
            use_count: 1,
            favorite: false,
            deleted_at: None,
            is_sensitive: false,
            label: None,
            preview: "plain value".to_string(),
        };

        let payload_file = ClipboardPayload::FileRefs {
            paths: vec!["/home/user/.ssh/id_ed25519".to_string()],
            uris: vec![],
        };
        let forged_file = ClipboardItem {
            id: 3,
            kind: ClipboardKind::FileRefs,
            digest: payload_file.content_digest(),
            payload: payload_file,
            source_app: None,
            created_at: now,
            updated_at: now,
            use_count: 1,
            favorite: false,
            deleted_at: None,
            is_sensitive: false,
            label: None,
            preview: "key".to_string(),
        };

        let payload_ok = ClipboardPayload::Text {
            text: "hello world".to_string(),
            mime: "text/plain".to_string(),
        };
        let normal_item = ClipboardItem {
            id: 4,
            kind: ClipboardKind::Text,
            digest: payload_ok.content_digest(),
            payload: payload_ok,
            source_app: None,
            created_at: now,
            updated_at: now,
            use_count: 1,
            favorite: false,
            deleted_at: None,
            is_sensitive: false,
            label: None,
            preview: "hello world".to_string(),
        };

        let mut hist = ClipboardHistory::new();
        let imported = hist.import_items(
            vec![forged_secret.clone(), forged_mime, forged_file, normal_item],
            &policy_no_sensitive,
            true,
            now,
        );
        assert!(matches!(imported, Ok(1)));
        assert_eq!(hist.items.len(), 1);
        assert!(hist.items[0].preview.contains("hello world"));

        // Even when store_sensitive is true, forged is_sensitive: false must be corrected to true.
        let policy_allow = ClipboardPolicy {
            store_sensitive: true,
            ..ClipboardPolicy::default()
        };
        let mut hist2 = ClipboardHistory::new();
        let imported2 = hist2.import_items(vec![forged_secret], &policy_allow, true, now);
        assert!(matches!(imported2, Ok(1)));
        assert!(hist2.items[0].is_sensitive);
    }

    #[test]
    fn sensitive_items_expire_after_ttl_even_when_favorited() {
        let now = 1_700_000_000u64;
        let policy = ClipboardPolicy {
            store_sensitive: true,
            sensitive_ttl_secs: 300,
            ..ClipboardPolicy::default()
        };
        let mut hist = ClipboardHistory::new();
        let outcome = hist.record(
            ClipboardPayload::Text {
                text: "password=super_secret_token_123456".to_string(),
                mime: "text/plain".to_string(),
            },
            None,
            true,
            &policy,
            now,
        );
        let Ok(outcome) = outcome else {
            panic!("expected sensitive record to succeed");
        };
        assert!(hist.set_favorite(outcome.item_id, true).is_ok());

        // Still alive just before TTL expires.
        assert_eq!(hist.enforce_limits(&policy, now + 299), 0);
        assert_eq!(hist.items.len(), 1);

        // Disabling TTL keeps the item alive.
        let no_ttl_policy = ClipboardPolicy {
            sensitive_ttl_secs: 0,
            ..policy.clone()
        };
        assert_eq!(hist.enforce_limits(&no_ttl_policy, now + 1000), 0);
        assert_eq!(hist.items.len(), 1);

        // At TTL boundary, even a favorited sensitive item is evicted.
        assert_eq!(hist.enforce_limits(&policy, now + 300), 1);
        assert!(hist.items.is_empty());

        // Existing serialized policies without sensitive_ttl_secs deserialize with the default.
        let mut json = serde_json::to_value(&policy).unwrap_or_default();
        if let Some(obj) = json.as_object_mut() {
            obj.remove("sensitive_ttl_secs");
        }
        let roundtrip: std::result::Result<ClipboardPolicy, _> = serde_json::from_value(json);
        assert_eq!(
            roundtrip.ok().map(|p| p.sensitive_ttl_secs),
            Some(crate::types::DEFAULT_SENSITIVE_TTL_SECS)
        );
    }

    #[test]
    fn next_sensitive_expiry_secs_tracks_earliest_deadline() {
        let now = 1_700_000_000u64;
        let policy = ClipboardPolicy {
            store_sensitive: true,
            sensitive_ttl_secs: 300,
            ..ClipboardPolicy::default()
        };
        let mut hist = ClipboardHistory::new();
        assert_eq!(hist.next_sensitive_expiry_secs(&policy, now), None);

        // Non-sensitive items do not schedule sensitive expiry wakeups.
        assert!(hist
            .record(
                ClipboardPayload::Text {
                    text: "regular note".to_string(),
                    mime: "text/plain".to_string(),
                },
                None,
                false,
                &policy,
                now,
            )
            .is_ok());
        assert_eq!(hist.next_sensitive_expiry_secs(&policy, now), None);

        // First sensitive item at `now`.
        assert!(hist
            .record(
                ClipboardPayload::Text {
                    text: "password=first_secret_value_1234".to_string(),
                    mime: "text/plain".to_string(),
                },
                None,
                true,
                &policy,
                now,
            )
            .is_ok());
        assert_eq!(hist.next_sensitive_expiry_secs(&policy, now), Some(300));
        assert_eq!(
            hist.next_sensitive_expiry_secs(&policy, now + 120),
            Some(180)
        );
        assert_eq!(hist.next_sensitive_expiry_secs(&policy, now + 300), Some(0));
        assert_eq!(hist.next_sensitive_expiry_secs(&policy, now + 999), Some(0));

        // Disabled TTL returns None.
        let no_ttl = ClipboardPolicy {
            sensitive_ttl_secs: 0,
            ..policy.clone()
        };
        assert_eq!(hist.next_sensitive_expiry_secs(&no_ttl, now), None);

        // Adding a newer sensitive item still reports the earliest remaining deadline.
        assert!(hist
            .record(
                ClipboardPayload::Text {
                    text: "password=second_secret_value_5678".to_string(),
                    mime: "text/plain".to_string(),
                },
                None,
                true,
                &policy,
                now + 100,
            )
            .is_ok());
        assert_eq!(
            hist.next_sensitive_expiry_secs(&policy, now + 150),
            Some(150)
        );
    }
}
