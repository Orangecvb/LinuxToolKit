//! Persistent clipboard history manager with deduplication, search, favorites,
//! recycle bin, capacity/retention eviction, and permission-revocation purging.

use crate::error::{ClipboardError, Result};
use crate::types::{
    unix_now_secs, ClipboardItem, ClipboardItemSummary, ClipboardPayload, ClipboardPolicy,
    HistoryQuery, HistorySearchResult, MAX_QUERY_LIMIT, MAX_QUERY_OFFSET,
};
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
#[derive(Debug, Default)]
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
        HistorySnapshot {
            schema_version: 1,
            next_id: self.next_id,
            items: self.items.clone(),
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
            item.preview = item.payload.safe_preview(item.is_sensitive);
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
        let preview = payload.safe_preview(is_sensitive);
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
    pub fn search(&self, q: &HistoryQuery) -> HistorySearchResult {
        let needle = q.query.trim().to_lowercase();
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
                item_matches_query(item, &needle)
            })
            .collect();

        // Sort newest updated first, tie-break by highest ID.
        matched.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then_with(|| b.id.cmp(&a.id)));

        let total_matched = matched.len();
        let page: Vec<ClipboardItemSummary> = matched
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(ClipboardItemSummary::from)
            .collect();
        let truncated = offset.saturating_add(page.len()) < total_matched;

        HistorySearchResult {
            items: page,
            total_matched,
            truncated,
            offset,
            limit,
        }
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
            .max_by(|a, b| a.updated_at.cmp(&b.updated_at).then_with(|| a.id.cmp(&b.id)))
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

    /// Enforces recycle-bin retention, active retention, `max_items`, and `max_total_bytes`.
    ///
    /// Favorited items are protected from automatic expiration and capacity eviction.
    pub fn enforce_limits(&mut self, policy: &ClipboardPolicy, now: u64) -> usize {
        let mut evicted = 0usize;

        // 1. Expire recycle bin entries past recycle_retention_secs.
        let mut kept = Vec::with_capacity(self.items.len());
        for mut item in self.items.drain(..) {
            let expired_bin = item
                .deleted_at
                .is_some_and(|ts| now.saturating_sub(ts) > policy.recycle_retention_secs);
            let expired_active = item.deleted_at.is_none()
                && !item.favorite
                && now.saturating_sub(item.updated_at) > policy.retention_secs;
            if expired_bin || expired_active {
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
    pub fn export_items(&self, include_sensitive: bool, include_deleted: bool) -> Vec<ClipboardItem> {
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
        self.items.iter().filter(|it| it.deleted_at.is_none()).count()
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

fn item_matches_query(item: &ClipboardItem, needle: &str) -> bool {
    if item.is_sensitive {
        // Never leak sensitive body via search queries; match only source app or literal placeholder.
        return item
            .source_app
            .as_deref()
            .is_some_and(|s| s.to_lowercase().contains(needle));
    }
    if item
        .source_app
        .as_deref()
        .is_some_and(|s| s.to_lowercase().contains(needle))
    {
        return true;
    }
    if item.preview.to_lowercase().contains(needle) {
        return true;
    }
    match &item.payload {
        ClipboardPayload::Text { text, mime } => {
            text.to_lowercase().contains(needle) || mime.to_lowercase().contains(needle)
        }
        ClipboardPayload::Image { mime, .. } => mime.to_lowercase().contains(needle),
        ClipboardPayload::FileRefs { paths, uris } => paths
            .iter()
            .chain(uris.iter())
            .any(|p| p.to_lowercase().contains(needle)),
    }
}
