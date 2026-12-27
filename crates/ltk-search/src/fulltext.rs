//! Persistent Tantivy full-text inverted index with:
//! - Ownership marker verification (never deletes foreign directories)
//! - Atomic sibling quarantine recovery (zero `remove_dir_all` on user paths)
//! - Distinct error classification (corruption vs permission denied vs lock conflict vs symlink)
//! - Lossless raw OS path byte storage (`f_path_bytes`) for non-UTF-8 Linux filenames
//! - Bounded query complexity, expanding post-authorization pagination, and revocation purging
//! - Explicit error propagation (zero silent swallows)

use crate::error::{Result, SearchError};
use crate::policy::{
    os_path_bytes, path_from_os_bytes, validate_fulltext_query, SearchPolicy,
    MAX_FULLTEXT_CANDIDATES,
};
use crate::query::{SearchHit, SearchResult};
use crate::safe_open::read_confined_bytes;
use ltk_core::paths::ensure_private_dir;
use ltk_core::{random_hex_id, write_atomic_private, CancellationToken};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tantivy::collector::TopDocs;
use tantivy::directory::MmapDirectory;
use tantivy::query::{AllQuery, QueryParser};
use tantivy::schema::{Field, Schema, Value, INDEXED, STORED, STRING, TEXT};
use tantivy::{doc, Index, IndexReader, IndexWriter, ReloadPolicy, TantivyDocument, Term};

/// Heap budget allocated to the Tantivy index writer (15 MiB — Tantivy minimum safe floor).
pub const WRITER_HEAP_BYTES: usize = 15 * 1024 * 1024;

/// Ownership marker filename placed inside every LTK-managed Tantivy directory.
pub const FULLTEXT_MARKER_FILE: &str = ".ltk-fulltext.marker.json";

/// Current Tantivy index schema version (v2 adds raw `path_bytes` field).
pub const FULLTEXT_SCHEMA_VERSION: u32 = 2;

const MARKER_APP: &str = "linuxtoolkit";
const MARKER_KIND: &str = "tantivy-fulltext";

/// Ownership marker certifying a directory was created and is owned by LinuxToolKit.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FullTextMarker {
    app: String,
    kind: String,
    schema_version: u32,
    created_at_secs: u64,
    instance_id: String,
}

impl FullTextMarker {
    fn new() -> Result<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let instance_id =
            random_hex_id().map_err(|e| SearchError::FullText(format!("rng failed: {e}")))?;
        Ok(Self {
            app: MARKER_APP.to_string(),
            kind: MARKER_KIND.to_string(),
            schema_version: FULLTEXT_SCHEMA_VERSION,
            created_at_secs: now,
            instance_id,
        })
    }

    fn is_valid_owner(&self) -> bool {
        self.app == MARKER_APP && self.kind == MARKER_KIND
    }
}

/// Statistics returned when rebuilding or incrementally updating the full-text index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FullTextBatchStats {
    /// Number of regular files successfully indexed.
    pub indexed: usize,
    /// Number of files skipped (binary, oversized, excluded, unreadable, vanished).
    pub skipped: usize,
    /// Number of hard writer/document errors encountered.
    pub errors: usize,
}

/// Persistent Tantivy-backed full-text search index.
pub struct FullTextIndex {
    dir: PathBuf,
    index: Index,
    reader: IndexReader,
    f_path: Field,
    f_path_bytes: Field,
    f_name: Field,
    f_body: Field,
    f_size: Field,
    last_quarantine: Option<PathBuf>,
}

impl FullTextIndex {
    /// Validates directory ownership/safety without touching any files.
    ///
    /// - Rejects symlinks (`SymlinkRejected`) and non-directory files (`ForeignDirectory`).
    /// - Rejects permission errors (`PermissionDenied`) without treating them as corruption.
    /// - Rejects non-empty directories lacking a valid LTK ownership marker (`ForeignDirectory`).
    fn inspect_dir(dir: &Path) -> Result<DirState> {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SearchError::SymlinkRejected(dir.to_path_buf()));
                }
                if !meta.is_dir() {
                    return Err(SearchError::ForeignDirectory(dir.to_path_buf()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(DirState::Missing);
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(SearchError::PermissionDenied {
                    path: dir.to_path_buf(),
                    source: err,
                });
            }
            Err(source) => {
                return Err(SearchError::Io {
                    path: dir.to_path_buf(),
                    source,
                });
            }
        }

        let marker_path = dir.join(FULLTEXT_MARKER_FILE);
        match std::fs::symlink_metadata(&marker_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SearchError::SymlinkRejected(marker_path));
                }
                let raw = std::fs::read(&marker_path)
                    .map_err(|source| classify_io_error(&marker_path, source))?;
                let marker: FullTextMarker = serde_json::from_slice(&raw)
                    .map_err(|_| SearchError::ForeignDirectory(dir.to_path_buf()))?;
                if !marker.is_valid_owner() {
                    return Err(SearchError::ForeignDirectory(dir.to_path_buf()));
                }
                if marker.schema_version != FULLTEXT_SCHEMA_VERSION {
                    return Ok(DirState::OwnedIncompatible(marker.schema_version));
                }
                return Ok(DirState::OwnedCurrent);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => return Err(classify_io_error(&marker_path, source)),
        }

        // No marker present: only allow if the directory is completely empty!
        let mut entries =
            std::fs::read_dir(dir).map_err(|source| classify_io_error(dir, source))?;
        if entries.next().is_some() {
            return Err(SearchError::ForeignDirectory(dir.to_path_buf()));
        }
        Ok(DirState::Empty)
    }

    fn build_schema() -> (Schema, Field, Field, Field, Field, Field) {
        let mut schema_builder = Schema::builder();
        let f_path = schema_builder.add_text_field("path", STRING | STORED);
        let f_path_bytes = schema_builder.add_bytes_field("path_bytes", INDEXED | STORED);
        let f_name = schema_builder.add_text_field("name", TEXT | STORED);
        let f_body = schema_builder.add_text_field("body", TEXT | STORED);
        let f_size = schema_builder.add_u64_field("size", STORED);
        (
            schema_builder.build(),
            f_path,
            f_path_bytes,
            f_name,
            f_body,
            f_size,
        )
    }

    /// Opens an existing LTK-owned index at `dir`, or creates a fresh one in a missing/empty dir.
    ///
    /// Never deletes files or modifies foreign directories.
    pub fn open_or_create(dir: &Path) -> Result<Self> {
        let state = Self::inspect_dir(dir)?;
        if let DirState::OwnedIncompatible(ver) = state {
            return Err(SearchError::CorruptIndex(format!(
                "incompatible full-text schema_version {ver} (expected {FULLTEXT_SCHEMA_VERSION})"
            )));
        }
        let needs_marker = matches!(state, DirState::Missing | DirState::Empty);

        ensure_private_dir(dir).map_err(|e| map_core_dir_error(dir, e))?;
        if needs_marker {
            let marker = FullTextMarker::new()?;
            let bytes = serde_json::to_vec_pretty(&marker)?;
            write_atomic_private(&dir.join(FULLTEXT_MARKER_FILE), &bytes)
                .map_err(|e| map_core_dir_error(dir, e))?;
        }

        let (schema, f_path, f_path_bytes, f_name, f_body, f_size) = Self::build_schema();
        let mmap_dir =
            MmapDirectory::open(dir).map_err(|e| classify_tantivy_open_err(dir, &e.to_string()))?;
        let index = Index::open_or_create(mmap_dir, schema)
            .map_err(|e| classify_tantivy_open_err(dir, &e.to_string()))?;
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()
            .map_err(|e| classify_tantivy_open_err(dir, &e.to_string()))?;

        Ok(Self {
            dir: dir.to_path_buf(),
            index,
            reader,
            f_path,
            f_path_bytes,
            f_name,
            f_body,
            f_size,
            last_quarantine: None,
        })
    }

    /// Safely opens an LTK-owned index at `dir`; on genuine corruption or schema mismatch
    /// of an **owned** directory, atomically **quarantines** the old directory to a sibling
    /// `.corrupt-<ts>-<nonce>` directory and creates a fresh index.
    ///
    /// **Never** invokes `remove_dir_all` on user paths. Refuses symlinks, foreign non-empty
    /// directories, permission errors, and lock conflicts with explicit errors.
    pub fn open_or_recover(dir: &Path) -> Result<(Self, bool)> {
        let state = Self::inspect_dir(dir)?;
        let should_quarantine = match state {
            DirState::OwnedIncompatible(_) => true,
            DirState::Missing | DirState::Empty | DirState::OwnedCurrent => false,
        };

        if !should_quarantine {
            match Self::open_or_create(dir) {
                Ok(idx) => {
                    if let Err(err) = idx.reader.reload() {
                        let mapped = classify_tantivy_open_err(dir, &err.to_string());
                        if !matches!(mapped, SearchError::CorruptIndex(_)) {
                            return Err(mapped);
                        }
                        // Only proceed to quarantine if ownership marker is valid.
                    } else {
                        return Ok((idx, false));
                    }
                }
                Err(err @ SearchError::CorruptIndex(_)) => {
                    // Only quarantine if dir already had a valid LTK ownership marker!
                    if !matches!(state, DirState::OwnedCurrent) {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }

        // Quarantine verified LTK-owned directory by atomic rename (never delete!).
        let quarantine_path = quarantine_dir(dir)?;
        tracing::warn!(
            dir = %dir.display(),
            quarantined_to = %quarantine_path.display(),
            "quarantined corrupt or incompatible LTK full-text index directory"
        );
        let mut fresh = Self::open_or_create(dir)?;
        fresh.last_quarantine = Some(quarantine_path);
        Ok((fresh, true))
    }

    /// Returns the index directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the sibling quarantine path if this handle recovered from corruption.
    pub fn last_quarantine_path(&self) -> Option<&Path> {
        self.last_quarantine.as_deref()
    }

    /// Returns the number of committed documents currently searchable.
    pub fn doc_count(&self) -> u64 {
        self.reader.searcher().num_docs()
    }

    /// Reloads the reader explicitly (surfacing errors).
    pub fn reload(&self) -> Result<()> {
        self.reader
            .reload()
            .map_err(|e| SearchError::FullText(format!("reader reload failed: {e}")))
    }

    /// Rebuilds the index from a list of regular files using `openat2`-confined reads.
    ///
    /// Propagates lock conflicts, cancellation, commit failures, and document add failures.
    pub fn rebuild_from_paths(
        &self,
        policy: &SearchPolicy,
        paths: &[PathBuf],
        cancel: Option<&CancellationToken>,
    ) -> Result<usize> {
        Ok(self
            .rebuild_from_paths_stats(policy, paths, cancel)?
            .indexed)
    }

    /// Rebuilds the index and returns detailed indexed/skipped/error counts.
    pub fn rebuild_from_paths_stats(
        &self,
        policy: &SearchPolicy,
        paths: &[PathBuf],
        cancel: Option<&CancellationToken>,
    ) -> Result<FullTextBatchStats> {
        let mut writer = self.new_writer()?;
        writer
            .delete_all_documents()
            .map_err(|e| SearchError::FullText(format!("delete_all failed: {e}")))?;
        let mut stats = FullTextBatchStats::default();
        for p in paths {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            match self.index_single_file(&mut writer, policy, p)? {
                true => stats.indexed += 1,
                false => stats.skipped += 1,
            }
        }
        self.commit_and_reload(&mut writer)?;
        Ok(stats)
    }

    /// Incrementally upserts or removes the given paths and commits once.
    pub fn apply_paths(
        &self,
        policy: &SearchPolicy,
        upserts: &[PathBuf],
        removals: &[PathBuf],
    ) -> Result<usize> {
        if upserts.is_empty() && removals.is_empty() {
            return Ok(0);
        }
        let mut writer = self.new_writer()?;
        for p in removals {
            self.delete_path_terms(&mut writer, p);
        }
        let mut updated = 0usize;
        for p in upserts {
            self.delete_path_terms(&mut writer, p);
            if self.index_single_file(&mut writer, policy, p)? {
                updated += 1;
            }
        }
        self.commit_and_reload(&mut writer)?;
        Ok(updated)
    }

    /// Physically deletes any committed documents that violate `policy`
    /// (revoked roots, newly excluded directories, disallowed network mounts).
    pub fn purge_unauthorized(&self, policy: &SearchPolicy) -> Result<usize> {
        let searcher = self.reader.searcher();
        let total_docs = searcher.num_docs() as usize;
        if total_docs == 0 {
            return Ok(0);
        }

        let mut to_delete: Vec<Vec<u8>> = Vec::new();
        let docs = searcher
            .search(&AllQuery, &TopDocs::with_limit(total_docs).order_by_score())
            .map_err(|e| SearchError::FullText(format!("purge scan failed: {e}")))?;

        for (_score, addr) in docs {
            let doc: TantivyDocument = searcher
                .doc(addr)
                .map_err(|e| SearchError::FullText(format!("purge doc read failed: {e}")))?;
            let path_bytes =
                if let Some(b) = doc.get_first(self.f_path_bytes).and_then(|v| v.as_bytes()) {
                    b.to_vec()
                } else if let Some(s) = doc.get_first(self.f_path).and_then(|v| v.as_str()) {
                    s.as_bytes().to_vec()
                } else {
                    continue;
                };
            let path = path_from_os_bytes(&path_bytes);
            if !policy.is_within_authorized_roots(&path)
                || policy.is_excluded(&path)
                || policy.is_disallowed_network_mount(&path)
            {
                to_delete.push(path_bytes);
            }
        }

        if to_delete.is_empty() {
            return Ok(0);
        }

        let mut writer = self.new_writer()?;
        for raw in &to_delete {
            writer.delete_term(Term::from_field_bytes(self.f_path_bytes, raw));
        }
        self.commit_and_reload(&mut writer)?;
        Ok(to_delete.len())
    }

    /// Searches the persistent Tantivy index with query-complexity bounds, expanding
    /// post-authorization candidate fetch, exact authorized totals (up to
    /// [`MAX_FULLTEXT_CANDIDATES`]), timeout, and cooperative cancellation.
    pub fn search(
        &self,
        policy: &SearchPolicy,
        query_text: &str,
        offset: usize,
        limit: usize,
        timeout_ms: u64,
        cancel: Option<&CancellationToken>,
    ) -> Result<SearchResult> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms.max(1));
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let term_count = validate_fulltext_query(query_text)?;
        if term_count == 0 {
            return Ok(SearchResult {
                hits: Vec::new(),
                total_matched: 0,
                total_is_exact: true,
                truncated: false,
                elapsed_ms: 0,
            });
        }

        let safe_offset = policy.clamp_offset(offset);
        let safe_limit = policy.clamp_limit(Some(limit));
        let target_needed = safe_offset.saturating_add(safe_limit).saturating_add(1);

        let searcher = self.reader.searcher();
        let mut parser = QueryParser::for_index(&self.index, vec![self.f_name, self.f_body]);
        parser.set_conjunction_by_default();
        let query = parser.parse_query_lenient(query_text).0;

        // Expanding window ensures revoked/excluded high-score docs never starve authorized pages,
        // while staying strictly bounded by MAX_FULLTEXT_CANDIDATES.
        let mut window = target_needed
            .saturating_mul(2)
            .clamp(256, MAX_FULLTEXT_CANDIDATES);
        let mut filtered: Vec<SearchHit> = Vec::new();
        let total_is_exact;

        loop {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(SearchError::Timeout { timeout_ms });
            }

            let top_docs = searcher
                .search(&query, &TopDocs::with_limit(window).order_by_score())
                .map_err(|e| SearchError::FullText(format!("search failed: {e}")))?;
            let fetched_len = top_docs.len();
            filtered.clear();

            for (score, addr) in top_docs {
                if cancel.is_some_and(CancellationToken::is_cancelled) {
                    return Err(SearchError::Cancelled);
                }
                if Instant::now() >= deadline {
                    return Err(SearchError::Timeout { timeout_ms });
                }
                let doc: TantivyDocument = match searcher.doc(addr) {
                    Ok(d) => d,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed reading Tantivy document during search");
                        continue;
                    }
                };
                let path =
                    if let Some(b) = doc.get_first(self.f_path_bytes).and_then(|v| v.as_bytes()) {
                        path_from_os_bytes(b)
                    } else if let Some(s) = doc.get_first(self.f_path).and_then(|v| v.as_str()) {
                        PathBuf::from(s)
                    } else {
                        continue;
                    };
                if !policy.is_within_authorized_roots(&path)
                    || policy.is_excluded(&path)
                    || policy.is_disallowed_network_mount(&path)
                {
                    continue;
                }
                let name = doc
                    .get_first(self.f_name)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let size = doc
                    .get_first(self.f_size)
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let snippet = doc
                    .get_first(self.f_body)
                    .and_then(|v| v.as_str())
                    .and_then(|b| extract_snippet(b, query_text));

                filtered.push(SearchHit {
                    path,
                    name,
                    is_dir: false,
                    size,
                    score: (score * 100.0) as i32,
                    snippet,
                });
            }

            if fetched_len < window {
                // Saw every single matching document in the index!
                total_is_exact = true;
                break;
            }
            if window >= MAX_FULLTEXT_CANDIDATES {
                total_is_exact = false;
                break;
            }
            // If we haven't filled the requested page (or want exact count up to cap), double window.
            if filtered.len() < target_needed || window < 1024 {
                window = window.saturating_mul(2).min(MAX_FULLTEXT_CANDIDATES);
            } else {
                total_is_exact = false;
                break;
            }
        }

        let total_matched = filtered.len();
        let hits: Vec<SearchHit> = filtered
            .into_iter()
            .skip(safe_offset)
            .take(safe_limit)
            .collect();
        let truncated = !total_is_exact || safe_offset.saturating_add(hits.len()) < total_matched;

        Ok(SearchResult {
            hits,
            total_matched,
            total_is_exact,
            truncated,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    fn delete_path_terms(&self, writer: &mut IndexWriter, path: &Path) {
        let raw = os_path_bytes(path);
        writer.delete_term(Term::from_field_bytes(self.f_path_bytes, raw));
    }

    fn new_writer(&self) -> Result<IndexWriter> {
        self.index
            .writer(WRITER_HEAP_BYTES)
            .map_err(|e| classify_tantivy_open_err(&self.dir, &e.to_string()))
    }

    fn commit_and_reload(&self, writer: &mut IndexWriter) -> Result<()> {
        writer
            .commit()
            .map_err(|e| SearchError::FullText(format!("commit failed: {e}")))?;
        self.reader
            .reload()
            .map_err(|e| SearchError::FullText(format!("reload failed: {e}")))?;
        Ok(())
    }

    fn index_single_file(
        &self,
        writer: &mut IndexWriter,
        policy: &SearchPolicy,
        path: &Path,
    ) -> Result<bool> {
        let (canon, size, buf, truncated) =
            match read_confined_bytes(policy, path, policy.max_content_bytes) {
                Ok(v) => v,
                Err(
                    SearchError::ExcludedPath(_)
                    | SearchError::UnauthorizedPath(_)
                    | SearchError::PermissionDenied { .. }
                    | SearchError::Io { .. },
                ) => return Ok(false),
                Err(other) => return Err(other),
            };
        if truncated || buf.contains(&0) {
            return Ok(false);
        }
        let body = String::from_utf8_lossy(&buf).into_owned();
        let name = canon
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let raw_path = os_path_bytes(&canon).to_vec();
        writer
            .add_document(doc!(
                self.f_path => canon.to_string_lossy().into_owned(),
                self.f_path_bytes => raw_path,
                self.f_name => name,
                self.f_body => body,
                self.f_size => size,
            ))
            .map_err(|e| {
                SearchError::FullText(format!("add_document failed for {}: {e}", canon.display()))
            })?;
        Ok(true)
    }
}

enum DirState {
    Missing,
    Empty,
    OwnedCurrent,
    OwnedIncompatible(u32),
}

fn classify_io_error(path: &Path, source: std::io::Error) -> SearchError {
    if source.kind() == std::io::ErrorKind::PermissionDenied {
        SearchError::PermissionDenied {
            path: path.to_path_buf(),
            source,
        }
    } else {
        SearchError::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

fn map_core_dir_error(path: &Path, err: ltk_core::CoreError) -> SearchError {
    if let ltk_core::CoreError::Io { source, .. } = err {
        classify_io_error(path, source)
    } else {
        SearchError::FullText(err.to_string())
    }
}

fn classify_tantivy_open_err(dir: &Path, msg: &str) -> SearchError {
    let lower = msg.to_lowercase();
    if lower.contains("lock") || lower.contains("busy") || lower.contains("already acquired") {
        SearchError::IndexLockConflict(dir.to_path_buf())
    } else if lower.contains("permission denied")
        || lower.contains("eacces")
        || lower.contains("eperm")
    {
        SearchError::PermissionDenied {
            path: dir.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg.to_string()),
        }
    } else {
        SearchError::CorruptIndex(msg.to_string())
    }
}

fn quarantine_dir(dir: &Path) -> Result<PathBuf> {
    let parent = dir
        .parent()
        .ok_or_else(|| SearchError::ForeignDirectory(dir.to_path_buf()))?;
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tantivy");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let nonce = random_hex_id().map_err(|e| SearchError::FullText(format!("rng failed: {e}")))?;
    let dest = parent.join(format!(".{name}.corrupt-{ts}-{}", &nonce[..12]));
    std::fs::rename(dir, &dest).map_err(|source| classify_io_error(dir, source))?;
    Ok(dest)
}

fn extract_snippet(body: &str, query_text: &str) -> Option<String> {
    let first_term = query_text
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_lowercase();
    if first_term.is_empty() {
        return None;
    }
    for line in body.lines() {
        if line.to_lowercase().contains(&first_term) {
            return Some(line.trim().chars().take(160).collect());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nonce = random_hex_id().unwrap_or_else(|_| "0".to_string());
        let p = std::env::temp_dir().join(format!("ltk-tantivy-{tag}-{nonce}"));
        let _ = std::fs::remove_dir_all(&p);
        assert!(std::fs::create_dir_all(&p).is_ok());
        p
    }

    #[test]
    fn tantivy_indexes_updates_deletes_and_quarantines_corruption() {
        let base = tmp_dir("crud");
        let root = base.join("docs");
        let idx_dir = base.join("tantivy_idx");
        assert!(std::fs::create_dir_all(&root).is_ok());
        let f1 = root.join("alpha.md");
        let f2 = root.join("beta.txt");
        let bin = root.join("bin.dat");
        assert!(std::fs::write(&f1, "rustacean systems programming wayland").is_ok());
        assert!(std::fs::write(&f2, "gnome desktop portal architecture").is_ok());
        assert!(std::fs::write(&bin, b"wayland\x00binary").is_ok());

        let policy = SearchPolicy::from_roots(vec![root.clone()], &PrivacyConfig::default());
        let (ft, recovered) = match FullTextIndex::open_or_recover(&idx_dir) {
            Ok(v) => v,
            Err(e) => panic!("open failed: {e}"),
        };
        assert!(!recovered);
        assert!(idx_dir.join(FULLTEXT_MARKER_FILE).exists());

        let n = ft.rebuild_from_paths(&policy, &[f1.clone(), f2.clone(), bin], None);
        assert!(matches!(n, Ok(2)), "binary file must be skipped: {n:?}");
        assert_eq!(ft.doc_count(), 2);

        let r1 = ft.search(&policy, "wayland", 0, 10, 2_000, None);
        assert!(r1.is_ok_and(|res| res.total_matched == 1
            && res.total_is_exact
            && res.hits[0].name == "alpha.md"));

        // Incremental update + delete.
        assert!(std::fs::write(&f2, "gnome portal updated tantivy token").is_ok());
        assert!(ft
            .apply_paths(&policy, std::slice::from_ref(&f2), &[f1])
            .is_ok());
        assert_eq!(ft.doc_count(), 1);
        assert!(ft
            .search(&policy, "tantivy", 0, 10, 2_000, None)
            .is_ok_and(|res| res.total_matched == 1 && res.hits[0].name == "beta.txt"));
        assert!(ft
            .search(&policy, "wayland", 0, 10, 2_000, None)
            .is_ok_and(|res| res.total_matched == 0));

        // Corrupt meta.json -> MUST quarantine (not wipe!) and recover cleanly.
        assert!(std::fs::write(idx_dir.join("meta.json"), "{corrupt").is_ok());
        let (ft2, was_recovered) = match FullTextIndex::open_or_recover(&idx_dir) {
            Ok(v) => v,
            Err(e) => panic!("recover failed: {e}"),
        };
        assert!(was_recovered);
        let qpath = ft2.last_quarantine_path().map(Path::to_path_buf);
        assert!(qpath.as_ref().is_some_and(|p| p.join("meta.json").exists()));
        assert_eq!(ft2.doc_count(), 0);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_foreign_dir_symlink_dir_permission_denied_and_lock_conflict() {
        let base = tmp_dir("safety");

        // 1. Non-empty foreign directory without marker must NEVER be deleted.
        let foreign = base.join("user_docs");
        assert!(std::fs::create_dir_all(&foreign).is_ok());
        let user_file = foreign.join("important.txt");
        assert!(std::fs::write(&user_file, "do not delete me").is_ok());
        assert!(matches!(
            FullTextIndex::open_or_recover(&foreign),
            Err(SearchError::ForeignDirectory(_))
        ));
        assert_eq!(
            std::fs::read_to_string(&user_file).unwrap_or_default(),
            "do not delete me"
        );

        // 2. Symlink pointing to a directory must be rejected.
        let link = base.join("idx_symlink");
        assert!(std::os::unix::fs::symlink(&foreign, &link).is_ok());
        assert!(matches!(
            FullTextIndex::open_or_recover(&link),
            Err(SearchError::SymlinkRejected(_))
        ));
        assert!(user_file.exists());

        // 3. Permission denied directory must be reported explicitly (not corrupt).
        let locked_parent = base.join("locked_parent");
        assert!(std::fs::create_dir_all(&locked_parent).is_ok());
        let nested = locked_parent.join("idx");
        assert!(
            std::fs::set_permissions(&locked_parent, std::fs::Permissions::from_mode(0o000))
                .is_ok()
        );
        if rustix::process::geteuid().as_raw() != 0 {
            assert!(matches!(
                FullTextIndex::open_or_recover(&nested),
                Err(SearchError::PermissionDenied { .. })
            ));
        }
        let _ = std::fs::set_permissions(&locked_parent, std::fs::Permissions::from_mode(0o700));

        // 4. Writer lock conflict returned cleanly when another writer holds Tantivy lock.
        let owned = base.join("owned_idx");
        let (ft, _) = match FullTextIndex::open_or_recover(&owned) {
            Ok(v) => v,
            Err(e) => panic!("open owned failed: {e}"),
        };
        let _writer1 = match ft.new_writer() {
            Ok(w) => w,
            Err(e) => panic!("first writer failed: {e}"),
        };
        assert!(matches!(
            ft.new_writer(),
            Err(SearchError::IndexLockConflict(_))
        ));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn pagination_revocation_purge_and_non_utf8_filename_work() {
        let base = tmp_dir("pag");
        let root_a = base.join("a");
        let root_b = base.join("b");
        let secret = root_a.join("secret");
        let idx_dir = base.join("idx");
        assert!(std::fs::create_dir_all(&secret).is_ok());
        assert!(std::fs::create_dir_all(&root_b).is_ok());

        let mut paths = Vec::new();
        for i in 0..30 {
            let p = root_a.join(format!("doc_{i:02}.txt"));
            assert!(std::fs::write(&p, format!("sharedterm alpha line {i}")).is_ok());
            paths.push(p);
        }
        let s_file = secret.join("s.txt");
        assert!(std::fs::write(&s_file, "sharedterm secret leaked token").is_ok());
        paths.push(s_file.clone());
        let b_file = root_b.join("b.txt");
        assert!(std::fs::write(&b_file, "sharedterm revoked root").is_ok());
        paths.push(b_file.clone());

        // Non-UTF-8 filename.
        let non_utf8_name = std::ffi::OsString::from_vec(b"nonutf8_\xff_doc.txt".to_vec());
        let non_utf8_path = root_a.join(&non_utf8_name);
        assert!(std::fs::write(&non_utf8_path, "sharedterm nonutf8marker").is_ok());
        paths.push(non_utf8_path.clone());

        let wide = SearchPolicy::from_roots(
            vec![root_a.clone(), root_b.clone()],
            &PrivacyConfig::default(),
        );
        let (ft, _) = match FullTextIndex::open_or_recover(&idx_dir) {
            Ok(v) => v,
            Err(e) => panic!("open failed: {e}"),
        };
        assert!(ft.rebuild_from_paths(&wide, &paths, None).is_ok());
        assert_eq!(ft.doc_count(), 33);

        // Exact authorized total before revocation.
        let page1 = ft.search(&wide, "sharedterm", 0, 10, 2_000, None);
        assert!(page1.is_ok_and(|r| r.total_matched == 33
            && r.total_is_exact
            && r.hits.len() == 10
            && r.truncated));

        // Revoke root_b and exclude secret -> search must hide immediately, purge deletes physically.
        let privacy = PrivacyConfig {
            excluded_dirs: vec![secret.to_string_lossy().to_string()],
            ..PrivacyConfig::default()
        };
        let narrow = SearchPolicy::from_roots(vec![root_a.clone()], &privacy);
        let filtered = ft.search(&narrow, "sharedterm", 0, 10, 2_000, None);
        assert!(filtered.is_ok_and(|r| r.total_matched == 31 && r.total_is_exact && r.truncated));

        let purged = ft.purge_unauthorized(&narrow);
        assert!(
            matches!(purged, Ok(2)),
            "expected 2 purged docs, got {purged:?}"
        );
        assert_eq!(ft.doc_count(), 31);

        // Delete non-UTF-8 file cleanly using raw path bytes.
        assert!(ft
            .apply_paths(&narrow, &[], std::slice::from_ref(&non_utf8_path))
            .is_ok());
        assert_eq!(ft.doc_count(), 30);
        assert!(ft
            .search(&narrow, "nonutf8marker", 0, 5, 2_000, None)
            .is_ok_and(|r| r.total_matched == 0));

        let _ = std::fs::remove_dir_all(&base);
    }
}
