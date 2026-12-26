//! Persistent Tantivy full-text inverted index with incremental updates,
//! safe `openat2` ingestion, bounded heap, cancellation, and corrupt recovery.

use crate::error::{Result, SearchError};
use crate::policy::SearchPolicy;
use crate::query::{SearchHit, SearchResult};
use crate::safe_open::read_confined_bytes;
use ltk_core::paths::ensure_private_dir;
use ltk_core::CancellationToken;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tantivy::collector::TopDocs;
use tantivy::directory::MmapDirectory;
use tantivy::query::QueryParser;
use tantivy::schema::{Field, Schema, Value, STORED, STRING, TEXT};
use tantivy::{doc, Index, IndexReader, IndexWriter, ReloadPolicy, Term};

/// Heap budget allocated to the Tantivy index writer (15 MiB — Tantivy minimum safe floor).
pub const WRITER_HEAP_BYTES: usize = 15 * 1024 * 1024;

/// Persistent Tantivy-backed full-text search index.
pub struct FullTextIndex {
    dir: PathBuf,
    index: Index,
    reader: IndexReader,
    f_path: Field,
    f_name: Field,
    f_body: Field,
    f_size: Field,
}

impl FullTextIndex {
    /// Opens an existing index at `dir`, or creates a fresh one.
    ///
    /// If the directory contains a corrupted index, returns `Err(SearchError::CorruptIndex)`.
    pub fn open_or_create(dir: &Path) -> Result<Self> {
        ensure_private_dir(dir).map_err(|e| SearchError::CorruptIndex(e.to_string()))?;

        let mut schema_builder = Schema::builder();
        let f_path = schema_builder.add_text_field("path", STRING | STORED);
        let f_name = schema_builder.add_text_field("name", TEXT | STORED);
        let f_body = schema_builder.add_text_field("body", TEXT | STORED);
        let f_size = schema_builder.add_u64_field("size", STORED);
        let schema = schema_builder.build();

        let mmap_dir = MmapDirectory::open(dir)
            .map_err(|e| SearchError::CorruptIndex(format!("open mmap dir failed: {e}")))?;
        let index = Index::open_or_create(mmap_dir, schema.clone())
            .map_err(|e| SearchError::CorruptIndex(format!("open/create index failed: {e}")))?;

        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()
            .map_err(|e| SearchError::CorruptIndex(format!("reader init failed: {e}")))?;

        Ok(Self {
            dir: dir.to_path_buf(),
            index,
            reader,
            f_path,
            f_name,
            f_body,
            f_size,
        })
    }

    /// Opens an index at `dir`; if corrupted, quarantines/clears the corrupted directory and rebuilds.
    pub fn open_or_recover(dir: &Path) -> Result<(Self, bool)> {
        if let Ok(idx) = Self::open_or_create(dir) {
            if idx.reader.reload().is_ok() {
                return Ok((idx, false));
            }
        }
        let _ = std::fs::remove_dir_all(dir);
        let idx = Self::open_or_create(dir)?;
        Ok((idx, true))
    }

    /// Returns the index directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the number of committed documents currently searchable.
    pub fn doc_count(&self) -> u64 {
        self.reader.searcher().num_docs()
    }

    /// Rebuilds the index from a list of regular files using `openat2`-confined reads.
    ///
    /// Skips binary files (NUL bytes), excluded paths, special files, and files exceeding
    /// `policy.max_content_bytes`.
    pub fn rebuild_from_paths(
        &self,
        policy: &SearchPolicy,
        paths: &[PathBuf],
        cancel: Option<&CancellationToken>,
    ) -> Result<usize> {
        let mut writer = self.new_writer()?;
        writer
            .delete_all_documents()
            .map_err(|e| SearchError::CorruptIndex(format!("delete_all failed: {e}")))?;
        let mut indexed = 0usize;
        for p in paths {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if self.index_single_file(&mut writer, policy, p) {
                indexed += 1;
            }
        }
        self.commit_and_reload(&mut writer)?;
        Ok(indexed)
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
            let term = Term::from_field_text(self.f_path, &p.to_string_lossy());
            writer.delete_term(term);
        }
        let mut updated = 0usize;
        for p in upserts {
            let term = Term::from_field_text(self.f_path, &p.to_string_lossy());
            writer.delete_term(term);
            if self.index_single_file(&mut writer, policy, p) {
                updated += 1;
            }
        }
        self.commit_and_reload(&mut writer)?;
        Ok(updated)
    }

    /// Searches the persistent Tantivy index with policy filtering, pagination, timeout, and cancellation.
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
        if query_text.trim().is_empty() {
            return Ok(SearchResult {
                hits: Vec::new(),
                total_matched: 0,
                truncated: false,
                elapsed_ms: 0,
            });
        }

        let searcher = self.reader.searcher();
        let mut parser = QueryParser::for_index(&self.index, vec![self.f_name, self.f_body]);
        parser.set_conjunction_by_default();
        let query = parser
            .parse_query_lenient(query_text)
            .0;

        let fetch = (offset.saturating_add(limit.clamp(1, policy.max_limit))).saturating_mul(2).max(16);
        let top_docs = searcher
            .search(&query, &TopDocs::with_limit(fetch).order_by_score())
            .map_err(|e| SearchError::CorruptIndex(format!("search failed: {e}")))?;

        let mut filtered: Vec<SearchHit> = Vec::new();
        for (score, addr) in top_docs {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(SearchError::Timeout { timeout_ms });
            }
            let Ok(doc) = searcher.doc::<tantivy::TantivyDocument>(addr) else {
                continue;
            };
            let Some(path_str) = doc.get_first(self.f_path).and_then(|v| v.as_str()) else {
                continue;
            };
            let path = PathBuf::from(path_str);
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

        let total_matched = filtered.len();
        let cap = limit.clamp(1, policy.max_limit);
        let hits: Vec<SearchHit> = filtered.into_iter().skip(offset).take(cap).collect();
        let truncated = offset + hits.len() < total_matched;

        Ok(SearchResult {
            hits,
            total_matched,
            truncated,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    fn new_writer(&self) -> Result<IndexWriter> {
        self.index
            .writer(WRITER_HEAP_BYTES)
            .map_err(|e| SearchError::CorruptIndex(format!("writer init failed: {e}")))
    }

    fn commit_and_reload(&self, writer: &mut IndexWriter) -> Result<()> {
        writer
            .commit()
            .map_err(|e| SearchError::CorruptIndex(format!("commit failed: {e}")))?;
        self.reader
            .reload()
            .map_err(|e| SearchError::CorruptIndex(format!("reload failed: {e}")))?;
        Ok(())
    }

    fn index_single_file(
        &self,
        writer: &mut IndexWriter,
        policy: &SearchPolicy,
        path: &Path,
    ) -> bool {
        let Ok((canon, size, buf, truncated)) =
            read_confined_bytes(policy, path, policy.max_content_bytes)
        else {
            return false;
        };
        if truncated || buf.contains(&0) {
            return false;
        }
        let body = String::from_utf8_lossy(&buf).into_owned();
        let name = canon
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let _ = writer.add_document(doc!(
            self.f_path => canon.to_string_lossy().into_owned(),
            self.f_name => name,
            self.f_body => body,
            self.f_size => size,
        ));
        true
    }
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

    fn tmp_dir(tag: &str) -> PathBuf {
        let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
        let p = std::env::temp_dir().join(format!("ltk-tantivy-{tag}-{nonce}"));
        let _ = std::fs::remove_dir_all(&p);
        assert!(std::fs::create_dir_all(&p).is_ok());
        p
    }

    #[test]
    fn tantivy_indexes_updates_deletes_and_recovers_from_corruption() {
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

        let n = ft.rebuild_from_paths(&policy, &[f1.clone(), f2.clone(), bin], None);
        assert!(matches!(n, Ok(2)), "binary file must be skipped: {n:?}");
        assert_eq!(ft.doc_count(), 2);

        let r1 = ft.search(&policy, "wayland", 0, 10, 2_000, None);
        assert!(r1.is_ok());
        if let Ok(res) = r1 {
            assert_eq!(res.total_matched, 1);
            assert_eq!(res.hits[0].name, "alpha.md");
        }

        // Incremental update + delete.
        assert!(std::fs::write(&f2, "gnome portal updated tantivy token").is_ok());
        assert!(ft.apply_paths(&policy, std::slice::from_ref(&f2), &[f1]).is_ok());
        assert_eq!(ft.doc_count(), 1);
        let r2 = ft.search(&policy, "tantivy", 0, 10, 2_000, None);
        assert!(r2.is_ok_and(|res| res.total_matched == 1 && res.hits[0].name == "beta.txt"));
        let r3 = ft.search(&policy, "wayland", 0, 10, 2_000, None);
        assert!(r3.is_ok_and(|res| res.total_matched == 0));

        // Corrupt meta.json and verify clean recovery.
        assert!(std::fs::write(idx_dir.join("meta.json"), "{corrupt").is_ok());
        let (ft2, was_recovered) = match FullTextIndex::open_or_recover(&idx_dir) {
            Ok(v) => v,
            Err(e) => panic!("recover failed: {e}"),
        };
        assert!(was_recovered);
        assert_eq!(ft2.doc_count(), 0);

        let _ = std::fs::remove_dir_all(&base);
    }
}
