//! Query execution directly over the compact `FileIndex` arena plus Tantivy full-text routing.

use crate::error::{Result, SearchError};
use crate::fulltext::FullTextIndex;
use crate::index::FileIndex;
use crate::policy::{validate_fulltext_query, SearchPolicy, MAX_QUERY_LEN};
use crate::safe_open::read_confined_bytes;
use ltk_core::CancellationToken;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn default_true() -> bool {
    true
}

/// Search matching mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    /// Case-insensitive substring match against filename.
    Filename,
    /// Case-insensitive substring match against full path.
    Path,
    /// Ranked fuzzy subsequence match against filename.
    Fuzzy,
    /// Full-text content search (uses Tantivy persistent index when available).
    Content,
}

/// Parameters for a search query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchQuery {
    /// Query text.
    pub text: String,
    /// Matching mode.
    pub mode: SearchMode,
    /// Zero-based pagination offset.
    #[serde(default)]
    pub offset: usize,
    /// Optional page size (clamped to `policy.max_limit`).
    pub limit: Option<usize>,
    /// Optional per-query timeout override in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    2_000
}

/// Single ranked search result hit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    /// Absolute canonical path.
    pub path: PathBuf,
    /// Display basename.
    pub name: String,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// File size in bytes.
    pub size: u64,
    /// Relevance score (higher is better).
    pub score: i32,
    /// Optional short snippet for content matches.
    pub snippet: Option<String>,
}

/// Paginated search result envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    /// Returned page of hits.
    pub hits: Vec<SearchHit>,
    /// Total authorized hits matched (exact when `total_is_exact` is true).
    pub total_matched: usize,
    /// Whether `total_matched` is exact or a lower bound due to candidate cap.
    #[serde(default = "default_true")]
    pub total_is_exact: bool,
    /// Whether more hits exist beyond `offset + hits.len()` or candidate cap was hit.
    pub truncated: bool,
    /// Elapsed wall-clock time in milliseconds.
    pub elapsed_ms: u64,
}

/// Checks that a daemon SearchFiles response has the legacy search schema.
pub fn is_legacy_search_result_json(json: &str) -> bool {
    serde_json::from_str::<SearchResult>(json).is_ok()
}

// Sort in display order. BinaryHeap exposes the greatest element, so its root
// is the worst retained candidate, including the path tie-breaker.
struct RankedHit<'a> {
    path: &'a Path,
    name: &'a [u8],
    is_dir: bool,
    size: u64,
    score: i32,
    snippet: Option<String>,
}

impl PartialEq for RankedHit<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for RankedHit<'_> {}

impl PartialOrd for RankedHit<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RankedHit<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .score
            .cmp(&self.score)
            .then_with(|| self.path.cmp(other.path))
    }
}

impl From<RankedHit<'_>> for SearchHit {
    fn from(hit: RankedHit<'_>) -> Self {
        Self {
            path: hit.path.to_path_buf(),
            name: String::from_utf8_lossy(hit.name).into_owned(),
            is_dir: hit.is_dir,
            size: hit.size,
            score: hit.score,
            snippet: hit.snippet,
        }
    }
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if needle_lower.len() > haystack.len() {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - needle_lower.len() + 1;
    let mut i = 0;
    while i < limit {
        if haystack[i].to_ascii_lowercase() == first {
            let mut matched = true;
            for j in 1..needle_lower.len() {
                if haystack[i + j].to_ascii_lowercase() != needle_lower[j] {
                    matched = false;
                    break;
                }
            }
            if matched {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Zero-allocation fuzzy subsequence scorer over ASCII-lowercased bytes (`None` if unmatched).
#[inline]
pub fn fuzzy_score_bytes(needle_lower: &[u8], haystack: &[u8]) -> Option<i32> {
    if needle_lower.is_empty() {
        return Some(0);
    }
    let mut score = 0i32;
    let mut prev_match: Option<usize> = None;
    let mut h_idx = 0usize;

    for &nc in needle_lower {
        let mut found = None;
        while h_idx < haystack.len() {
            if haystack[h_idx].to_ascii_lowercase() == nc {
                found = Some(h_idx);
                h_idx += 1;
                break;
            }
            h_idx += 1;
        }
        let idx = found?;
        score += 10;
        if idx == 0 {
            score += 15;
        }
        if let Some(prev) = prev_match {
            let step = idx - prev;
            if step == 1 {
                score += 12;
            } else {
                score -= (step as i32).min(12);
            }
        }
        if idx > 0 && matches!(haystack[idx - 1], b'_' | b'-' | b'.' | b'/' | b' ') {
            score += 6;
        }
        prev_match = Some(idx);
    }
    score -= (haystack.len() as i32).min(60) / 3;
    Some(score)
}

/// Computes a Unicode-aware fuzzy subsequence match score (`None` if unmatched).
pub fn fuzzy_score(needle_lower: &str, haystack_lower: &str) -> Option<i32> {
    if needle_lower.is_ascii() && haystack_lower.is_ascii() {
        return fuzzy_score_bytes(needle_lower.as_bytes(), haystack_lower.as_bytes());
    }
    if needle_lower.is_empty() {
        return Some(0);
    }
    let mut score = 0i32;
    let mut prev_match: Option<usize> = None;
    let mut hay_chars = haystack_lower.char_indices();

    for nc in needle_lower.chars() {
        let mut matched = None;
        for (idx, hc) in hay_chars.by_ref() {
            if hc == nc {
                matched = Some(idx);
                break;
            }
        }
        let idx = matched?;
        score += 10;
        if idx == 0 {
            score += 15;
        }
        if let Some(prev) = prev_match {
            let step = idx.saturating_sub(prev);
            if step == nc.len_utf8() {
                score += 12;
            } else {
                score -= (step as i32).min(12);
            }
        }
        if let Some(ch_before) = haystack_lower[..idx].chars().next_back() {
            if matches!(ch_before, '_' | '-' | '.' | '/' | ' ') {
                score += 6;
            }
        }
        prev_match = Some(idx);
    }
    score -= (haystack_lower.len() as i32).min(60) / 3;
    Some(score)
}

/// Executes a query against `index` (and optional persistent Tantivy `fulltext` index).
pub fn execute_query(
    index: &FileIndex,
    policy: &SearchPolicy,
    query: &SearchQuery,
    cancel: Option<&CancellationToken>,
) -> Result<SearchResult> {
    execute_query_with_fulltext(index, None, policy, query, cancel)
}

/// Executes a query, routing `SearchMode::Content` through Tantivy when provided.
pub fn execute_query_with_fulltext(
    index: &FileIndex,
    fulltext: Option<&FullTextIndex>,
    policy: &SearchPolicy,
    query: &SearchQuery,
    cancel: Option<&CancellationToken>,
) -> Result<SearchResult> {
    if query.text.len() > MAX_QUERY_LEN {
        return Err(SearchError::InvalidQuery(format!(
            "query exceeds max length of {MAX_QUERY_LEN} bytes"
        )));
    }
    let safe_offset = policy.clamp_offset(query.offset);
    let limit = policy.clamp_limit(query.limit);
    if query.mode == SearchMode::Content {
        let _ = validate_fulltext_query(&query.text)?;
        if let Some(ft) = fulltext {
            return ft.search(
                policy,
                &query.text,
                safe_offset,
                limit,
                query.timeout_ms,
                cancel,
            );
        }
    }

    let start = Instant::now();
    let deadline = start + Duration::from_millis(query.timeout_ms.max(1));
    let needle_lower = query.text.to_lowercase();
    let needle_bytes = needle_lower.as_bytes();
    let needle_ascii = needle_lower.is_ascii();
    let (arena, records) = index.raw_slices();

    // Both dimensions are bounded by policy. Retain enough candidates for
    // every valid page; a lower private cap would hide valid deep results.
    let keep_max = safe_offset + limit;
    let mut hits: BinaryHeap<RankedHit<'_>> = BinaryHeap::new();
    let mut total_matched = 0usize;

    for (idx, rec) in records.iter().enumerate() {
        if rec.flags & 2 != 0 {
            continue;
        }
        if query.mode == SearchMode::Content || idx & 1023 == 0 {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(SearchError::Timeout {
                    timeout_ms: query.timeout_ms,
                });
            }
        }

        let p_start = rec.path_off as usize;
        let p_end = p_start + rec.path_len as usize;
        let Some(path_bytes) = arena.get(p_start..p_end) else {
            continue;
        };
        let n_start = (rec.name_off as usize).min(path_bytes.len());
        let name_bytes = &path_bytes[n_start..];

        // Fast reject before allocating Path/String!
        let maybe_score = match query.mode {
            SearchMode::Filename => {
                if needle_bytes.is_empty()
                    || (needle_ascii && contains_ascii_ci(name_bytes, needle_bytes))
                    || (!needle_ascii
                        && String::from_utf8_lossy(name_bytes)
                            .to_lowercase()
                            .contains(&needle_lower))
                {
                    if name_bytes.eq_ignore_ascii_case(needle_bytes) {
                        Some(200)
                    } else if name_bytes.len() >= needle_bytes.len()
                        && name_bytes[..needle_bytes.len()].eq_ignore_ascii_case(needle_bytes)
                    {
                        Some(120)
                    } else {
                        Some(60)
                    }
                } else {
                    None
                }
            }
            SearchMode::Path => {
                if needle_bytes.is_empty()
                    || (needle_ascii && contains_ascii_ci(path_bytes, needle_bytes))
                    || (!needle_ascii
                        && String::from_utf8_lossy(path_bytes)
                            .to_lowercase()
                            .contains(&needle_lower))
                {
                    Some(50)
                } else {
                    None
                }
            }
            SearchMode::Fuzzy => {
                if needle_ascii && name_bytes.is_ascii() {
                    fuzzy_score_bytes(needle_bytes, name_bytes)
                } else {
                    let name_l = String::from_utf8_lossy(name_bytes).to_lowercase();
                    fuzzy_score(&needle_lower, &name_l)
                }
            }
            SearchMode::Content => {
                if rec.is_dir()
                    || rec.size > policy.max_content_bytes as u64
                    || needle_bytes.is_empty()
                {
                    None
                } else {
                    Some(100)
                }
            }
        };

        let Some(score) = maybe_score else {
            continue;
        };

        // Borrow lossless path bytes from the arena. Only the returned page
        // materializes owned paths and display names.
        let path = Path::new(OsStr::from_bytes(path_bytes));
        if !policy.is_within_authorized_roots(path)
            || policy.is_excluded(path)
            || policy.is_disallowed_network_mount(path)
        {
            continue;
        }

        let snippet = if query.mode == SearchMode::Content {
            match search_file_content_safe(policy, path, &needle_lower) {
                Some(s) => Some(s),
                None => continue,
            }
        } else {
            None
        };

        total_matched += 1;
        let candidate = RankedHit {
            path,
            name: name_bytes,
            is_dir: rec.is_dir(),
            size: rec.size,
            score,
            snippet,
        };
        if hits.len() < keep_max {
            hits.push(candidate);
        } else if let Some(mut worst) = hits.peek_mut() {
            if candidate < *worst {
                *worst = candidate;
            }
        }
    }

    let page: Vec<SearchHit> = hits
        .into_sorted_vec()
        .into_iter()
        .skip(safe_offset)
        .take(limit)
        .map(SearchHit::from)
        .collect();
    let truncated = safe_offset.saturating_add(page.len()) < total_matched;

    Ok(SearchResult {
        hits: page,
        total_matched,
        total_is_exact: true,
        truncated,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

fn search_file_content_safe(
    policy: &SearchPolicy,
    path: &Path,
    needle_lower: &str,
) -> Option<String> {
    let (_canon, size, buf, _trunc) =
        read_confined_bytes(policy, path, policy.max_content_bytes).ok()?;
    if size > policy.max_content_bytes as u64 || buf.contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&buf);
    for line in text.lines() {
        if line.to_lowercase().contains(needle_lower) {
            return Some(line.trim().chars().take(160).collect());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;

    #[test]
    fn legacy_ipc_search_json_rejects_empty_malformed_and_raw_paths() {
        let valid = r#"{"hits":[],"total_matched":0,"total_is_exact":true,"truncated":false,"elapsed_ms":0}"#;
        assert!(is_legacy_search_result_json(valid));
        assert!(!is_legacy_search_result_json("{}"));
        assert!(!is_legacy_search_result_json("{bad"));
        let raw_path = r#"{"hits":[{"path":{"encoding":"unix_bytes_hex","hex":"ff"},"name":"bad","size":1,"is_dir":false,"score":1,"snippet":null}],"total_matched":1,"truncated":false,"elapsed_ms":0}"#;
        assert!(!is_legacy_search_result_json(raw_path));
    }

    #[test]
    fn fuzzy_ranks_exact_prefix_and_compact_match_higher() {
        let s1 = fuzzy_score("cfg", "config.toml");
        let s2 = fuzzy_score("cfg", "alpha_c_middle_f_end_g.txt");
        assert!(s1.is_some() && s2.is_some());
        assert!(s1.unwrap_or_default() > s2.unwrap_or_default());
    }

    #[test]
    fn content_search_skips_binary_and_respects_size_limit_and_pagination() {
        let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
        let dir = std::env::temp_dir().join(format!("ltk-query-test-{nonce}"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        assert!(std::fs::write(dir.join("note1.md"), "hello rustacean world\n").is_ok());
        assert!(std::fs::write(dir.join("note2.md"), "another RUSTACEAN entry\n").is_ok());
        assert!(std::fs::write(dir.join("bin.dat"), b"rustacean\x00binary").is_ok());
        assert!(std::fs::write(dir.join("huge.txt"), "x".repeat(2048)).is_ok());

        let mut policy = SearchPolicy::from_roots(vec![dir.clone()], &PrivacyConfig::default());
        policy.max_content_bytes = 512;
        let mut idx = FileIndex::new();
        assert!(idx.scan_roots(&policy, None).is_ok());

        let res = execute_query(
            &idx,
            &policy,
            &SearchQuery {
                text: "rustacean".to_string(),
                mode: SearchMode::Content,
                offset: 0,
                limit: Some(1),
                timeout_ms: 2_000,
            },
            None,
        );
        assert!(res.is_ok());
        if let Ok(r) = res {
            assert_eq!(r.total_matched, 2);
            assert!(r.total_is_exact);
            assert_eq!(r.hits.len(), 1);
            assert!(r.truncated);
            assert!(r.hits[0].snippet.is_some());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn paged_filename_query(index: &FileIndex, offset: usize, limit: usize) -> SearchResult {
        let policy =
            SearchPolicy::from_roots(vec![PathBuf::from("/tmp")], &PrivacyConfig::default());
        execute_query(
            index,
            &policy,
            &SearchQuery {
                text: "record".to_string(),
                mode: SearchMode::Filename,
                offset,
                limit: Some(limit),
                timeout_ms: 2_000,
            },
            None,
        )
        .unwrap_or_else(|err| panic!("query failed: {err}"))
    }

    #[test]
    fn paged_filename_results_rank_exact_then_break_ties_by_path_in_any_index_order() {
        let mut forward = FileIndex::new();
        let mut reverse = FileIndex::new();
        for i in 0..128 {
            forward.insert_raw(&format!("/tmp/record{i:03}"), false, 1, 0, 1, i);
            reverse.insert_raw(&format!("/tmp/record{:03}", 127 - i), false, 1, 0, 1, i);
        }
        for idx in [&mut forward, &mut reverse] {
            // Insert the stronger hit last, after the initial heap is full.
            idx.insert_raw("/tmp/z/record", false, 1, 0, 1, 128);

            let first = paged_filename_query(idx, 0, 2);
            let names: Vec<_> = first.hits.iter().map(|hit| hit.name.as_str()).collect();
            assert_eq!(names, ["record", "record000"]);
            assert_eq!(first.total_matched, 129);
            assert!(first.total_is_exact && first.truncated);

            let second = paged_filename_query(idx, 2, 2);
            let names: Vec<_> = second.hits.iter().map(|hit| hit.name.as_str()).collect();
            assert_eq!(names, ["record001", "record002"]);
        }
    }

    #[test]
    fn paged_filename_results_honor_the_maximum_supported_offset() {
        use crate::policy::MAX_SEARCH_OFFSET;

        let mut index = FileIndex::new();
        for i in (0..MAX_SEARCH_OFFSET + 2).rev() {
            index.insert_raw(&format!("/tmp/record{i:05}"), false, 1, 0, 1, i as u64);
        }
        let last = paged_filename_query(&index, MAX_SEARCH_OFFSET, 3);
        let names: Vec<_> = last.hits.iter().map(|hit| hit.name.as_str()).collect();
        assert_eq!(names, ["record10000", "record10001"]);
        assert_eq!(last.total_matched, MAX_SEARCH_OFFSET + 2);
        assert!(last.total_is_exact && !last.truncated);
    }

    #[test]
    fn paged_filename_results_keep_raw_non_utf8_paths_for_ties() {
        use crate::index::IndexedEntry;
        use std::ffi::OsString;
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let mut index = FileIndex::new();
        for suffix in [0xff, 0xfe, 0xfd] {
            let mut bytes = b"/tmp/record".to_vec();
            bytes.push(suffix);
            index.insert_entry(IndexedEntry {
                path: PathBuf::from(OsString::from_vec(bytes)),
                name: "record\u{fffd}".to_string(),
                size: 1,
                mtime_secs: 0,
                is_dir: false,
                dev: 1,
                ino: u64::from(suffix),
            });
        }
        let result = paged_filename_query(&index, 0, 1);
        assert_eq!(result.total_matched, 3);
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].name, "record\u{fffd}");
        assert_eq!(
            result.hits[0].path.as_os_str().as_bytes(),
            b"/tmp/record\xfd"
        );
    }

    #[test]
    fn query_respects_cancellation_token_and_length_cap() {
        use ltk_core::CancellationSource;
        let policy =
            SearchPolicy::from_roots(vec![PathBuf::from("/tmp")], &PrivacyConfig::default());
        let mut idx = FileIndex::new();
        idx.insert_raw("/tmp/a.txt", false, 1, 0, 1, 1);
        let (src, tok) = CancellationSource::new();
        src.cancel();
        let res = execute_query(
            &idx,
            &policy,
            &SearchQuery {
                text: "a".to_string(),
                mode: SearchMode::Filename,
                offset: 0,
                limit: Some(10),
                timeout_ms: 1_000,
            },
            Some(&tok),
        );
        assert!(matches!(res, Err(SearchError::Cancelled)));

        let too_long = execute_query(
            &idx,
            &policy,
            &SearchQuery {
                text: "x".repeat(MAX_QUERY_LEN + 1),
                mode: SearchMode::Filename,
                offset: 0,
                limit: Some(10),
                timeout_ms: 1_000,
            },
            None,
        );
        assert!(matches!(too_long, Err(SearchError::InvalidQuery(_))));
    }
}
