//! Query execution: filename, path, fuzzy subsequence scoring, and bounded content search.

use crate::error::{Result, SearchError};
use crate::index::FileIndex;
use crate::policy::SearchPolicy;
use ltk_core::CancellationToken;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant};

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
    /// Bounded streaming UTF-8 content search (respects `max_content_bytes`, skips binaries).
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
    /// Total hits matched before pagination.
    pub total_matched: usize,
    /// Whether more hits exist beyond `offset + hits.len()`.
    pub truncated: bool,
    /// Elapsed wall-clock time in milliseconds.
    pub elapsed_ms: u64,
}

/// Computes a fuzzy subsequence match score (`None` if query characters do not match in order).
pub fn fuzzy_score(needle_lower: &str, haystack_lower: &str) -> Option<i32> {
    if needle_lower.is_empty() {
        return Some(0);
    }
    let mut score = 0i32;
    let mut prev_match: Option<usize> = None;
    let mut hay_chars = haystack_lower.char_indices().peekable();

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
                score += 12; // consecutive bonus
            } else {
                score -= (step as i32).min(12); // penalize wide gaps
            }
        }
        if let Some(ch_before) = haystack_lower[..idx].chars().next_back() {
            if matches!(ch_before, '_' | '-' | '.' | '/' | ' ') {
                score += 6; // word boundary bonus
            }
        }
        prev_match = Some(idx);
    }
    // Prefer shorter filenames on ties.
    score -= (haystack_lower.len() as i32).min(60) / 3;
    Some(score)
}

/// Executes a query against `index` honoring timeout, cancellation, privacy exclusions, and pagination.
pub fn execute_query(
    index: &FileIndex,
    policy: &SearchPolicy,
    query: &SearchQuery,
    cancel: Option<&CancellationToken>,
) -> Result<SearchResult> {
    let start = Instant::now();
    let deadline = start + Duration::from_millis(query.timeout_ms.max(1));
    let needle = query.text.to_lowercase();
    let limit = policy.clamp_limit(query.limit);
    let mut hits: Vec<SearchHit> = Vec::new();

    for (idx, entry) in index.iter().enumerate() {
        if query.mode == SearchMode::Content || idx & 255 == 0 {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(SearchError::Timeout {
                    timeout_ms: query.timeout_ms,
                });
            }
        }
        if !policy.is_within_authorized_roots(&entry.path)
            || policy.is_excluded(&entry.path)
            || policy.is_disallowed_network_mount(&entry.path)
        {
            continue;
        }

        match query.mode {
            SearchMode::Filename => {
                if needle.is_empty() || entry.name_lower.contains(&needle) {
                    let score = if entry.name_lower == needle {
                        200
                    } else if entry.name_lower.starts_with(&needle) {
                        120
                    } else {
                        60
                    };
                    hits.push(SearchHit {
                        path: entry.path.clone(),
                        name: entry.name.clone(),
                        is_dir: entry.is_dir,
                        size: entry.size,
                        score,
                        snippet: None,
                    });
                }
            }
            SearchMode::Path => {
                if needle.is_empty() || entry.path_lower.contains(&needle) {
                    hits.push(SearchHit {
                        path: entry.path.clone(),
                        name: entry.name.clone(),
                        is_dir: entry.is_dir,
                        size: entry.size,
                        score: 50,
                        snippet: None,
                    });
                }
            }
            SearchMode::Fuzzy => {
                if let Some(score) = fuzzy_score(&needle, &entry.name_lower) {
                    hits.push(SearchHit {
                        path: entry.path.clone(),
                        name: entry.name.clone(),
                        is_dir: entry.is_dir,
                        size: entry.size,
                        score,
                        snippet: None,
                    });
                }
            }
            SearchMode::Content => {
                if entry.is_dir || entry.size > policy.max_content_bytes as u64 || needle.is_empty()
                {
                    continue;
                }
                if let Some(snippet) = search_file_content(policy, &entry.path, &needle) {
                    hits.push(SearchHit {
                        path: entry.path.clone(),
                        name: entry.name.clone(),
                        is_dir: false,
                        size: entry.size,
                        score: 100,
                        snippet: Some(snippet),
                    });
                }
            }
        }
    }

    hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    let total_matched = hits.len();
    let page: Vec<SearchHit> = hits.into_iter().skip(query.offset).take(limit).collect();
    let truncated = query.offset + page.len() < total_matched;

    Ok(SearchResult {
        hits: page,
        total_matched,
        truncated,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

fn search_file_content(
    policy: &SearchPolicy,
    path: &std::path::Path,
    needle_lower: &str,
) -> Option<String> {
    let canon = policy.validate_authorized(path).ok()?;
    let meta = std::fs::metadata(&canon).ok()?;
    if !meta.is_file() || meta.len() > policy.max_content_bytes as u64 {
        return None;
    }
    let file = std::fs::File::open(&canon).ok()?;
    let max_bytes = policy.max_content_bytes;
    let mut buf = Vec::with_capacity(max_bytes.min(64 * 1024));
    file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    // Skip binary files containing NUL bytes.
    if buf.contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&buf);
    for line in text.lines() {
        if line.to_lowercase().contains(needle_lower) {
            let trimmed = line.trim();
            let snippet = trimmed.chars().take(160).collect::<String>();
            return Some(snippet);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;

    #[test]
    fn fuzzy_ranks_exact_prefix_and_consecutive_higher() {
        let s1 = fuzzy_score("cfg", "config.toml");
        let s2 = fuzzy_score("cfg", "alpha_c_middle_f_end_g.txt");
        assert!(s1.is_some() && s2.is_some());
        assert!(s1.unwrap_or_default() > s2.unwrap_or_default());
    }

    #[test]
    fn content_search_skips_binary_and_respects_size_limit_and_pagination() {
        let dir = std::env::temp_dir().join(format!("ltk-query-test-{}", std::process::id()));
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
            assert_eq!(r.hits.len(), 1);
            assert!(r.truncated);
            assert!(r.hits[0].snippet.is_some());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_respects_cancellation_token() {
        use ltk_core::module::CancellationSource;
        let policy = SearchPolicy::from_roots(vec![PathBuf::from("/tmp")], &PrivacyConfig::default());
        let mut idx = FileIndex::new();
        idx.insert_entry(crate::IndexedEntry {
            path: PathBuf::from("/tmp/a.txt"),
            name: "a.txt".to_string(),
            name_lower: "a.txt".to_string(),
            path_lower: "/tmp/a.txt".to_string(),
            size: 1,
            mtime_secs: 0,
            is_dir: false,
            dev: 1,
            ino: 1,
        });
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
    }
}
