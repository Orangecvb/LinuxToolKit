//! Hardened local stdio JSON-RPC 2.0 MCP server.
//!
//! Features:
//! - Strictly stdio (no network ports ever opened)
//! - Input line length cap ([`MAX_MCP_LINE_BYTES`])
//! - Same-session concurrency with serialized stdout writer
//! - Active `notifications/cancelled` request cancellation
//! - Strict parameter validation (`-32602` on invalid types/modes/ranges/missing args)
//! - Graceful malformed-JSON recovery (`-32700` without ending the session)
//! - Per-request timeout enforcement
//! - Kernel `openat2` confinement for `ltk_preview_file`

use crate::desktop::{search_desktop_entries, DesktopEntry};
use crate::error::{Result, SearchError};
use crate::fulltext::FullTextIndex;
use crate::index::FileIndex;
use crate::policy::SearchPolicy;
use crate::query::{execute_query_with_fulltext, SearchMode, SearchQuery};
use crate::safe_open::read_confined_bytes;
use ltk_core::{CancellationSource, CancellationToken};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Semaphore};

/// Maximum accepted single JSON-RPC line size over stdio (256 KiB).
pub const MAX_MCP_LINE_BYTES: usize = 256 * 1024;

/// Maximum concurrent in-flight MCP tool calls per stdio session.
pub const MAX_CONCURRENT_CALLS: usize = 16;

/// Default per-call timeout in milliseconds.
pub const DEFAULT_CALL_TIMEOUT_MS: u64 = 5_000;

/// Bounded text preview returned for an authorized file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewResult {
    /// Canonical resolved file path.
    pub path: PathBuf,
    /// Total file size in bytes.
    pub size_bytes: u64,
    /// UTF-8 lossy preview text.
    pub content: String,
    /// Whether content was truncated due to `max_bytes`.
    pub truncated: bool,
}

/// Safely previews a regular file via kernel `openat2` (`BENEATH | NO_SYMLINKS | NO_XDEV`).
pub fn preview_file(policy: &SearchPolicy, path: &Path, max_bytes: usize) -> Result<PreviewResult> {
    let (canon, size_bytes, buf, truncated) = read_confined_bytes(policy, path, max_bytes)?;
    if buf.contains(&0) {
        return Ok(PreviewResult {
            path: canon,
            size_bytes,
            content: "[binary file preview omitted]".to_string(),
            truncated,
        });
    }
    Ok(PreviewResult {
        path: canon,
        size_bytes,
        content: String::from_utf8_lossy(&buf).into_owned(),
        truncated,
    })
}

/// Handles a single JSON-RPC 2.0 line synchronously (used by unit tests and the async loop).
pub fn handle_jsonrpc_line(
    line: &str,
    index: &FileIndex,
    apps: &[DesktopEntry],
    policy: &SearchPolicy,
    cancel: Option<&CancellationToken>,
) -> Option<String> {
    handle_jsonrpc_line_full(line, index, None, apps, policy, cancel)
}

/// Handles a single JSON-RPC 2.0 line with optional persistent Tantivy full-text index.
pub fn handle_jsonrpc_line_full(
    line: &str,
    index: &FileIndex,
    fulltext: Option<&FullTextIndex>,
    apps: &[DesktopEntry],
    policy: &SearchPolicy,
    cancel: Option<&CancellationToken>,
) -> Option<String> {
    if line.len() > MAX_MCP_LINE_BYTES {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            &format!("request exceeds max size ({MAX_MCP_LINE_BYTES} bytes)"),
        ));
    }
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(err) => {
            return Some(jsonrpc_error(Value::Null, -32700, &format!("parse error: {err}")));
        }
    };
    if parsed.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        let id = parsed.get("id").cloned().unwrap_or(Value::Null);
        return Some(jsonrpc_error(id, -32600, "invalid request: jsonrpc must be '2.0'"));
    }

    let id = parsed.get("id").cloned();
    let method = parsed
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();

    // Notifications (no `id`) receive no response.
    let resp_id = id?;

    let reply = match method {
        "initialize" => jsonrpc_ok(
            resp_id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "linuxtoolkit-search",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => jsonrpc_ok(resp_id, json!({})),
        "tools/list" => jsonrpc_ok(
            resp_id,
            json!({
                "tools": [
                    {
                        "name": "ltk_search_files",
                        "description": "Search authorized indexed roots by filename, path, fuzzy, or persistent Tantivy content index.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": { "type": "string", "minLength": 0, "maxLength": 512 },
                                "mode": { "type": "string", "enum": ["filename", "path", "fuzzy", "content"] },
                                "offset": { "type": "integer", "minimum": 0, "maximum": 100000 },
                                "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                                "timeout_ms": { "type": "integer", "minimum": 10, "maximum": 30000 }
                            },
                            "required": ["query"]
                        }
                    },
                    {
                        "name": "ltk_list_apps",
                        "description": "Search installed XDG desktop applications (never executes automatically).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": { "type": "string", "maxLength": 256 },
                                "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                            }
                        }
                    },
                    {
                        "name": "ltk_preview_file",
                        "description": "Preview an authorized non-excluded regular file via openat2 with byte limit.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string", "minLength": 1, "maxLength": 4096 },
                                "max_bytes": { "type": "integer", "minimum": 1, "maximum": 1048576 }
                            },
                            "required": ["path"]
                        }
                    }
                ]
            }),
        ),
        "tools/call" => {
            handle_tool_call(resp_id, parsed.get("params"), index, fulltext, apps, policy, cancel)
        }
        _ => jsonrpc_error(resp_id, -32601, &format!("method not found: {method}")),
    };
    Some(reply)
}

fn handle_tool_call(
    id: Value,
    params: Option<&Value>,
    index: &FileIndex,
    fulltext: Option<&FullTextIndex>,
    apps: &[DesktopEntry],
    policy: &SearchPolicy,
    cancel: Option<&CancellationToken>,
) -> String {
    let Some(params) = params.filter(|v| v.is_object()) else {
        return jsonrpc_error(id, -32602, "params must be an object");
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "missing tool name");
    };
    let args = params.get("arguments").unwrap_or(&Value::Null);
    if !args.is_null() && !args.is_object() {
        return jsonrpc_error(id, -32602, "arguments must be an object");
    }

    match name {
        "ltk_search_files" => {
            let Some(text_ref) = args.get("query").and_then(Value::as_str) else {
                return jsonrpc_error(id, -32602, "missing or non-string required argument: query");
            };
            if text_ref.len() > 512 {
                return jsonrpc_error(id, -32602, "query exceeds max length of 512 bytes");
            }
            let mode = match args.get("mode") {
                None => SearchMode::Filename,
                Some(v) => match v.as_str() {
                    Some("filename") => SearchMode::Filename,
                    Some("path") => SearchMode::Path,
                    Some("fuzzy") => SearchMode::Fuzzy,
                    Some("content") => SearchMode::Content,
                    Some(other) => {
                        return jsonrpc_error(id, -32602, &format!("invalid search mode: {other}"));
                    }
                    None => {
                        return jsonrpc_error(id, -32602, "mode must be a string");
                    }
                },
            };
            let offset = match parse_bounded_usize(args.get("offset"), 0, 100_000) {
                Ok(Some(v)) => v,
                Ok(None) => 0,
                Err(msg) => return jsonrpc_error(id, -32602, msg),
            };
            let limit = match parse_bounded_usize(args.get("limit"), 1, policy.max_limit) {
                Ok(v) => v,
                Err(msg) => return jsonrpc_error(id, -32602, msg),
            };
            let timeout_ms = match parse_bounded_usize(args.get("timeout_ms"), 10, 30_000) {
                Ok(Some(v)) => v as u64,
                Ok(None) => DEFAULT_CALL_TIMEOUT_MS,
                Err(msg) => return jsonrpc_error(id, -32602, msg),
            };

            let q = SearchQuery {
                text: text_ref.to_string(),
                mode,
                offset,
                limit,
                timeout_ms,
            };
            match execute_query_with_fulltext(index, fulltext, policy, &q, cancel) {
                Ok(res) => tool_result_json(id, &res),
                Err(SearchError::Cancelled) => jsonrpc_error(id, -32800, "request cancelled"),
                Err(SearchError::Timeout { timeout_ms }) => {
                    jsonrpc_error(id, -32001, &format!("timed out after {timeout_ms}ms"))
                }
                Err(err) => jsonrpc_error(id, -32000, &err.to_string()),
            }
        }
        "ltk_list_apps" => {
            let q = match args.get("query") {
                None => "",
                Some(v) => match v.as_str() {
                    Some(s) if s.len() <= 256 => s,
                    Some(_) => return jsonrpc_error(id, -32602, "query exceeds 256 bytes"),
                    None => return jsonrpc_error(id, -32602, "query must be a string"),
                },
            };
            let limit = match parse_bounded_usize(args.get("limit"), 1, 100) {
                Ok(Some(v)) => v,
                Ok(None) => 25,
                Err(msg) => return jsonrpc_error(id, -32602, msg),
            };
            let matched = search_desktop_entries(apps, q, limit);
            tool_result_json(id, &matched)
        }
        "ltk_preview_file" => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return jsonrpc_error(id, -32602, "missing required argument: path");
            };
            if path_str.is_empty() || path_str.len() > 4096 {
                return jsonrpc_error(id, -32602, "path length must be within 1..=4096 bytes");
            }
            let max_bytes =
                match parse_bounded_usize(args.get("max_bytes"), 1, policy.max_content_bytes) {
                    Ok(Some(v)) => v,
                    Ok(None) => 4096.min(policy.max_content_bytes),
                    Err(msg) => return jsonrpc_error(id, -32602, msg),
                };
            match preview_file(policy, Path::new(path_str), max_bytes) {
                Ok(prev) => tool_result_json(id, &prev),
                Err(SearchError::UnauthorizedPath(p)) => jsonrpc_error(
                    id,
                    -32003,
                    &format!("unauthorized path rejected: {}", p.display()),
                ),
                Err(SearchError::ExcludedPath(p)) => {
                    jsonrpc_error(id, -32003, &format!("excluded path rejected: {}", p.display()))
                }
                Err(err) => jsonrpc_error(id, -32000, &err.to_string()),
            }
        }
        _ => jsonrpc_error(id, -32602, &format!("unknown tool: {name}")),
    }
}

fn parse_bounded_usize(
    val: Option<&Value>,
    min: usize,
    max: usize,
) -> std::result::Result<Option<usize>, &'static str> {
    let Some(v) = val else {
        return Ok(None);
    };
    let Some(n) = v.as_u64() else {
        return Err("numeric argument must be a non-negative integer");
    };
    let Ok(num) = usize::try_from(n) else {
        return Err("numeric argument out of range");
    };
    if num < min || num > max {
        return Err("numeric argument outside allowed bounds");
    }
    Ok(Some(num))
}

fn tool_result_json<T: Serialize>(id: Value, value: &T) -> String {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    jsonrpc_ok(
        id,
        json!({
            "content": [{
                "type": "text",
                "text": text
            }]
        }),
    )
}

fn jsonrpc_ok(id: Value, result: Value) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
    .unwrap_or_default()
}

fn jsonrpc_error(id: Value, code: i32, message: &str) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    }))
    .unwrap_or_default()
}

/// Runs the concurrent, cancellable, length-bounded local stdio MCP server loop.
pub async fn run_stdio_server(
    index: Arc<RwLock<FileIndex>>,
    fulltext: Option<Arc<FullTextIndex>>,
    apps: Arc<Vec<DesktopEntry>>,
    policy: Arc<SearchPolicy>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(tokio::io::stdin());
    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let inflight: Arc<Mutex<HashMap<String, CancellationSource>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CALLS));
    let mut join_set = tokio::task::JoinSet::new();

    let mut line_buf = Vec::with_capacity(4096);
    loop {
        line_buf.clear();
        let n = read_bounded_line(&mut reader, &mut line_buf, MAX_MCP_LINE_BYTES + 1).await?;
        if n == 0 {
            break;
        }
        if line_buf.len() > MAX_MCP_LINE_BYTES {
            let err = jsonrpc_error(
                Value::Null,
                -32600,
                &format!("request line exceeds {MAX_MCP_LINE_BYTES} bytes"),
            );
            let mut out = stdout.lock().await;
            out.write_all(err.as_bytes()).await?;
            out.write_all(b"\n").await?;
            out.flush().await?;
            continue;
        }
        let line = String::from_utf8_lossy(&line_buf).trim().to_string();
        if line.is_empty() {
            continue;
        }

        // Intercept `notifications/cancelled` directly so it cancels in-flight tasks immediately.
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            if v.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
                if let Some(req_id) = v.get("params").and_then(|p| p.get("requestId")) {
                    let key = req_id.to_string();
                    if let Some(src) = inflight.lock().await.remove(&key) {
                        src.cancel();
                    }
                }
                continue;
            }
            if v.get("id").is_none() {
                // Other notifications (e.g. `notifications/initialized`) require no reply.
                continue;
            }
        }

        let permit = match sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                let err = jsonrpc_error(Value::Null, -32004, "too many concurrent requests");
                let mut out = stdout.lock().await;
                out.write_all(err.as_bytes()).await?;
                out.write_all(b"\n").await?;
                out.flush().await?;
                continue;
            }
        };

        let req_key = serde_json::from_str::<Value>(&line)
            .ok()
            .and_then(|v| v.get("id").map(ToString::to_string));
        let (cancel_src, cancel_tok) = CancellationSource::new();
        if let Some(ref k) = req_key {
            inflight.lock().await.insert(k.clone(), cancel_src);
        }

        let idx_ref = Arc::clone(&index);
        let ft_ref = fulltext.clone();
        let apps_ref = Arc::clone(&apps);
        let pol_ref = Arc::clone(&policy);
        let out_ref = Arc::clone(&stdout);
        let inflight_ref = Arc::clone(&inflight);

        join_set.spawn(async move {
            let _permit = permit;
            let reply = tokio::time::timeout(
                Duration::from_millis(DEFAULT_CALL_TIMEOUT_MS + 1_000),
                tokio::task::spawn_blocking(move || {
                    let guard = idx_ref.read().ok()?;
                    handle_jsonrpc_line_full(
                        &line,
                        &guard,
                        ft_ref.as_deref(),
                        &apps_ref,
                        &pol_ref,
                        Some(&cancel_tok),
                    )
                }),
            )
            .await;

            if let Some(ref k) = req_key {
                inflight_ref.lock().await.remove(k);
            }

            let maybe_msg = match reply {
                Ok(Ok(Some(msg))) => Some(msg),
                Ok(Ok(None)) => None,
                Ok(Err(_)) => Some(jsonrpc_error(Value::Null, -32603, "internal task failure")),
                Err(_) => Some(jsonrpc_error(Value::Null, -32001, "request timed out")),
            };

            if let Some(msg) = maybe_msg {
                let mut out = out_ref.lock().await;
                let _ = out.write_all(msg.as_bytes()).await;
                let _ = out.write_all(b"\n").await;
                let _ = out.flush().await;
            }
        });
    }

    while join_set.join_next().await.is_some() {}
    Ok(())
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            let remaining = max_bytes.saturating_sub(buf.len());
            buf.extend_from_slice(&available[..take.min(remaining)]);
            reader.consume(take);
            total += take;
            return Ok(total);
        }
        let len = available.len();
        let remaining = max_bytes.saturating_sub(buf.len());
        buf.extend_from_slice(&available[..len.min(remaining)]);
        reader.consume(len);
        total += len;
        if buf.len() >= max_bytes {
            // Drain until newline or EOF so the next request stays framed cleanly.
            loop {
                let more = reader.fill_buf().await?;
                if more.is_empty() {
                    return Ok(total);
                }
                if let Some(pos) = more.iter().position(|&b| b == b'\n') {
                    reader.consume(pos + 1);
                    return Ok(total);
                }
                let mlen = more.len();
                reader.consume(mlen);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;

    #[test]
    fn mcp_validates_params_recovers_malformed_and_enforces_openat2() {
        let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
        let base = std::env::temp_dir().join(format!("ltk-mcp-test-{nonce}"));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("allowed");
        let outside = base.join("secret.txt");
        assert!(std::fs::create_dir_all(&root).is_ok());
        assert!(std::fs::write(root.join("readme.md"), "hello mcp").is_ok());
        assert!(std::fs::write(&outside, "top secret").is_ok());

        let policy = SearchPolicy::from_roots(vec![root.clone()], &PrivacyConfig::default());
        let mut idx = FileIndex::new();
        assert!(idx.scan_roots(&policy, None).is_ok());

        // Malformed JSON -> -32700.
        let bad_json = handle_jsonrpc_line("{broken", &idx, &[], &policy, None);
        assert!(bad_json.as_deref().is_some_and(|s| s.contains("-32700")));

        // Invalid search mode -> -32602.
        let bad_mode = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ltk_search_files","arguments":{"query":"x","mode":"regex_invalid"}}}"#;
        assert!(handle_jsonrpc_line(bad_mode, &idx, &[], &policy, None)
            .as_deref()
            .is_some_and(|s| s.contains("-32602")));

        // Negative limit -> -32602.
        let bad_limit = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ltk_search_files","arguments":{"query":"x","limit":-5}}}"#;
        assert!(handle_jsonrpc_line(bad_limit, &idx, &[], &policy, None)
            .as_deref()
            .is_some_and(|s| s.contains("-32602")));

        // Ping -> ok.
        let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        assert!(handle_jsonrpc_line(ping, &idx, &[], &policy, None)
            .as_deref()
            .is_some_and(|s| s.contains("\"result\":{}")));

        // Authorized preview succeeds.
        let preview_ok = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"ltk_preview_file","arguments":{{"path":"{}","max_bytes":100}}}}}}"#,
            root.join("readme.md").display()
        );
        assert!(handle_jsonrpc_line(&preview_ok, &idx, &[], &policy, None)
            .as_deref()
            .is_some_and(|s| s.contains("hello mcp")));

        // Unauthorized preview rejected.
        let preview_bad = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"ltk_preview_file","arguments":{{"path":"{}","max_bytes":100}}}}}}"#,
            outside.display()
        );
        assert!(handle_jsonrpc_line(&preview_bad, &idx, &[], &policy, None)
            .as_deref()
            .is_some_and(|s| s.contains("-32003")));

        let _ = std::fs::remove_dir_all(&base);
    }
}
