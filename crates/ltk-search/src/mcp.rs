//! Local stdio JSON-RPC 2.0 MCP server exposing bounded search, app list, and preview tools.
//!
//! No network listener is ever opened. Every requested path is canonicalized and verified
//! against [`SearchPolicy::authorized_roots`] and privacy exclusions before reading.

use crate::desktop::{search_desktop_entries, DesktopEntry};
use crate::error::{Result, SearchError};
use crate::index::FileIndex;
use crate::policy::SearchPolicy;
use crate::query::{execute_query, SearchMode, SearchQuery};
use ltk_core::CancellationToken;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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

/// Safely previews a file after verifying it resides inside authorized roots and is not excluded.
pub fn preview_file(policy: &SearchPolicy, path: &Path, max_bytes: usize) -> Result<PreviewResult> {
    let canon = policy.validate_authorized(path)?;
    let meta = std::fs::metadata(&canon).map_err(|source| SearchError::Io {
        path: canon.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(SearchError::UnauthorizedPath(canon));
    }
    let cap = max_bytes.clamp(1, policy.max_content_bytes);
    let file = std::fs::File::open(&canon).map_err(|source| SearchError::Io {
        path: canon.clone(),
        source,
    })?;
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    file.take(cap as u64)
        .read_to_end(&mut buf)
        .map_err(|source| SearchError::Io {
            path: canon.clone(),
            source,
        })?;
    if buf.contains(&0) {
        return Ok(PreviewResult {
            path: canon,
            size_bytes: meta.len(),
            content: "[binary file preview omitted]".to_string(),
            truncated: meta.len() > cap as u64,
        });
    }
    Ok(PreviewResult {
        path: canon,
        size_bytes: meta.len(),
        content: String::from_utf8_lossy(&buf).into_owned(),
        truncated: meta.len() > cap as u64,
    })
}

/// Handles a single JSON-RPC 2.0 line for MCP (`initialize`, `tools/list`, `tools/call`).
pub fn handle_jsonrpc_line(
    line: &str,
    index: &FileIndex,
    apps: &[DesktopEntry],
    policy: &SearchPolicy,
    cancel: Option<&CancellationToken>,
) -> Option<String> {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(err) => {
            return Some(jsonrpc_error(Value::Null, -32700, &format!("parse error: {err}")));
        }
    };
    let id = parsed.get("id").cloned();
    let method = parsed
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();

    // JSON-RPC notifications (no `id`) receive no response.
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
        "tools/list" => jsonrpc_ok(
            resp_id,
            json!({
                "tools": [
                    {
                        "name": "ltk_search_files",
                        "description": "Search authorized indexed roots by filename, path, fuzzy, or bounded content.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": { "type": "string" },
                                "mode": { "type": "string", "enum": ["filename", "path", "fuzzy", "content"] },
                                "offset": { "type": "integer", "minimum": 0 },
                                "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                            },
                            "required": ["query"]
                        }
                    },
                    {
                        "name": "ltk_list_apps",
                        "description": "Search installed desktop applications (never executes automatically).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": { "type": "string" },
                                "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                            }
                        }
                    },
                    {
                        "name": "ltk_preview_file",
                        "description": "Preview an authorized non-excluded file with byte limit.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "max_bytes": { "type": "integer", "minimum": 1 }
                            },
                            "required": ["path"]
                        }
                    }
                ]
            }),
        ),
        "tools/call" => handle_tool_call(resp_id, parsed.get("params"), index, apps, policy, cancel),
        _ => jsonrpc_error(resp_id, -32601, &format!("method not found: {method}")),
    };
    Some(reply)
}

fn handle_tool_call(
    id: Value,
    params: Option<&Value>,
    index: &FileIndex,
    apps: &[DesktopEntry],
    policy: &SearchPolicy,
    cancel: Option<&CancellationToken>,
) -> String {
    let Some(params) = params else {
        return jsonrpc_error(id, -32602, "missing params");
    };
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let args = params.get("arguments").unwrap_or(&Value::Null);

    match name {
        "ltk_search_files" => {
            let text = args
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let mode = match args.get("mode").and_then(Value::as_str) {
                None | Some("filename") => SearchMode::Filename,
                Some("path") => SearchMode::Path,
                Some("fuzzy") => SearchMode::Fuzzy,
                Some("content") => SearchMode::Content,
                Some(other) => {
                    return jsonrpc_error(id, -32602, &format!("invalid search mode: {other}"));
                }
            };
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let q = SearchQuery {
                text,
                mode,
                offset,
                limit,
                timeout_ms: 2_000,
            };
            match execute_query(index, policy, &q, cancel) {
                Ok(res) => tool_result_json(id, &res),
                Err(err) => jsonrpc_error(id, -32000, &err.to_string()),
            }
        }
        "ltk_list_apps" => {
            let q = args
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(25) as usize;
            let matched = search_desktop_entries(apps, q, limit.min(100));
            tool_result_json(id, &matched)
        }
        "ltk_preview_file" => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return jsonrpc_error(id, -32602, "missing required argument: path");
            };
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(4096);
            match preview_file(policy, Path::new(path_str), max_bytes) {
                Ok(prev) => tool_result_json(id, &prev),
                Err(SearchError::UnauthorizedPath(p)) => {
                    jsonrpc_error(id, -32003, &format!("unauthorized path rejected: {}", p.display()))
                }
                Err(SearchError::ExcludedPath(p)) => {
                    jsonrpc_error(id, -32003, &format!("excluded path rejected: {}", p.display()))
                }
                Err(err) => jsonrpc_error(id, -32000, &err.to_string()),
            }
        }
        _ => jsonrpc_error(id, -32602, &format!("unknown tool: {name}")),
    }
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

/// Runs the local stdio MCP server loop (no network ports opened).
pub async fn run_stdio_server(
    index: FileIndex,
    apps: Vec<DesktopEntry>,
    policy: SearchPolicy,
) -> std::io::Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = handle_jsonrpc_line(&line, &index, &apps, &policy, None) {
            stdout.write_all(reply.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;

    #[test]
    fn mcp_initializes_searches_and_rejects_unauthorized_preview() {
        let base = std::env::temp_dir().join(format!("ltk-mcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("allowed");
        let outside = base.join("secret.txt");
        assert!(std::fs::create_dir_all(&root).is_ok());
        assert!(std::fs::write(root.join("readme.md"), "hello mcp").is_ok());
        assert!(std::fs::write(&outside, "top secret").is_ok());

        let policy = SearchPolicy::from_roots(vec![root.clone()], &PrivacyConfig::default());
        let mut idx = FileIndex::new();
        assert!(idx.scan_roots(&policy, None).is_ok());

        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let init_resp = handle_jsonrpc_line(init, &idx, &[], &policy, None);
        assert!(init_resp.as_deref().is_some_and(|s| s.contains("linuxtoolkit-search")));

        let search = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ltk_search_files","arguments":{"query":"readme","mode":"fuzzy","limit":10}}}"#;
        let search_resp = handle_jsonrpc_line(search, &idx, &[], &policy, None);
        assert!(search_resp.as_deref().is_some_and(|s| s.contains("readme.md")));

        let preview_ok = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"ltk_preview_file","arguments":{{"path":"{}","max_bytes":100}}}}}}"#,
            root.join("readme.md").display()
        );
        let ok_resp = handle_jsonrpc_line(&preview_ok, &idx, &[], &policy, None);
        assert!(ok_resp.as_deref().is_some_and(|s| s.contains("hello mcp")));

        let preview_bad = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"ltk_preview_file","arguments":{{"path":"{}","max_bytes":100}}}}}}"#,
            outside.display()
        );
        let bad_resp = handle_jsonrpc_line(&preview_bad, &idx, &[], &policy, None);
        assert!(bad_resp.as_deref().is_some_and(|s| s.contains("unauthorized path rejected")));

        let _ = std::fs::remove_dir_all(&base);
    }
}
