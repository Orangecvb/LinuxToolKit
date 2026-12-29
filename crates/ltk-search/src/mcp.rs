//! Hardened local stdio JSON-RPC 2.0 MCP server.
//!
//! Features:
//! - Strictly stdio (no network ports ever opened)
//! - Input line length cap ([`MAX_MCP_LINE_BYTES`]) with framing recovery
//! - True bounded concurrency: `Semaphore` permit held inside the blocking task until exit
//! - Cooperative cancellation on both `notifications/cancelled` and per-request timeouts
//! - Duplicate in-flight request ID rejection (`-32600`) with exact ID correlation on all errors
//! - Bounded shutdown drain canceling all in-flight tasks on stdin EOF/disconnect
//! - Strict parameter validation (`-32602`), malformed-JSON recovery (`-32700`)
//! - Optional daemon IPC query delegation (single writer authority)
//! - Kernel `openat2` confinement for `ltk_preview_file`

use crate::desktop::{search_desktop_entries, DesktopEntry};
use crate::error::{Result, SearchError};
use crate::fulltext::FullTextIndex;
use crate::index::FileIndex;
use crate::policy::{SearchPolicy, MAX_QUERY_LEN, MAX_SEARCH_LIMIT, MAX_SEARCH_OFFSET};
use crate::query::{
    execute_query_with_fulltext, is_legacy_search_result_json, SearchMode, SearchQuery,
};
use crate::safe_open::read_confined_bytes;
use ltk_core::{CancellationSource, CancellationToken};
use ltk_ipc::{send_request, Command as IpcCommand, Response as IpcResponse};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// Maximum time to wait for cancelled in-flight tasks after stdin closes.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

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

/// Handles a single JSON-RPC 2.0 line synchronously (used by unit tests and standalone mode).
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
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                &format!("parse error: {err}"),
            ));
        }
    };
    if parsed.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        let id = parsed.get("id").cloned().unwrap_or(Value::Null);
        return Some(jsonrpc_error(
            id,
            -32600,
            "invalid request: jsonrpc must be '2.0'",
        ));
    }

    let id = parsed.get("id").cloned();
    let method = parsed
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();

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
        "tools/list" => jsonrpc_ok(resp_id, tools_list_payload()),
        "tools/call" => handle_tool_call(
            resp_id,
            parsed.get("params"),
            index,
            fulltext,
            apps,
            policy,
            cancel,
        ),
        _ => jsonrpc_error(resp_id, -32601, &format!("method not found: {method}")),
    };
    Some(reply)
}

fn tools_list_payload() -> Value {
    json!({
        "tools": [
            {
                "name": "ltk_search_files",
                "description": "Search authorized indexed roots by filename, path, fuzzy, or persistent Tantivy content index.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "minLength": 0, "maxLength": MAX_QUERY_LEN },
                        "mode": { "type": "string", "enum": ["filename", "path", "fuzzy", "content"] },
                        "offset": { "type": "integer", "minimum": 0, "maximum": MAX_SEARCH_OFFSET },
                        "limit": { "type": "integer", "minimum": 1, "maximum": MAX_SEARCH_LIMIT },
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
    })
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
            if text_ref.len() > MAX_QUERY_LEN {
                return jsonrpc_error(
                    id,
                    -32602,
                    &format!("query exceeds max length of {MAX_QUERY_LEN} bytes"),
                );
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
            let offset = match parse_bounded_usize(args.get("offset"), 0, MAX_SEARCH_OFFSET) {
                Ok(Some(v)) => v,
                Ok(None) => 0,
                Err(msg) => return jsonrpc_error(id, -32602, msg),
            };
            let max_lim = policy.max_limit.min(MAX_SEARCH_LIMIT);
            let limit = match parse_bounded_usize(args.get("limit"), 1, max_lim) {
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
                Err(SearchError::InvalidQuery(msg)) => jsonrpc_error(id, -32602, &msg),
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
                Err(SearchError::ExcludedPath(p)) => jsonrpc_error(
                    id,
                    -32003,
                    &format!("excluded path rejected: {}", p.display()),
                ),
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

fn extract_timeout_ms(parsed: &Value) -> u64 {
    parsed
        .get("params")
        .and_then(|p| p.get("arguments"))
        .and_then(|a| a.get("timeout_ms"))
        .and_then(Value::as_u64)
        .map(|v| v.clamp(10, 30_000))
        .unwrap_or(DEFAULT_CALL_TIMEOUT_MS)
}

fn tool_result_json<T: Serialize>(id: Value, value: &T) -> String {
    let text = match serde_json::to_string(value) {
        Ok(text) => text,
        Err(_) => return jsonrpc_error(id, -32603, "tool result cannot be serialized as JSON"),
    };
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

/// Entry stored in the in-flight cancellation registry with a monotonic sequence ID.
struct InflightEntry {
    seq: u64,
    cancel: CancellationSource,
}

enum ServerBackend {
    Local {
        index: Arc<RwLock<FileIndex>>,
        fulltext: Option<Arc<FullTextIndex>>,
    },
    DaemonIpc {
        socket_path: PathBuf,
    },
}

/// Runs the concurrent, cancellable, length-bounded local stdio MCP server loop.
pub async fn run_stdio_server(
    index: Arc<RwLock<FileIndex>>,
    fulltext: Option<Arc<FullTextIndex>>,
    apps: Arc<Vec<DesktopEntry>>,
    policy: Arc<SearchPolicy>,
) -> std::io::Result<()> {
    run_stdio_backend(ServerBackend::Local { index, fulltext }, apps, policy).await
}

/// Runs the stdio MCP server delegating `ltk_search_files` queries to the daemon IPC authority.
pub async fn run_stdio_server_ipc(
    socket_path: PathBuf,
    apps: Arc<Vec<DesktopEntry>>,
    policy: Arc<SearchPolicy>,
) -> std::io::Result<()> {
    run_stdio_backend(ServerBackend::DaemonIpc { socket_path }, apps, policy).await
}

async fn write_line(stdout: &Arc<Mutex<tokio::io::Stdout>>, msg: &str) -> std::io::Result<()> {
    let mut out = stdout.lock().await;
    out.write_all(msg.as_bytes()).await?;
    out.write_all(b"\n").await?;
    out.flush().await?;
    Ok(())
}

async fn run_stdio_backend(
    backend: ServerBackend,
    apps: Arc<Vec<DesktopEntry>>,
    policy: Arc<SearchPolicy>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(tokio::io::stdin());
    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let inflight: Arc<Mutex<HashMap<String, InflightEntry>>> = Arc::new(Mutex::new(HashMap::new()));
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CALLS));
    let seq_counter = Arc::new(AtomicU64::new(1));
    let mut join_set = tokio::task::JoinSet::new();

    let backend_arc = Arc::new(backend);
    let pipe_broken = Arc::new(AtomicBool::new(false));
    let mut line_buf = Vec::with_capacity(4096);

    loop {
        if pipe_broken.load(Ordering::Acquire) {
            break;
        }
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
            if let Err(io_err) = write_line(&stdout, &err).await {
                if io_err.kind() == std::io::ErrorKind::BrokenPipe {
                    break;
                }
                return Err(io_err);
            }
            continue;
        }
        let line = String::from_utf8_lossy(&line_buf).trim().to_string();
        if line.is_empty() {
            continue;
        }

        // Parse header metadata immediately so every error correlates to the exact request ID.
        let parsed_opt = serde_json::from_str::<Value>(&line).ok();
        let resp_id_opt = parsed_opt.as_ref().and_then(|v| v.get("id").cloned());

        if let Some(ref v) = parsed_opt {
            if v.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
                if let Some(req_id) = v.get("params").and_then(|p| p.get("requestId")) {
                    let key = req_id.to_string();
                    let map = inflight.lock().await;
                    if let Some(entry) = map.get(&key) {
                        entry.cancel.cancel();
                    }
                }
                continue;
            }
            if resp_id_opt.is_none() {
                // Other notifications (e.g., `notifications/initialized`) require no response.
                continue;
            }
        }

        let resp_id = resp_id_opt.unwrap_or(Value::Null);
        let req_key = if resp_id.is_null() {
            None
        } else {
            Some(resp_id.to_string())
        };

        // Check malformed JSON directly on the loop thread so no permit is wasted.
        if parsed_opt.is_none() {
            let err = jsonrpc_error(Value::Null, -32700, "parse error: malformed JSON");
            if let Err(io_err) = write_line(&stdout, &err).await {
                if io_err.kind() == std::io::ErrorKind::BrokenPipe {
                    break;
                }
                return Err(io_err);
            }
            continue;
        }

        // Reject duplicate in-flight request IDs cleanly with exact ID correlation.
        let (cancel_src, cancel_tok) = CancellationSource::new();
        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
        if let Some(ref k) = req_key {
            let mut map = inflight.lock().await;
            if map.contains_key(k) {
                let err = jsonrpc_error(resp_id, -32600, "duplicate in-flight request id");
                drop(map);
                if let Err(io_err) = write_line(&stdout, &err).await {
                    if io_err.kind() == std::io::ErrorKind::BrokenPipe {
                        break;
                    }
                    return Err(io_err);
                }
                continue;
            }
            // Acquire permit before storing inflight entry so rejected calls never leak keys.
            let permit = match sem.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    let err = jsonrpc_error(resp_id, -32004, "too many concurrent requests");
                    drop(map);
                    if let Err(io_err) = write_line(&stdout, &err).await {
                        if io_err.kind() == std::io::ErrorKind::BrokenPipe {
                            break;
                        }
                        return Err(io_err);
                    }
                    continue;
                }
            };
            map.insert(
                k.clone(),
                InflightEntry {
                    seq,
                    cancel: cancel_src.clone(),
                },
            );
            drop(map);

            let timeout_ms = parsed_opt
                .as_ref()
                .map(extract_timeout_ms)
                .unwrap_or(DEFAULT_CALL_TIMEOUT_MS);
            let backend_ref = Arc::clone(&backend_arc);
            let apps_ref = Arc::clone(&apps);
            let pol_ref = Arc::clone(&policy);
            let out_ref = Arc::clone(&stdout);
            let inflight_ref = Arc::clone(&inflight);
            let broken_ref = Arc::clone(&pipe_broken);
            let k_owned = k.clone();
            let id_owned = resp_id.clone();
            let parsed_val = parsed_opt.unwrap_or(Value::Null);

            join_set.spawn(async move {
                let replied = Arc::new(AtomicBool::new(false));
                let replied_task = Arc::clone(&replied);
                let out_task = Arc::clone(&out_ref);
                let id_task = id_owned.clone();
                let cancel_for_timer = cancel_src.clone();

                // Dispatch execution; `_permit` lives strictly INSIDE the actual worker until exit!
                let handle = match backend_ref.as_ref() {
                    ServerBackend::Local { index, fulltext } => {
                        let idx_ref = Arc::clone(index);
                        let ft_ref = fulltext.clone();
                        let line_owned = line;
                        let inflight_done = Arc::clone(&inflight_ref);
                        let k_done = k_owned.clone();
                        let rt_handle = tokio::runtime::Handle::current();

                        tokio::task::spawn_blocking(move || {
                            let _permit = permit; // released ONLY when blocking thread actually exits
                            let out = idx_ref.read().ok().and_then(|guard| {
                                handle_jsonrpc_line_full(
                                    &line_owned,
                                    &guard,
                                    ft_ref.as_deref(),
                                    &apps_ref,
                                    &pol_ref,
                                    Some(&cancel_tok),
                                )
                            });
                            let inflight_cleanup = inflight_done;
                            let k_cleanup = k_done;
                            rt_handle.block_on(async move {
                                let mut map = inflight_cleanup.lock().await;
                                if map.get(&k_cleanup).is_some_and(|e| e.seq == seq) {
                                    map.remove(&k_cleanup);
                                }
                            });
                            out
                        })
                    }
                    ServerBackend::DaemonIpc { socket_path } => {
                        let sock = socket_path.clone();
                        let inflight_done = Arc::clone(&inflight_ref);
                        let k_done = k_owned.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let out = handle_ipc_request(
                                &sock,
                                &parsed_val,
                                &apps_ref,
                                &pol_ref,
                                timeout_ms,
                                &cancel_tok,
                            )
                            .await;
                            let mut map = inflight_done.lock().await;
                            if map.get(&k_done).is_some_and(|e| e.seq == seq) {
                                map.remove(&k_done);
                            }
                            out
                        })
                    }
                };

                // Watchdog timer cooperatively cancels `cancel_src` instead of dropping the task!
                let mut handle_fused = handle;
                tokio::select! {
                    res = &mut handle_fused => {
                        if !replied_task.swap(true, Ordering::AcqRel) {
                            let msg = match res {
                                Ok(Some(m)) => Some(m),
                                Ok(None) => None,
                                Err(_) => Some(jsonrpc_error(id_task, -32603, "internal task failure")),
                            };
                            if let Some(m) = msg {
                                if write_line(&out_task, &m).await.is_err() {
                                    broken_ref.store(true, Ordering::Release);
                                }
                            }
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(timeout_ms + 50)) => {
                        cancel_for_timer.cancel();
                        if !replied_task.swap(true, Ordering::AcqRel) {
                            let msg = jsonrpc_error(
                                id_task,
                                -32001,
                                &format!("request timed out after {timeout_ms}ms"),
                            );
                            if write_line(&out_task, &msg).await.is_err() {
                                broken_ref.store(true, Ordering::Release);
                            }
                        }
                        // Await task exit in background (permit remains held until thread returns).
                        let _ = handle_fused.await;
                    }
                }
            });
        } else {
            // `id: null` with invalid JSON-RPC envelope (e.g. missing jsonrpc: "2.0").
            let err = jsonrpc_error(Value::Null, -32600, "invalid request: missing non-null id");
            if let Err(io_err) = write_line(&stdout, &err).await {
                if io_err.kind() == std::io::ErrorKind::BrokenPipe {
                    break;
                }
                return Err(io_err);
            }
        }
    }

    // Abnormal/normal EOF: cancel every remaining in-flight request immediately and drain boundedly.
    {
        let map = inflight.lock().await;
        for entry in map.values() {
            entry.cancel.cancel();
        }
    }
    let drain = async { while join_set.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, drain).await;
    Ok(())
}

async fn handle_ipc_request(
    socket_path: &Path,
    parsed: &Value,
    apps: &[DesktopEntry],
    policy: &SearchPolicy,
    timeout_ms: u64,
    cancel: &CancellationToken,
) -> Option<String> {
    if parsed.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        let id = parsed.get("id").cloned().unwrap_or(Value::Null);
        return Some(jsonrpc_error(
            id,
            -32600,
            "invalid request: jsonrpc must be '2.0'",
        ));
    }
    let id = parsed.get("id").cloned()?;
    let method = parsed
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();

    if method == "tools/call" {
        if let Some(params) = parsed.get("params").filter(|v| v.is_object()) {
            if params.get("name").and_then(Value::as_str) == Some("ltk_search_files") {
                if cancel.is_cancelled() {
                    return Some(jsonrpc_error(id, -32800, "request cancelled"));
                }
                let args = params.get("arguments").unwrap_or(&Value::Null);
                let Some(query) = args.get("query").and_then(Value::as_str) else {
                    return Some(jsonrpc_error(
                        id,
                        -32602,
                        "missing or non-string required argument: query",
                    ));
                };
                if query.len() > MAX_QUERY_LEN {
                    return Some(jsonrpc_error(
                        id,
                        -32602,
                        &format!("query exceeds max length of {MAX_QUERY_LEN} bytes"),
                    ));
                }
                let mode = match args.get("mode") {
                    None => "filename".to_string(),
                    Some(v) => match v.as_str() {
                        Some(m @ ("filename" | "path" | "fuzzy" | "content")) => m.to_string(),
                        Some(other) => {
                            return Some(jsonrpc_error(
                                id,
                                -32602,
                                &format!("invalid search mode: {other}"),
                            ));
                        }
                        None => return Some(jsonrpc_error(id, -32602, "mode must be a string")),
                    },
                };
                let offset = match parse_bounded_usize(args.get("offset"), 0, MAX_SEARCH_OFFSET) {
                    Ok(Some(v)) => v,
                    Ok(None) => 0,
                    Err(msg) => return Some(jsonrpc_error(id, -32602, msg)),
                };
                let max_lim = policy.max_limit.min(MAX_SEARCH_LIMIT);
                let limit = match parse_bounded_usize(args.get("limit"), 1, max_lim) {
                    Ok(Some(v)) => v,
                    Ok(None) => policy.default_limit.min(max_lim),
                    Err(msg) => return Some(jsonrpc_error(id, -32602, msg)),
                };

                let cmd = IpcCommand::SearchFiles {
                    query: query.to_string(),
                    mode,
                    offset,
                    limit,
                };
                let mut cancel_wait = cancel.clone();
                let res = tokio::select! {
                    r = send_request(socket_path, cmd, timeout_ms) => r,
                    _ = cancel_wait.cancelled() => {
                        return Some(jsonrpc_error(id, -32800, "request cancelled"));
                    }
                };
                if cancel.is_cancelled() {
                    return Some(jsonrpc_error(id, -32800, "request cancelled"));
                }
                return Some(match res {
                    Ok(env) => match env.response {
                        IpcResponse::SearchData { json: text } => {
                            if is_legacy_search_result_json(&text) {
                                jsonrpc_ok(
                                    id,
                                    json!({
                                        "content": [{ "type": "text", "text": text }]
                                    }),
                                )
                            } else {
                                jsonrpc_error(id, -32603, "invalid daemon search result JSON")
                            }
                        }
                        IpcResponse::Error { code, .. }
                            if code == "search_serialization_failed" =>
                        {
                            jsonrpc_error(
                                id,
                                -32603,
                                "daemon search result cannot be serialized as JSON",
                            )
                        }
                        IpcResponse::Error { message, .. } => jsonrpc_error(id, -32000, &message),
                        _ => jsonrpc_error(id, -32603, "unexpected daemon IPC response"),
                    },
                    Err(ltk_ipc::IpcError::Timeout { timeout_ms }) => jsonrpc_error(
                        id,
                        -32001,
                        &format!("daemon timed out after {timeout_ms}ms"),
                    ),
                    Err(err) => jsonrpc_error(id, -32000, &format!("daemon IPC error: {err}")),
                });
            }
        }
    }

    let empty = FileIndex::new();
    let line = serde_json::to_string(parsed).unwrap_or_default();
    handle_jsonrpc_line_full(&line, &empty, None, apps, policy, Some(cancel))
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ltk_core::PrivacyConfig;

    #[test]
    fn mcp_json_serialization_failure_preserves_request_id_and_redacts_path() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let raw = PathBuf::from(OsString::from_vec(b"/private/synthetic\xff".to_vec()));
        let response: Value = serde_json::from_str(&tool_result_json(json!("same-id"), &raw))
            .expect("valid JSON-RPC response");
        assert_eq!(response["id"], "same-id");
        assert_eq!(response["error"]["code"], -32603);
        assert!(response.get("result").is_none());
        assert!(!response.to_string().contains("/private"));
        let valid = PathBuf::from("/synthetic/readme");
        let response: Value =
            serde_json::from_str(&tool_result_json(json!(5), &valid)).expect("valid response");
        assert_eq!(response["id"], 5);
        assert!(response.get("error").is_none());
        assert_eq!(
            response["result"]["content"][0]["text"],
            "\"/synthetic/readme\""
        );
    }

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

        let bad_json = handle_jsonrpc_line("{broken", &idx, &[], &policy, None);
        assert!(bad_json.as_deref().is_some_and(|s| s.contains("-32700")));

        let bad_mode = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ltk_search_files","arguments":{"query":"x","mode":"regex_invalid"}}}"#;
        assert!(handle_jsonrpc_line(bad_mode, &idx, &[], &policy, None)
            .as_deref()
            .is_some_and(|s| s.contains("-32602")));

        let bad_limit = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ltk_search_files","arguments":{"query":"x","limit":-5}}}"#;
        assert!(handle_jsonrpc_line(bad_limit, &idx, &[], &policy, None)
            .as_deref()
            .is_some_and(|s| s.contains("-32602")));

        let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        assert!(handle_jsonrpc_line(ping, &idx, &[], &policy, None)
            .as_deref()
            .is_some_and(|s| s.contains("\"result\":{}")));

        let preview_ok = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"ltk_preview_file","arguments":{{"path":"{}","max_bytes":100}}}}}}"#,
            root.join("readme.md").display()
        );
        assert!(handle_jsonrpc_line(&preview_ok, &idx, &[], &policy, None)
            .as_deref()
            .is_some_and(|s| s.contains("hello mcp")));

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
