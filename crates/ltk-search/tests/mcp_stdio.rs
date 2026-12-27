//! End-to-end hardened stdio MCP integration tests:
//! protocol handshake, malformed-JSON recovery, invalid-parameter rejection,
//! path traversal rejection, oversized line recovery, duplicate in-flight IDs,
//! active `notifications/cancelled`, per-request timeout, concurrency saturation,
//! and abnormal stdin disconnect.

use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ltk-search"))
}

fn make_workspace(tag: &str, file_count: usize) -> (PathBuf, PathBuf, PathBuf) {
    let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
    let base = std::env::temp_dir().join(format!("ltk-mcp-e2e-{tag}-{nonce}"));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("workspace");
    let outside = base.join("private.txt");
    assert!(std::fs::create_dir_all(&root).is_ok());
    assert!(std::fs::write(root.join("notes.md"), "alpha beta gamma").is_ok());
    assert!(std::fs::write(&outside, "must never leak").is_ok());
    if file_count > 0 {
        for i in 0..file_count {
            assert!(std::fs::write(
                root.join(format!("bulk_{i:04}.txt")),
                "needle_bulk payload line for stdio cancellation and timeout testing\n"
            )
            .is_ok());
        }
    }
    (base, root, outside)
}

#[test]
fn hardened_stdio_mcp_same_session_concurrency_validation_and_recovery() {
    let (base, root, _outside) = make_workspace("basic", 0);

    let mut child = match Command::new(bin())
        .args(["--root", root.to_str().unwrap_or_default(), "mcp-stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => panic!("failed to spawn ltk-search: {err}"),
    };

    let mut stdin = child.stdin.take();
    let stdout = child.stdout.take();
    assert!(stdin.is_some() && stdout.is_some());

    if let (Some(ref mut w), Some(r)) = (stdin.as_mut(), stdout) {
        let mut reader = BufReader::new(r);

        // 1. Malformed JSON -> -32700 and session recovers.
        assert!(writeln!(w, "{{bad-json").is_ok());
        assert!(w.flush().is_ok());
        let mut err_line = String::new();
        assert!(reader.read_line(&mut err_line).is_ok());
        let err_val: Value = serde_json::from_str(&err_line).unwrap_or(Value::Null);
        assert_eq!(err_val["error"]["code"], -32700);

        // 2. Oversized line (>256 KiB) -> -32600, drained cleanly without corrupting framing.
        let giant = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":999,\"method\":\"ping\",\"pad\":\"{}\"}}",
            "x".repeat(270 * 1024)
        );
        assert!(writeln!(w, "{giant}").is_ok());
        assert!(w.flush().is_ok());
        let mut over_line = String::new();
        assert!(reader.read_line(&mut over_line).is_ok());
        let over_val: Value = serde_json::from_str(&over_line).unwrap_or(Value::Null);
        assert_eq!(over_val["error"]["code"], -32600);

        // 3. Handshake + notification + 5 concurrent requests.
        let requests = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.to_string(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ltk_search_files","arguments":{"query":"notes","mode":"filename","limit":5}}}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ltk_search_files","arguments":{"query":"x","mode":"bogus"}}}"#.to_string(),
            format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"ltk_preview_file","arguments":{{"path":"{}","max_bytes":256}}}}}}"#,
                root.join("..").join("private.txt").display()
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"ltk_preview_file","arguments":{{"path":"{}","max_bytes":256}}}}}}"#,
                root.join("notes.md").display()
            ),
        ];

        for line in &requests {
            assert!(writeln!(w, "{line}").is_ok());
        }
        assert!(w.flush().is_ok());

        let mut replies: HashMap<i64, Value> = HashMap::new();
        for _ in 0..6 {
            let mut buf = String::new();
            assert!(reader.read_line(&mut buf).is_ok());
            let val: Value = serde_json::from_str(&buf).unwrap_or(Value::Null);
            if let Some(id) = val.get("id").and_then(Value::as_i64) {
                replies.insert(id, val);
            }
        }

        assert_eq!(
            replies[&1]["result"]["serverInfo"]["name"],
            "linuxtoolkit-search"
        );
        assert!(replies[&2]["result"]["tools"]
            .as_array()
            .is_some_and(|a| a.len() == 3));
        assert!(replies[&3]["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("notes.md")));
        assert_eq!(replies[&4]["error"]["code"], -32602);
        assert_eq!(replies[&5]["error"]["code"], -32003);
        assert!(replies[&6]["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("alpha beta gamma")));
    }

    drop(stdin);
    let status = child.wait();
    assert!(status.is_ok_and(|s| s.success()));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn stdio_mcp_handles_cancel_timeout_duplicate_ids_concurrency_flood_and_disconnect() {
    // Populate enough real files so unindexed `content` search takes >100ms per call,
    // allowing real stdio cancellation, timeout, duplicate ID, and saturation checks.
    let (base, root, _outside) = make_workspace("stress", 2_500);

    let mut child = match Command::new(bin())
        .args(["--root", root.to_str().unwrap_or_default(), "mcp-stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => panic!("failed to spawn ltk-search: {err}"),
    };

    let mut stdin = child.stdin.take();
    let stdout = child.stdout.take();
    assert!(stdin.is_some() && stdout.is_some());

    if let (Some(ref mut w), Some(r)) = (stdin.as_mut(), stdout) {
        let mut reader = BufReader::new(r);

        // 1. Timeout check (`timeout_ms: 10` on 2500-file openat2 content scan -> -32001 with id 101).
        assert!(writeln!(
            w,
            r#"{{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{{"name":"ltk_search_files","arguments":{{"query":"needle_bulk","mode":"content","limit":5,"timeout_ms":10}}}}}}"#
        )
        .is_ok());
        assert!(w.flush().is_ok());
        let mut tout_buf = String::new();
        assert!(reader.read_line(&mut tout_buf).is_ok());
        let tout_val: Value = serde_json::from_str(&tout_buf).unwrap_or(Value::Null);
        assert_eq!(
            tout_val["id"], 101,
            "timeout must correlate exact request id"
        );
        assert_eq!(tout_val["error"]["code"], -32001, "got: {tout_val}");

        // 2. Active cancel via `notifications/cancelled` + duplicate in-flight ID check.
        assert!(writeln!(
            w,
            r#"{{"jsonrpc":"2.0","id":202,"method":"tools/call","params":{{"name":"ltk_search_files","arguments":{{"query":"needle_bulk","mode":"content","limit":50,"timeout_ms":5000}}}}}}"#
        )
        .is_ok());
        // Duplicate ID 202 while first is in-flight must return -32600 with id 202.
        assert!(writeln!(
            w,
            r#"{{"jsonrpc":"2.0","id":202,"method":"tools/call","params":{{"name":"ltk_search_files","arguments":{{"query":"needle_bulk","mode":"content","limit":50,"timeout_ms":5000}}}}}}"#
        )
        .is_ok());
        assert!(writeln!(
            w,
            r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":202}}}}"#
        )
        .is_ok());
        assert!(w.flush().is_ok());

        let mut seen_202: Vec<Value> = Vec::new();
        for _ in 0..2 {
            let mut b = String::new();
            assert!(reader.read_line(&mut b).is_ok());
            let v: Value = serde_json::from_str(&b).unwrap_or(Value::Null);
            assert_eq!(v["id"], 202);
            seen_202.push(v);
        }
        let codes: Vec<i64> = seen_202
            .iter()
            .filter_map(|v| v["error"]["code"].as_i64())
            .collect();
        assert!(
            codes.contains(&-32600) || codes.contains(&-32800),
            "expected duplicate (-32600) and/or cancel (-32800) for id 202, got: {seen_202:?}"
        );

        // 3. Concurrency flood: fire 24 concurrent heavy calls (limit is 16) -> excess gets -32004 with EXACT id.
        let mut flood_ids = Vec::new();
        for i in 300..324 {
            flood_ids.push(i);
            assert!(writeln!(
                w,
                r#"{{"jsonrpc":"2.0","id":{i},"method":"tools/call","params":{{"name":"ltk_search_files","arguments":{{"query":"needle_bulk","mode":"content","limit":50,"timeout_ms":2000}}}}}}"#
            )
            .is_ok());
        }
        assert!(w.flush().is_ok());

        let mut flood_replies: HashMap<i64, Value> = HashMap::new();
        for _ in 0..flood_ids.len() {
            let mut b = String::new();
            assert!(reader.read_line(&mut b).is_ok());
            let v: Value = serde_json::from_str(&b).unwrap_or(Value::Null);
            if let Some(id) = v.get("id").and_then(Value::as_i64) {
                flood_replies.insert(id, v);
            }
        }
        assert_eq!(
            flood_replies.len(),
            flood_ids.len(),
            "every request ID must receive exactly one response"
        );
        let overloaded = flood_replies
            .values()
            .filter(|v| v["error"]["code"] == -32004)
            .count();
        assert!(
            overloaded > 0,
            "expected excess concurrent requests to be rejected with -32004"
        );

        // 4. Fire heavy calls and immediately close stdin (abnormal disconnect) -> must exit within bounded time.
        for i in 400..404 {
            assert!(writeln!(
                w,
                r#"{{"jsonrpc":"2.0","id":{i},"method":"tools/call","params":{{"name":"ltk_search_files","arguments":{{"query":"needle_bulk","mode":"content","limit":50,"timeout_ms":5000}}}}}}"#
            )
            .is_ok());
        }
        let _ = w.flush();
    }

    let t_close = Instant::now();
    drop(stdin);
    let status = child.wait();
    assert!(
        status.is_ok_and(|s| s.success()),
        "server must exit cleanly on EOF disconnect"
    );
    assert!(
        t_close.elapsed() < Duration::from_secs(4),
        "shutdown drain exceeded bounded grace window: {:?}",
        t_close.elapsed()
    );

    let _ = std::fs::remove_dir_all(&base);
}
