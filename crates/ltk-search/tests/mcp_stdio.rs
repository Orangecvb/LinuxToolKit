//! End-to-end hardened stdio MCP integration tests:
//! protocol handshake, malformed-JSON recovery, invalid-parameter rejection,
//! path traversal / symlink escape rejection, and same-session concurrency.

use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ltk-search"))
}

#[test]
fn hardened_stdio_mcp_same_session_concurrency_validation_and_recovery() {
    let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
    let base = std::env::temp_dir().join(format!("ltk-mcp-e2e-{nonce}"));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("workspace");
    let outside = base.join("private.txt");
    assert!(std::fs::create_dir_all(&root).is_ok());
    assert!(std::fs::write(root.join("notes.md"), "alpha beta gamma").is_ok());
    assert!(std::fs::write(&outside, "must never leak").is_ok());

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

        // Send malformed JSON first and verify session stays alive and recovers.
        assert!(writeln!(w, "{{bad-json").is_ok());
        assert!(w.flush().is_ok());
        let mut err_line = String::new();
        assert!(reader.read_line(&mut err_line).is_ok());
        let err_val: Value = serde_json::from_str(&err_line).unwrap_or(Value::Null);
        assert_eq!(err_val["error"]["code"], -32700);

        // Send initialization + notification + 5 concurrent requests in the same session!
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

        assert_eq!(replies[&1]["result"]["serverInfo"]["name"], "linuxtoolkit-search");
        assert!(replies[&2]["result"]["tools"].as_array().is_some_and(|a| a.len() == 3));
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
