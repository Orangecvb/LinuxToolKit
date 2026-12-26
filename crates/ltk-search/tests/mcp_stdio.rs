//! End-to-end stdio MCP integration test against the real `ltk-search` binary.

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ltk-search"))
}

#[test]
fn real_stdio_mcp_client_workflow_and_path_traversal_rejection() {
    let base = std::env::temp_dir().join(format!("ltk-mcp-e2e-{}", std::process::id()));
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
        let send = |w: &mut std::process::ChildStdin, reader: &mut BufReader<_>, line: &str| -> Value {
            assert!(writeln!(w, "{line}").is_ok());
            assert!(w.flush().is_ok());
            let mut resp = String::new();
            assert!(reader.read_line(&mut resp).is_ok());
            serde_json::from_str(&resp).unwrap_or(Value::Null)
        };

        let init = send(w, &mut reader, r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
        assert_eq!(init["result"]["serverInfo"]["name"], "linuxtoolkit-search");

        let list = send(w, &mut reader, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
        assert!(list["result"]["tools"].as_array().is_some_and(|a| a.len() == 3));

        let search = send(
            w,
            &mut reader,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ltk_search_files","arguments":{"query":"notes","mode":"filename","limit":5}}}"#,
        );
        let search_text = search["result"]["content"][0]["text"].as_str().unwrap_or_default();
        assert!(search_text.contains("notes.md"));

        // Reject ../ traversal outside authorized root.
        let traversal = root.join("..").join("private.txt");
        let bad_req = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"ltk_preview_file","arguments":{{"path":"{}","max_bytes":256}}}}}}"#,
            traversal.display()
        );
        let bad_resp = send(w, &mut reader, &bad_req);
        assert_eq!(bad_resp["error"]["code"], -32003);

        // Authorized preview succeeds.
        let ok_req = format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"ltk_preview_file","arguments":{{"path":"{}","max_bytes":256}}}}}}"#,
            root.join("notes.md").display()
        );
        let ok_resp = send(w, &mut reader, &ok_req);
        let ok_text = ok_resp["result"]["content"][0]["text"].as_str().unwrap_or_default();
        assert!(ok_text.contains("alpha beta gamma"));
    }

    drop(stdin);
    let status = child.wait();
    assert!(status.is_ok_and(|s| s.success()));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn concurrent_stdio_mcp_clients_succeed_without_interference() {
    let base = std::env::temp_dir().join(format!("ltk-mcp-conc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("ws");
    assert!(std::fs::create_dir_all(&root).is_ok());
    assert!(std::fs::write(root.join("shared.txt"), "concurrent ok").is_ok());

    let mut handles = Vec::new();
    for i in 0..4 {
        let r = root.clone();
        handles.push(std::thread::spawn(move || {
            let mut child = Command::new(bin())
                .args(["--root", r.to_str().unwrap_or_default(), "mcp-stdio"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            let mut w = child.stdin.take()?;
            let rd = child.stdout.take()?;
            let mut reader = BufReader::new(rd);
            let req = format!(
                r#"{{"jsonrpc":"2.0","id":{i},"method":"tools/call","params":{{"name":"ltk_search_files","arguments":{{"query":"shared","mode":"filename"}}}}}}"#
            );
            writeln!(w, "{req}").ok()?;
            w.flush().ok()?;
            let mut resp = String::new();
            reader.read_line(&mut resp).ok()?;
            drop(w);
            let status = child.wait().ok()?;
            Some((status.success(), resp))
        }));
    }

    for h in handles {
        let out = h.join().ok().flatten();
        assert!(out.is_some());
        if let Some((ok, body)) = out {
            assert!(ok);
            assert!(body.contains("shared.txt"));
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}
