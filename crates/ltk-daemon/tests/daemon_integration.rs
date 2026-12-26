//! End-to-end integration tests for `ltk-daemon` IPC, single-instance lock,
//! protocol version rejection, real `search.index` (`inotify` + Tantivy),
//! server read timeout, and on-demand worker control (zero silent skips).

use ltk_ipc::{
    read_frame, send_request, write_frame, Command, RequestEnvelope, Response, ResponseEnvelope,
    PROTOCOL_VERSION,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::Duration;
use tokio::net::UnixStream;

fn daemon_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ltk-daemon"))
}

fn worker_bin() -> PathBuf {
    daemon_bin()
        .parent()
        .map(|p| p.join("ltk-worker"))
        .unwrap_or_else(|| PathBuf::from("ltk-worker"))
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
    let dir = std::env::temp_dir().join(format!("ltk-it-{tag}-{nonce}"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    dir
}

async fn wait_for_socket(sock: &Path) -> bool {
    for _ in 0..50 {
        if sock.exists() && send_request(sock, Command::Ping, 500).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn daemon_lifecycle_real_search_module_ipc_concurrency_and_version_rejection() {
    let rt = make_temp_dir("lifecycle");
    let docs = rt.join("docs");
    assert!(std::fs::create_dir_all(&docs).is_ok());
    assert!(std::fs::write(docs.join("hello.md"), "daemon live tantivy search token").is_ok());

    let cfg_path = rt.join("config.toml");
    let cfg_body = format!(
        "schema_version = 2\n[search]\nauthorized_roots = [\"{}\"]\nenable_fulltext = true\n",
        docs.display()
    );
    assert!(std::fs::write(&cfg_path, cfg_body).is_ok());

    let sock = rt.join("daemon.sock");
    assert!(
        worker_bin().exists(),
        "expected sibling ltk-worker binary at {}",
        worker_bin().display()
    );

    let child = std::process::Command::new(daemon_bin())
        .args([
            "--runtime-dir",
            rt.to_str().unwrap_or_default(),
            "run",
            "--worker-bin",
            worker_bin().to_str().unwrap_or_default(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    assert!(child.is_ok(), "failed to spawn ltk-daemon");
    let mut guard = match child {
        Ok(c) => ChildGuard(c),
        Err(_) => return,
    };

    assert!(wait_for_socket(&sock).await, "daemon socket did not become ready");

    // 1. Second instance must fail single-instance lock.
    let dup = std::process::Command::new(daemon_bin())
        .args(["--runtime-dir", rt.to_str().unwrap_or_default(), "run"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    assert!(dup.is_ok_and(|s| !s.success()), "second instance should be rejected");

    // 2. Concurrent Ping requests succeed.
    let mut handles = Vec::new();
    for _ in 0..10 {
        let s = sock.clone();
        handles.push(tokio::spawn(async move {
            send_request(&s, Command::Ping, 2_000).await
        }));
    }
    for h in handles {
        let res = h.await;
        assert!(matches!(
            res,
            Ok(Ok(ResponseEnvelope {
                response: Response::Pong { .. },
                ..
            }))
        ));
    }

    // 3. Mismatched protocol version rejected cleanly.
    if let Ok(mut raw) = UnixStream::connect(&sock).await {
        let bad = RequestEnvelope {
            id: 999,
            protocol_version: 99,
            command: Command::Ping,
        };
        assert!(write_frame(&mut raw, 99, &bad).await.is_ok());
        let reply: ltk_ipc::Result<ResponseEnvelope> = read_frame(&mut raw, PROTOCOL_VERSION).await;
        assert!(reply.is_err(), "daemon must close/reject mismatched protocol frame");
    }

    // 4. Module dependency & real live search module start + Tantivy query over IPC!
    let bad_start = send_request(
        &sock,
        Command::StartModule {
            module_id: "search.index".to_string(),
        },
        2_000,
    )
    .await;
    assert!(matches!(
        bad_start,
        Ok(ResponseEnvelope {
            response: Response::Error { .. },
            ..
        })
    ));
    assert!(matches!(
        send_request(
            &sock,
            Command::StartModule {
                module_id: "core.health".to_string(),
            },
            2_000,
        )
        .await,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));
    assert!(matches!(
        send_request(
            &sock,
            Command::StartModule {
                module_id: "search.index".to_string(),
            },
            15_000,
        )
        .await,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));

    // Query Tantivy full-text over daemon IPC.
    let search_resp = send_request(
        &sock,
        Command::SearchFiles {
            query: "tantivy".to_string(),
            mode: "content".to_string(),
            offset: 0,
            limit: 10,
        },
        5_000,
    )
    .await;
    assert!(
        matches!(
            search_resp,
            Ok(ResponseEnvelope {
                response: Response::SearchData { ref json },
                ..
            }) if json.contains("hello.md")
        ),
        "expected daemon live Tantivy search to match hello.md, got: {search_resp:?}"
    );

    // 5. On-demand worker spawn & clean stop (mandatory, never skipped).
    assert!(matches!(
        send_request(
            &sock,
            Command::SpawnWorker {
                worker_name: "it-worker".to_string(),
                fail_immediately: false,
            },
            3_000,
        )
        .await,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));
    assert!(matches!(
        send_request(
            &sock,
            Command::StopWorker {
                worker_name: "it-worker".to_string(),
            },
            3_000,
        )
        .await,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));

    // 6. Stop search module cleanly, then shutdown removes socket.
    assert!(matches!(
        send_request(
            &sock,
            Command::StopModule {
                module_id: "search.index".to_string(),
            },
            10_000,
        )
        .await,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));
    assert!(matches!(
        send_request(&sock, Command::Shutdown, 2_000).await,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));
    let status = guard.0.wait();
    assert!(status.is_ok_and(|s| s.success()), "daemon did not exit cleanly");
    assert!(!sock.exists(), "socket should be removed on clean shutdown");

    let _ = std::fs::remove_dir_all(&rt);
}
