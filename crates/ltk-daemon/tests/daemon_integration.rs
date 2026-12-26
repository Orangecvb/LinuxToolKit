//! End-to-end integration tests for `ltk-daemon` IPC, single-instance lock,
//! protocol version rejection, module lifecycle, and on-demand worker control.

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
    let dir = std::env::temp_dir().join(format!("ltk-it-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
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
async fn daemon_lifecycle_ipc_concurrency_and_version_rejection() {
    let rt = make_temp_dir("lifecycle");
    let sock = rt.join("daemon.sock");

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

    // 3. Mismatched protocol version must be rejected cleanly.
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

    // 4. Module dependency & independent start/stop.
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
    let start_core = send_request(
        &sock,
        Command::StartModule {
            module_id: "core.health".to_string(),
        },
        2_000,
    )
    .await;
    assert!(matches!(
        start_core,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));
    let start_search = send_request(
        &sock,
        Command::StartModule {
            module_id: "search.index".to_string(),
        },
        2_000,
    )
    .await;
    assert!(matches!(
        start_search,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));

    // 5. On-demand worker spawn & clean stop.
    if worker_bin().exists() {
        let spawn = send_request(
            &sock,
            Command::SpawnWorker {
                worker_name: "it-worker".to_string(),
                fail_immediately: false,
            },
            3_000,
        )
        .await;
        assert!(matches!(
            spawn,
            Ok(ResponseEnvelope {
                response: Response::Ok { .. },
                ..
            })
        ));
        let stop_w = send_request(
            &sock,
            Command::StopWorker {
                worker_name: "it-worker".to_string(),
            },
            3_000,
        )
        .await;
        assert!(matches!(
            stop_w,
            Ok(ResponseEnvelope {
                response: Response::Ok { .. },
                ..
            })
        ));
    }

    // 6. Graceful shutdown removes socket.
    let shut = send_request(&sock, Command::Shutdown, 2_000).await;
    assert!(matches!(
        shut,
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
