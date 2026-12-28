//! End-to-end integration tests for `ltk-daemon`:
//! - Single-instance lock & protocol version rejection
//! - Real `search.index` (`inotify` + Tantivy) module health & IPC queries
//! - Slow-client `IPC_READ_TIMEOUT` enforcement without starving healthy clients
//! - Multi-process consistency & writer lock conflict enforcement (`ltk-daemon` + `ltk-search`)
//! - On-demand worker control (zero silent skips)

use ltk_ipc::{
    read_frame, send_request, write_frame, Command, RequestEnvelope, Response, ResponseEnvelope,
    PROTOCOL_VERSION,
};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

fn daemon_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ltk-daemon"))
}

fn sibling_bin(name: &str) -> PathBuf {
    daemon_bin()
        .parent()
        .map(|p| p.join(name))
        .unwrap_or_else(|| PathBuf::from(name))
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
async fn launcher_ipc_lists_stores_and_previews_only_authorized_files(
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = make_temp_dir("launcher");
    let docs = rt.join("docs");
    let data = rt.join("xdg-data");
    let apps = data.join("applications");
    let state_dir = rt.join("state");
    std::fs::create_dir_all(&docs)?;
    std::fs::create_dir_all(&apps)?;
    std::fs::create_dir_all(&state_dir)?;

    let allowed_file = docs.join("allowed.txt");
    let other_file = rt.join("outside.txt");
    std::fs::write(&allowed_file, "public preview fixture")?;
    std::fs::write(&other_file, "outside preview root")?;
    std::fs::write(
        apps.join("fixture.desktop"),
        "[Desktop Entry]\nName=Fixture App\nType=Application\nExec=/bin/true\n",
    )?;
    std::fs::write(
        state_dir.join("commands.json"),
        br#"{"commands":{"demo-command":{"id":"demo-command","title":"Sample Command","program":"/bin/true","requires_confirmation":true}}}"#,
    )?;
    std::fs::write(
        state_dir.join("bookmarks.json"),
        br#"{"bookmarks":{"demo-bookmark":{"id":"demo-bookmark","title":"Sample Bookmark","target":"https://example.invalid"}}}"#,
    )?;
    std::fs::write(
        rt.join("config.toml"),
        format!(
            "schema_version = 3\n[search]\nauthorized_roots = [\"{}\"]\nenable_fulltext = false\n[nearby]\nenabled = false\n[fonts]\nenabled = false\n[tray]\nenabled = false\n[modules.\"core.health\"]\nenabled = true\n[modules.\"search.index\"]\nenabled = false\n[modules.\"clipboard.manager\"]\nenabled = false\n[modules.\"nearby.mta\"]\nenabled = false\n[modules.\"fonts.manager\"]\nenabled = false\n[modules.\"tray.enhanced\"]\nenabled = false\n[modules.\"desktop.windows\"]\nenabled = false\n[modules.\"input.gestures\"]\nenabled = false\n[modules.\"image.tools\"]\nenabled = false\n[modules.\"automation.engine\"]\nenabled = false\n",
            docs.display()
        ),
    )?;

    let sock = rt.join("daemon.sock");
    let home = rt.join("home");
    let config = rt.join("xdg-config");
    let cache = rt.join("xdg-cache");
    let state = rt.join("xdg-state");
    let runtime = rt.join("xdg-runtime");
    for dir in [&home, &config, &cache, &state, &runtime] {
        std::fs::create_dir_all(dir)?;
    }
    let mut child = ChildGuard(
        std::process::Command::new(daemon_bin())
            .arg("--runtime-dir")
            .arg(&rt)
            .arg("run")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_CACHE_HOME", &cache)
            .env("XDG_STATE_HOME", &state)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}/never-bus", rt.display()),
            )
            .env("XDG_DATA_DIRS", &data)
            .env("XDG_DATA_HOME", &data)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    assert!(wait_for_socket(&sock).await);
    let initial = send_request(&sock, Command::GetStatus, 3_000)
        .await?
        .response;
    let Response::Status {
        modules, workers, ..
    } = initial
    else {
        panic!("expected isolated daemon status");
    };
    assert!(workers.is_empty());
    let running: Vec<_> = modules
        .iter()
        .filter(|m| m.state == ltk_core::module::ModuleState::Running)
        .map(|m| m.descriptor.id.as_str())
        .collect();
    assert_eq!(running, ["core.health"]);

    let apps = send_request(
        &sock,
        Command::ListApps {
            query: "fixture".into(),
            limit: 1,
        },
        3_000,
    )
    .await?
    .response;
    assert!(
        matches!(apps, Response::AppEntries { items } if items.len() == 1 && items[0]["id"] == "fixture")
    );

    let commands = send_request(
        &sock,
        Command::ListCommands {
            query: "sample".into(),
        },
        3_000,
    )
    .await?
    .response;
    assert!(
        matches!(commands, Response::CommandEntries { items } if items.len() == 1 && items[0]["id"] == "demo-command")
    );

    let bookmarks = send_request(
        &sock,
        Command::ListBookmarks {
            query: "sample".into(),
        },
        3_000,
    )
    .await?
    .response;
    assert!(
        matches!(bookmarks, Response::BookmarkEntries { items } if items.len() == 1 && items[0]["id"] == "demo-bookmark")
    );

    let started = send_request(
        &sock,
        Command::StartModule {
            module_id: "search.index".into(),
        },
        8_000,
    )
    .await?
    .response;
    assert!(
        matches!(started, Response::Ok { .. }),
        "start status: {started:?}"
    );
    let status = send_request(&sock, Command::GetStatus, 3_000)
        .await?
        .response;
    let Response::Status {
        modules, workers, ..
    } = status
    else {
        panic!("expected isolated daemon status");
    };
    assert!(workers.is_empty());
    let mut running: Vec<_> = modules
        .iter()
        .filter(|m| m.state == ltk_core::module::ModuleState::Running)
        .map(|m| m.descriptor.id.as_str())
        .collect();
    running.sort_unstable();
    assert_eq!(running, ["core.health", "search.index"]);

    let preview = send_request(
        &sock,
        Command::PreviewFile {
            path: allowed_file.to_string_lossy().into_owned(),
        },
        3_000,
    )
    .await?
    .response;
    assert!(
        matches!(preview, Response::FilePreview { content, truncated: false, .. } if content == "public preview fixture")
    );

    let outside = send_request(
        &sock,
        Command::PreviewFile {
            path: other_file.to_string_lossy().into_owned(),
        },
        3_000,
    )
    .await?
    .response;
    assert!(matches!(outside, Response::Error { .. }));

    let _ = send_request(&sock, Command::Shutdown, 3_000).await;
    assert!(child.0.wait()?.success());
    let _ = std::fs::remove_dir_all(&rt);
    Ok(())
}

#[tokio::test]
async fn daemon_lifecycle_search_health_multiprocess_lock_and_slow_client() {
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
    let worker = sibling_bin("ltk-worker");
    let search_cli = sibling_bin("ltk-search");
    assert!(
        worker.exists(),
        "expected sibling ltk-worker at {}",
        worker.display()
    );
    assert!(
        search_cli.exists(),
        "expected sibling ltk-search at {}",
        search_cli.display()
    );

    let child = std::process::Command::new(daemon_bin())
        .args([
            "--runtime-dir",
            rt.to_str().unwrap_or_default(),
            "run",
            "--worker-bin",
            worker.to_str().unwrap_or_default(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    assert!(child.is_ok(), "failed to spawn ltk-daemon");
    let mut guard = match child {
        Ok(c) => ChildGuard(c),
        Err(_) => return,
    };

    assert!(
        wait_for_socket(&sock).await,
        "daemon socket did not become ready"
    );

    // 1. Second daemon instance rejected by single-instance lock.
    let dup = std::process::Command::new(daemon_bin())
        .args(["--runtime-dir", rt.to_str().unwrap_or_default(), "run"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    assert!(
        dup.is_ok_and(|s| !s.success()),
        "second instance should be rejected"
    );

    // 2. Concurrent Ping requests succeed.
    let mut handles = Vec::new();
    for _ in 0..10 {
        let s = sock.clone();
        handles.push(tokio::spawn(async move {
            send_request(&s, Command::Ping, 2_000).await
        }));
    }
    for h in handles {
        assert!(matches!(
            h.await,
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
        assert!(
            reply.is_err(),
            "daemon must close/reject mismatched protocol frame"
        );
    }

    // 4. Slow client sends partial header and stalls past IPC_READ_TIMEOUT (5s) -> server closes it.
    let mut slow_client = match UnixStream::connect(&sock).await {
        Ok(s) => s,
        Err(e) => panic!("slow client connect failed: {e}"),
    };
    assert!(slow_client.write_all(b"LTKI").await.is_ok());
    assert!(slow_client.flush().await.is_ok());
    // Healthy client responds immediately while slow client stalls!
    assert!(matches!(
        send_request(&sock, Command::Ping, 1_000).await,
        Ok(ResponseEnvelope {
            response: Response::Pong { .. },
            ..
        })
    ));
    let t_wait = Instant::now();
    let mut sink = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(8), slow_client.read(&mut sink)).await;
    assert!(
        matches!(read_res, Ok(Ok(0)) | Ok(Err(_))),
        "expected daemon to drop slow client after IPC_READ_TIMEOUT, got: {read_res:?}"
    );
    assert!(
        t_wait.elapsed() >= Duration::from_secs(4),
        "slow client closed unexpectedly early: {:?}",
        t_wait.elapsed()
    );

    // 5. Module dependency + real live search.index start + real health verification.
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

    // Verify GetSearchHealth reports real healthy state, writer lock held, and fulltext doc count.
    let health_env = send_request(&sock, Command::GetSearchHealth, 2_000).await;
    assert!(
        matches!(
            health_env,
            Ok(ResponseEnvelope {
                response: Response::SearchData { ref json },
                ..
            }) if json.contains("\"state\":\"healthy\"")
                && json.contains("\"writer_lock_held\":true")
                && json.contains("\"pending_sync\":false")
                && json.contains("\"fulltext_docs\":1")
        ),
        "expected real healthy search index status, got: {health_env:?}"
    );

    // 6. Multi-process writer lock conflict: standalone `ltk-search index` on SAME index file MUST fail!
    let idx_file = rt.join("state").join("search-index.json");
    let ft_dir = rt.join("state").join("tantivy");
    let conflict = std::process::Command::new(&search_cli)
        .args([
            "--standalone",
            "--root",
            docs.to_str().unwrap_or_default(),
            "--index-file",
            idx_file.to_str().unwrap_or_default(),
            "--fulltext-dir",
            ft_dir.to_str().unwrap_or_default(),
            "index",
        ])
        .output();
    assert!(
        conflict.as_ref().is_ok_and(
            |o| !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("lock")
        ),
        "standalone writer must fail with lock conflict while daemon owns index: {conflict:?}"
    );

    // 7. Create a new file live and verify BOTH `ltk-search query --daemon-socket` AND
    //    `ltk-search mcp-stdio --daemon-socket` see the live update from daemon authority!
    assert!(std::fs::write(docs.join("live_shared.md"), "shared_ipc_authority_token").is_ok());
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut cli_seen = false;
    while Instant::now() < deadline {
        let out = std::process::Command::new(&search_cli)
            .args([
                "--daemon-socket",
                sock.to_str().unwrap_or_default(),
                "query",
                "shared_ipc_authority_token",
                "--mode",
                "content",
            ])
            .output();
        if out.as_ref().is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).contains("live_shared.md")
        }) {
            cli_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        cli_seen,
        "CLI via --daemon-socket must observe live daemon full-text index updates"
    );

    // Verify MCP stdio via --daemon-socket observes the exact same live index!
    let mut mcp = match std::process::Command::new(&search_cli)
        .args([
            "--root",
            docs.to_str().unwrap_or_default(),
            "--daemon-socket",
            sock.to_str().unwrap_or_default(),
            "mcp-stdio",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("failed to spawn mcp-stdio via daemon IPC: {e}"),
    };
    if let (Some(mut w), Some(r)) = (mcp.stdin.take(), mcp.stdout.take()) {
        assert!(writeln!(
            w,
            r#"{{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{{"name":"ltk_search_files","arguments":{{"query":"shared_ipc_authority_token","mode":"content","limit":5}}}}}}"#
        )
        .is_ok());
        assert!(w.flush().is_ok());
        let mut line = String::new();
        assert!(BufReader::new(r).read_line(&mut line).is_ok());
        assert!(
            line.contains("live_shared.md"),
            "MCP via --daemon-socket must observe live daemon update, got: {line}"
        );
        drop(w);
    }
    assert!(mcp.wait().is_ok_and(|s| s.success()));

    // 8. Start real `clipboard.manager` module, verify health, IPC record/list via `ltk-clipboard`,
    //    and verify multi-process writer lock conflict against standalone `ltk-clipboard`.
    let clip_cli = sibling_bin("ltk-clipboard");
    assert!(
        clip_cli.exists(),
        "expected sibling ltk-clipboard at {}",
        clip_cli.display()
    );
    assert!(matches!(
        send_request(
            &sock,
            Command::StartModule {
                module_id: "clipboard.manager".to_string(),
            },
            10_000,
        )
        .await,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));
    let clip_health = send_request(&sock, Command::GetClipboardHealth, 3_000).await;
    assert!(
        matches!(
            clip_health,
            Ok(ResponseEnvelope {
                response: Response::ClipboardData { ref json },
                ..
            }) if json.contains("\"encrypted_at_rest\":true")
                && json.contains("\"writer_lock_held\":true")
        ),
        "expected healthy encrypted clipboard module, got: {clip_health:?}"
    );
    let clip_rec = std::process::Command::new(&clip_cli)
        .args([
            "--daemon-socket",
            sock.to_str().unwrap_or_default(),
            "record-text",
            "daemon_clipboard_ipc_token",
            "--source-app",
            "org.gnome.Terminal",
        ])
        .output();
    assert!(
        clip_rec
            .as_ref()
            .is_ok_and(|o| o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains("\"recorded\"")),
        "clipboard record-text via daemon IPC failed: {clip_rec:?}"
    );
    let clip_list = std::process::Command::new(&clip_cli)
        .args([
            "--daemon-socket",
            sock.to_str().unwrap_or_default(),
            "list",
            "daemon_clipboard_ipc_token",
        ])
        .output();
    assert!(
        clip_list.as_ref().is_ok_and(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains("daemon_clipboard_ipc_token")
        }),
        "clipboard list via daemon IPC failed: {clip_list:?}"
    );
    let clip_state_dir = rt.join("state").join("clipboard");
    let clip_conflict = std::process::Command::new(&clip_cli)
        .args([
            "--standalone",
            "--state-dir",
            clip_state_dir.to_str().unwrap_or_default(),
            "health",
        ])
        .output();
    assert!(
        clip_conflict.as_ref().is_ok_and(|o| {
            !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("lock conflict")
        }),
        "standalone ltk-clipboard must fail with lock conflict while daemon owns store: {clip_conflict:?}"
    );
    assert!(matches!(
        send_request(
            &sock,
            Command::StopModule {
                module_id: "clipboard.manager".to_string(),
            },
            10_000,
        )
        .await,
        Ok(ResponseEnvelope {
            response: Response::Ok { .. },
            ..
        })
    ));
    let stopped_health = send_request(&sock, Command::GetClipboardHealth, 3_000).await;
    assert!(
        matches!(
            stopped_health,
            Ok(ResponseEnvelope {
                response: Response::Error { ref code, .. },
                ..
            }) if code == "clipboard_health_unavailable"
        ),
        "stopped clipboard module must report unavailable: {stopped_health:?}"
    );
    let clip_standalone_after_stop = std::process::Command::new(&clip_cli)
        .args([
            "--standalone",
            "--state-dir",
            clip_state_dir.to_str().unwrap_or_default(),
            "health",
        ])
        .output();
    assert!(
        clip_standalone_after_stop
            .as_ref()
            .is_ok_and(|o| o.status.success()),
        "clipboard writer lock must be released after module stop: {clip_standalone_after_stop:?}"
    );

    // 9. On-demand worker spawn & stop.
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

    // 9. Clean stop & shutdown removes socket.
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
    assert!(
        status.is_ok_and(|s| s.success()),
        "daemon did not exit cleanly"
    );
    assert!(!sock.exists(), "socket should be removed on clean shutdown");

    let _ = std::fs::remove_dir_all(&rt);
}
