// SPDX-License-Identifier: GPL-3.0-only
//! Synthetic xclip fixture, scoped to a child test process (never uses a live clipboard).
#![allow(clippy::unwrap_used, clippy::expect_used)]
use ltk_clipboard::{
    BackendKind, ClipboardBackendProbe, ClipboardPolicy, ClipboardRpcRequest, ClipboardRpcResponse,
    ClipboardService, SelectedClipboardBackend, SkipReason,
};
use ltk_platform::SessionKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn synthetic_backend() -> SelectedClipboardBackend {
    SelectedClipboardBackend::from_probe(ClipboardBackendProbe {
        backend_kind: BackendKind::X11Selection,
        backend_name: "synthetic-xclip".into(),
        session_kind: SessionKind::X11,
        desktop: None,
        has_wlr_data_control: false,
        has_ext_data_control: false,
        has_wl_clipboard_tools: false,
        has_xclip: true,
        has_xsel: false,
        has_portal_clipboard: false,
        can_monitor: true,
        can_direct_io: true,
        warning: None,
    })
}

fn service(root: &Path, name: &str, excluded_apps: Vec<String>) -> ClipboardService {
    ClipboardService::open_with_backend(
        &root.join(name),
        ClipboardPolicy {
            excluded_apps,
            encrypted_at_rest: false,
            cleanup_interval_secs: 0,
            ..ClipboardPolicy::default()
        },
        synthetic_backend(),
    )
    .expect("isolated synthetic service")
}

#[test]
fn passive_capture_uses_only_allowed_synthetic_backend() {
    if let Some(dir) = std::env::var_os("LTK_SYNTHETIC_XCLIP_ROOT") {
        let root = PathBuf::from(dir);
        assert_eq!(std::env::var_os("PATH"), Some(root.as_os_str().to_owned()));
        assert!(root.join("xclip").is_file());
        let log = root.join("calls");
        let exclusions = service(&root, "excluded", vec!["custom-vault".into()]);
        assert!(!exclusions.health_snapshot().can_monitor);
        for source_app in [None, Some(String::new()), Some("  ".into())] {
            assert!(matches!(
                exclusions.handle_request(ClipboardRpcRequest::CaptureFromBackend { source_app }),
                ClipboardRpcResponse::Skipped {
                    reason: SkipReason::UnknownSourceWithExclusions
                }
            ));
        }
        assert!(matches!(
            exclusions.handle_request(ClipboardRpcRequest::CaptureFromBackend {
                source_app: Some("custom-vault".into())
            }),
            ClipboardRpcResponse::Skipped {
                reason: SkipReason::ExcludedApp { .. }
            }
        ));
        assert!(
            !log.exists(),
            "excluded sources cannot invoke MIME or data helper"
        );
        assert_eq!(exclusions.health_snapshot().active_items, 0);
        assert!(matches!(
            exclusions.handle_request(ClipboardRpcRequest::CaptureFromBackend {
                source_app: Some("ordinary-editor".into())
            }),
            ClipboardRpcResponse::Recorded(_)
        ));
        assert_eq!(exclusions.health_snapshot().active_items, 1);
        assert_eq!(
            std::fs::read_to_string(&log).expect("helper log"),
            "TARGETS\ntext/plain\nTARGETS\n"
        );

        let allowed = service(&root, "allowed", vec![]);
        assert!(allowed.health_snapshot().can_monitor);
        assert!(matches!(
            allowed.handle_request(ClipboardRpcRequest::CaptureFromBackend { source_app: None }),
            ClipboardRpcResponse::Recorded(_)
        ));
        assert_eq!(allowed.health_snapshot().active_items, 1);

        let log_before = std::fs::read_to_string(&log).expect("helper log");
        let _ = allowed.handle_request(ClipboardRpcRequest::ExcludeApp {
            app_id: "custom-editor".into(),
        });
        assert!(!allowed.health_snapshot().can_monitor);
        assert!(matches!(
            allowed.handle_request(ClipboardRpcRequest::CaptureFromBackend { source_app: None }),
            ClipboardRpcResponse::Skipped {
                reason: SkipReason::UnknownSourceWithExclusions
            }
        ));
        assert_eq!(
            std::fs::read_to_string(&log).expect("helper log"),
            log_before
        );

        // A second MIME response that differs from the first must not persist the payload.
        std::fs::write(root.join("unstable"), []).expect("unstable marker");
        if root.join("read").exists() {
            std::fs::remove_file(root.join("read")).expect("reset fixture");
        }
        let changing = service(&root, "changing", vec![]);
        match changing.handle_request(ClipboardRpcRequest::CaptureFromBackend { source_app: None })
        {
            ClipboardRpcResponse::Error { code, message } => {
                assert_eq!(code, "backend_unavailable");
                assert!(message.contains("targets changed"));
            }
            _ => panic!("MIME change should block the data"),
        }
        assert_eq!(changing.health_snapshot().active_items, 0);
        return;
    }
    let tmp = tempfile::tempdir().expect("synthetic helper directory");
    let script = tmp.path().join("xclip");
    // All shell operations are built-ins or redirections into the same private fixture.
    std::fs::write(
        &script,
        r#"#!/bin/sh
set -eu
cd "$LTK_SYNTHETIC_XCLIP_ROOT"
printf '%s\n' "$5" >> calls
case "$5" in
  TARGETS)
    if [ -f unstable ] && [ -f read ]; then
      printf 'UTF8_STRING\n'
    else
      printf 'text/plain\n'
    fi ;;
  text/plain)
    : > read
    printf 'ordinary synthetic clipboard value' ;;
  *) exit 2 ;;
esac
"#,
    )
    .expect("write synthetic helper");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
        .expect("make synthetic helper executable");
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "passive_capture_uses_only_allowed_synthetic_backend",
            "--nocapture",
        ])
        .env("LTK_SYNTHETIC_XCLIP_ROOT", tmp.path())
        .env("PATH", tmp.path())
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("isolated subprocess");
    assert!(
        output.status.success(),
        "child: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
