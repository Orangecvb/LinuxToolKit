//! Notification configuration and private-mode privacy regression tests.

use ltk_clipboard::{
    BackendKind, ClipboardBackendProbe, ClipboardPolicy, ClipboardRpcRequest, ClipboardRpcResponse,
    ClipboardService, SelectedClipboardBackend,
};
use ltk_platform::SessionKind;
use std::error::Error;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn Error>>;

fn backend() -> SelectedClipboardBackend {
    SelectedClipboardBackend::from_probe(ClipboardBackendProbe {
        backend_kind: BackendKind::PortalSessionRequired,
        backend_name: "xdg-portal-clipboard-session".to_string(),
        session_kind: SessionKind::Wayland,
        desktop: Some("ubuntu:GNOME".to_string()),
        has_wlr_data_control: false,
        has_ext_data_control: false,
        has_wl_clipboard_tools: false,
        has_xclip: false,
        has_xsel: false,
        has_portal_clipboard: true,
        can_monitor: false,
        can_direct_io: false,
        warning: None,
    })
}

#[test]
fn c002_notifications_are_configurable_and_private_mode_never_leaks_content() -> TestResult {
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("notify.log");
    let helper = dir.path().join("notify-helper");
    std::fs::write(
        &helper,
        format!("#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n", log.display()),
    )?;
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700))?;
    std::env::set_var("LTK_NOTIFY_SEND", &helper);
    let policy = ClipboardPolicy {
        notifications_enabled: true,
        notification_preview: true,
        preview_max_chars: 24,
        cleanup_interval_secs: 0,
        ..ClipboardPolicy::default()
    };
    let state_dir: PathBuf = dir.path().join("state");
    let svc = ClipboardService::open_with_backend(&state_dir, policy, backend())?;
    let rec = svc.handle_request(ClipboardRpcRequest::RecordText {
        text: "notification preview content 1234567890".to_string(),
        mime: None,
        source_app: None,
        mime_hint: None,
    });
    assert!(matches!(rec, ClipboardRpcResponse::Recorded(_)));
    wait_for(&log)?;
    let first = std::fs::read_to_string(&log)?;
    assert!(first.contains("LinuxToolKit 剪贴板"));
    assert!(first.contains("notification preview"));

    let _ = std::fs::remove_file(&log);
    let on = svc.handle_request(ClipboardRpcRequest::SetPrivateMode { enabled: true });
    assert!(matches!(on, ClipboardRpcResponse::Ok { .. }));
    wait_for(&log)?;
    let private_notice = std::fs::read_to_string(&log)?;
    assert!(private_notice.contains("私密模式已开启"));
    assert!(!private_notice.contains("notification preview"));

    let _ = std::fs::remove_file(&log);
    let skipped = svc.handle_request(ClipboardRpcRequest::RecordText {
        text: "secret during private".to_string(),
        mime: None,
        source_app: None,
        mime_hint: None,
    });
    assert!(matches!(skipped, ClipboardRpcResponse::Skipped { .. }));
    std::thread::sleep(Duration::from_millis(200));
    assert!(!log.exists(), "skipped private capture must not notify");
    std::env::remove_var("LTK_NOTIFY_SEND");
    Ok(())
}

fn wait_for(path: &std::path::Path) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if path.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err("notification helper was not invoked".into())
}
