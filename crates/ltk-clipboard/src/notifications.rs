//! Optional, user-enabled clipboard notifications via the system `notify-send` helper.

use crate::types::ClipboardPolicy;
use std::path::Path;
use std::process::{Command, Stdio};

fn helper() -> String {
    std::env::var("LTK_NOTIFY_SEND")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "/usr/bin/notify-send".to_string())
}

fn can_notify(policy: &ClipboardPolicy) -> bool {
    policy.notifications_enabled && Path::new(&helper()).is_file()
}

fn send(summary: &str, body: &str) {
    if let Ok(mut child) = Command::new(helper())
        .args(["--app-name", "LinuxToolKit", "--", summary, body])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

/// Sends a bounded, non-sensitive capture notification when notifications are enabled.
pub fn notify_capture(policy: &ClipboardPolicy, preview: &str, suppressed: bool) {
    if suppressed || !can_notify(policy) {
        return;
    }
    if policy.notification_preview {
        let body: String = preview
            .chars()
            .take(policy.preview_max_chars.min(240))
            .collect();
        send("LinuxToolKit 剪贴板", &body);
    } else {
        send("LinuxToolKit 剪贴板", "剪贴板内容已记录");
    }
}

/// Sends a generic private-mode status notification without clipboard content.
pub fn notify_private_mode(policy: &ClipboardPolicy, enabled: bool) {
    if !can_notify(policy) {
        return;
    }
    send(
        "LinuxToolKit 剪贴板",
        if enabled {
            "私密模式已开启，历史已隐藏"
        } else {
            "私密模式已关闭"
        },
    );
}
