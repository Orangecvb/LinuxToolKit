// SPDX-License-Identifier: GPL-3.0-only
//! User-selected read-only local previews. The image program owns file validation and decoding.

use super::HubWindow;
use ltk_ui::catalog::resolve_allowlisted_binary;
use slint::ComponentHandle;
use std::{
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader},
    process::{Child, Command},
};

const ZENITY: &str = "/usr/bin/zenity";
const MAX_PATH_BYTES: usize = 4095;
const CHOOSER_TIMEOUT: Duration = Duration::from_secs(125);
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const READY: &[u8] = b"LTK_PREVIEW_READY_V1\n";

fn path_syntax(raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if raw.is_empty()
        || raw.len() > MAX_PATH_BYTES
        || raw.chars().any(char::is_control)
        || raw.contains("://")
        || raw.starts_with("//")
        || raw.ends_with('/')
        || !path.is_absolute()
        || path.components().any(|c| c == Component::ParentDir)
        || ["/proc", "/sys", "/dev", "/run"]
            .iter()
            .any(|root| path.starts_with(root))
    {
        return Err(
            "请选择普通本地文件的绝对路径（不含控制字符、父目录跳转或系统虚拟目录）。".into(),
        );
    }
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !matches!(extension.as_str(), "png" | "jpg" | "jpeg" | "txt") {
        return Err("本页只允许明确选择 PNG、JPEG 或 TXT 文件。".into());
    }
    Ok(path.to_path_buf())
}

/// Check known remote mounts before attempting any source-file access.
/// This isn't a sandbox; the strict image CLI performs the actual opened-FD validation.
fn check_network_mounts(path: &Path, mounts: &[PathBuf]) -> Result<(), String> {
    if mounts.iter().any(|mount| path.starts_with(mount)) {
        Err("此文件位于已识别的网络挂载，本地预览未打开。".into())
    } else {
        Ok(())
    }
}

fn selected_path(raw: &str) -> Result<PathBuf, String> {
    let path = path_syntax(raw)?;
    check_network_mounts(&path, &ltk_search::policy::detect_network_mounts())?;
    Ok(path)
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "本地预览后台运行时不可用。".into())
}

async fn cancel_owned(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
}

async fn chooser_output(reader: impl AsyncRead + Unpin) -> Result<Vec<u8>, String> {
    // Bound even anomalous output while waiting for the UI selection.
    let mut reader = reader.take((MAX_PATH_BYTES + 2) as u64);
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| "无法读取文件选择器结果。".to_string())?;
    if bytes.len() > MAX_PATH_BYTES + 1 {
        return Err("文件选择器返回值过长，未采用。".into());
    }
    Ok(bytes)
}

async fn chooser_error_present(reader: impl AsyncRead + Unpin) -> Result<bool, String> {
    // Discriminate a normal cancel from an error without returning raw diagnostic bytes.
    let mut reader = reader.take(4097);
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| "无法确认文件选择器退出状态。".to_string())?;
    if bytes.len() > 4096 {
        return Err("文件选择器诊断输出过多，未采用。".into());
    }
    Ok(bytes.iter().any(|byte| !byte.is_ascii_whitespace()))
}

fn parse_selection(raw: &[u8]) -> Result<PathBuf, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "选择器没有返回 UTF-8 文件路径。")?;
    // Zenity appends exactly a single newline. Any embedded newline is rejected by path_syntax.
    let path = text.strip_suffix('\n').unwrap_or(text);
    path_syntax(path)
}

async fn choose() -> Result<Option<PathBuf>, String> {
    if !std::fs::symlink_metadata(ZENITY).is_ok_and(|meta| meta.file_type().is_file()) {
        return Err("文件选择器不可用；请手动填写绝对路径。".into());
    }
    // Explicit user invocation; no automatic scan of HOME or of any configured search roots.
    let mut child = Command::new(ZENITY)
        .args([
            "--file-selection",
            "--title=选择待预览的本地文件",
            "--filename=/",
            "--file-filter=PNG/JPEG/TXT | *.[Pp][Nn][Gg] *.[Jj][Pp][Gg] *.[Jj][Pp][Ee][Gg] *.[Tt][Xx][Tt]",
            "--timeout=120",
        ])
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "无法打开文件选择器；请手动填写绝对路径。".to_string())?;
    let Some(out) = child.stdout.take() else {
        cancel_owned(&mut child).await;
        return Err("文件选择器输出不可用。".into());
    };
    let Some(errors) = child.stderr.take() else {
        cancel_owned(&mut child).await;
        return Err("文件选择器状态不可用。".into());
    };
    let result = tokio::time::timeout(CHOOSER_TIMEOUT, async {
        tokio::try_join!(chooser_output(out), chooser_error_present(errors), async {
            child
                .wait()
                .await
                .map_err(|_| "无法确认文件选择结果。".to_string())
        })
    })
    .await;
    let (bytes, has_error, status) = match result {
        Ok(Ok(data)) => data,
        Ok(Err(error)) => {
            cancel_owned(&mut child).await;
            return Err(error);
        }
        Err(_) => {
            cancel_owned(&mut child).await;
            return Err("文件选择器等待超时；未打开文件。".into());
        }
    };
    match status.code() {
        Some(0) => parse_selection(&bytes).map(Some),
        Some(1) if !has_error => Ok(None),
        Some(1) => Err("文件选择器已取消或返回错误；未打开文件，可手动填写路径。".into()),
        Some(5) => Err("文件选择器已超时；未打开文件。".into()),
        _ => Err("文件选择器异常退出；请手动填写绝对路径。".into()),
    }
}

async fn read_ready(reader: impl AsyncRead + Unpin) -> Result<(), String> {
    let reader = reader.take((READY.len() + 1) as u64);
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    reader
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| "无法读取预览程序的加载回执。".to_string())?;
    if line != READY {
        return Err("未收到兼容的内容加载回执；文件不可用、程序版本不兼容或预览程序退出。".into());
    }
    Ok(())
}

/// Only this one explicit GUI launch bypasses the general portable status-command list.
/// Its fixed strict/read-only subcommand doesn't use a daemon, config/profile, or capture portal.
async fn preview(path: PathBuf, ready: impl FnOnce()) -> Result<(), String> {
    let exe = resolve_allowlisted_binary("ltk-image")
        .ok_or("未找到受信任的图像预览程序；请检查安装。")?;
    let mut child = Command::new(exe)
        .args(["preview", "--strict-local", "--report-ready", "--"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        // Never capture or show child stderr, which may contain selected paths or file-derived data.
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "无法启动本地图像预览程序。".to_string())?;
    let Some(out) = child.stdout.take() else {
        cancel_owned(&mut child).await;
        return Err("预览程序加载回执不可用。".into());
    };
    let result = tokio::time::timeout(READY_TIMEOUT, read_ready(out)).await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            cancel_owned(&mut child).await;
            return Err(error);
        }
        Err(_) => {
            cancel_owned(&mut child).await;
            return Err("等待预览内容加载超时；已取消本次预览。".into());
        }
    }
    match child.try_wait() {
        Ok(None) => ready(),
        Ok(Some(_)) => return Err("预览程序在显示确认前退出，未确认打开。".into()),
        Err(_) => {
            cancel_owned(&mut child).await;
            return Err("无法确认预览程序仍在运行。".into());
        }
    }
    // A ready preview is a real persistent GUI window, not a short command. Don't apply
    // the startup timeout to its lifetime. Reap only this child when the user closes it.
    if child
        .wait()
        .await
        .map_err(|_| "无法确认预览窗口已退出。".to_string())?
        .success()
    {
        Ok(())
    } else {
        Err("预览程序异常退出。".into())
    }
}

fn finish(window: &HubWindow, note: String) {
    window.set_local_preview_note(note.into());
    window.set_local_preview_busy(false);
}

pub(super) fn wire(window: &HubWindow) {
    window.set_local_preview_note(
        "请选择或填写本地 PNG、JPEG 或 TXT 文件的绝对路径，再明确点击打开。仅只读预览，不采集桌面或联网。".into(),
    );
    let weak = window.as_weak();
    window.on_local_preview_choose(move || {
        let Some(win) = weak.upgrade() else {
            return;
        };
        if win.get_active_tab() != 9 || win.get_operation_busy() || win.get_local_preview_busy() {
            return;
        }
        win.set_local_preview_busy(true);
        win.set_local_preview_note("请选择文件；选择不等于打开。".into());
        let weak = win.as_weak();
        let worker = std::thread::Builder::new()
            .name("ltk-local-preview-choose".into())
            .spawn(move || {
                let result = runtime().and_then(|rt| rt.block_on(choose()));
                let _ = weak.upgrade_in_event_loop(move |window| match result {
                    Ok(Some(path)) => {
                        if let Some(path) = path.to_str() {
                            window.set_local_preview_path(path.into());
                            finish(&window, "已选择文件；请核对路径并点击打开。".into());
                        } else {
                            finish(&window, "文件路径无法无损编码，未采用。".into());
                        }
                    }
                    Ok(None) => finish(&window, "已取消选择；未打开任何文件。".into()),
                    Err(reason) => finish(&window, reason),
                });
            });
        if worker.is_err() {
            finish(&win, "无法启动文件选择后台操作。".into());
        }
    });

    let weak = window.as_weak();
    window.on_local_preview_open(move || {
        let Some(win) = weak.upgrade() else { return; };
        if win.get_active_tab() != 9 || win.get_operation_busy() || win.get_local_preview_busy() { return; }
        let raw = win.get_local_preview_path().to_string();
        // A pure syntax check is cheap; mount checks and launches stay off the UI event loop.
        if let Err(reason) = path_syntax(&raw) {
            finish(&win, reason);
            return;
        }
        win.set_local_preview_busy(true);
        win.set_local_preview_note("正在验证并加载所选文件…".into());
        let weak = win.as_weak();
        let ready = weak.clone();
        let worker = std::thread::Builder::new()
            .name("ltk-local-preview-open".into())
            .spawn(move || {
                let result = selected_path(&raw).and_then(|path| {
                    runtime()?.block_on(preview(path, move || {
                        let _ = ready.upgrade_in_event_loop(|window| {
                            window.set_local_preview_note(
                                "内容已加载并请求显示；请在独立预览窗口确认。关闭该窗口后可打开下一项。".into(),
                            );
                        });
                    }))
                });
                let _ = weak.upgrade_in_event_loop(move |window| {
                    finish(&window, result.map(|_| "预览窗口已正常退出。".into()).unwrap_or_else(|reason| reason));
                });
            });
        if worker.is_err() {
            finish(&win, "无法启动预览后台操作。".into());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_bounded_local_paths_and_extensions() {
        for path in [
            "/home/fixture/一 张.PNG",
            "/tmp/-dash.JpEg",
            "/media/drive/例子.jpg",
            "/tmp/text.txt",
        ] {
            assert_eq!(path_syntax(path), Ok(PathBuf::from(path)));
        }
        for path in [
            "",
            "relative.png",
            "file:///tmp/local.png",
            "https://a/x.jpg",
            "//host/share/a.png",
            "/proc/1/x.txt",
            "/sys/x.png",
            "/dev/zero.txt",
            "/run/user/x.png",
            "/tmp/../secret.txt",
            "/tmp/x.png/",
            "/tmp/x\n.png",
            "/tmp/x\0.jpg",
            "/tmp/x.gif",
            "/tmp/x.pdf",
            "/tmp/",
        ] {
            assert!(path_syntax(path).is_err(), "{path:?}");
        }
        assert!(path_syntax(&format!("/{}.png", "x".repeat(MAX_PATH_BYTES))).is_err());
    }

    #[test]
    fn mount_checks_are_component_bounded_and_selector_never_auto_opens() {
        let mounts = vec![PathBuf::from("/mnt/network"), PathBuf::from("/media/远端")];
        assert!(check_network_mounts(Path::new("/mnt/network/image.png"), &mounts).is_err());
        assert!(check_network_mounts(Path::new("/media/远端/图片.png"), &mounts).is_err());
        assert!(check_network_mounts(Path::new("/mnt/network-local/image.png"), &mounts).is_ok());
        assert_eq!(
            parse_selection("/tmp/图 像.png\n".as_bytes()),
            Ok(PathBuf::from("/tmp/图 像.png"))
        );
        assert!(parse_selection(b"/tmp/a.png\n/tmp/b.png\n").is_err());
        assert!(parse_selection(b"file:///tmp/a.png\n").is_err());
        assert!(parse_selection(&[0xff]).is_err());
    }

    #[tokio::test]
    async fn ready_marker_requires_exact_bounded_line() {
        assert!(read_ready(READY).await.is_ok());
        assert!(read_ready(&READY[..READY.len() - 1]).await.is_err());
        assert!(read_ready(&b"LTK_PREVIEW_READY_V1 extra\n"[..])
            .await
            .is_err());
        assert!(read_ready(&b"other\nLTK_PREVIEW_READY_V1\n"[..])
            .await
            .is_err());
        assert!(read_ready(&b""[..]).await.is_err());
        assert!(read_ready(&vec![b'x'; 4096][..]).await.is_err());
        assert!(chooser_output(&vec![b'x'; MAX_PATH_BYTES + 2][..])
            .await
            .is_err());
        assert!(matches!(
            chooser_error_present(&b"warning"[..]).await,
            Ok(true)
        ));
        assert!(matches!(
            chooser_error_present(
                &b"
 "[..]
            )
            .await,
            Ok(false)
        ));
        assert!(chooser_error_present(&vec![b'e'; 4097][..]).await.is_err());
    }
}
