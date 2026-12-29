// SPDX-License-Identifier: GPL-3.0-only
//! Keep Hub shortcuts and child commands within the resolved instance.
use super::{background, HubWindow, NativeCommands};
use ltk_core::AppPaths;
use ltk_ui::catalog::{toolkit_catalog, HubAction};
use slint::{ComponentHandle, SharedString};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// AppPaths ignores relative environment roots. The interactive Hub must not quietly
/// fall back to the normal user's profile when a portable instance was requested.
pub(super) fn validate_portable_env(
    explicit: Option<&Path>,
    env: Option<OsString>,
) -> Result<(), String> {
    if explicit.is_none()
        && env.is_some_and(|value| !value.is_empty() && !PathBuf::from(value).is_absolute())
    {
        return Err("LTK_PORTABLE_DIR 必须为绝对路径；拒绝回退到默认配置。".into());
    }
    Ok(())
}

/// Resolve non-portable XDG overrides fail-closed. AppPaths normally ignores
/// relative LTK_*_DIR paths, which would silently split a requested instance.
/// The caller supplies values explicitly so tests need not mutate process env.
pub(super) fn validate_profile_dirs(
    portable: bool,
    overrides: &[(&str, Option<OsString>)],
) -> Result<(), String> {
    if !portable {
        for (key, value) in overrides {
            if value
                .as_ref()
                .is_some_and(|v| !v.is_empty() && !Path::new(v).is_absolute())
            {
                return Err(format!("{key} 必须为绝对路径；拒绝回退到默认目录。"));
            }
        }
    }
    Ok(())
}

/// Every embedded page uses AppPaths (socket, config, data/runtime), so a different
/// config file cannot safely identify the same profile. Validate before creating dirs.
pub(super) fn validated_profile(
    paths: &AppPaths,
    config: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    if config.is_some_and(|path| path != paths.config_file()) {
        return Err("工具箱不能混用独立 --config 与当前实例的存储/IPC；请使用 --portable /绝对路径（其 config/config.toml）。".into());
    }
    if paths.portable {
        let root = paths
            .config_dir
            .parent()
            .filter(|p| p.is_absolute())
            .ok_or("无法确定便携实例根目录")?;
        // AppPaths::from_root always adds the standard five subdirectories.
        Ok(Some(root.to_path_buf()))
    } else {
        Ok(None)
    }
}

/// Local-only child CLI commands that actually honor --portable. Everything else,
/// including future unknown commands, is denied by default in a portable Hub.
pub(super) fn portable_command_allowed(binary: &str, args: &[&str]) -> bool {
    if binary != "ltk-daemon" {
        return false;
    }
    matches!(
        args,
        [
            "desktop",
            "config" | "rules" | "add-rule" | "remove-rule" | "set-tray",
            ..
        ] | ["todo", "list" | "add" | "complete-once", ..]
            | ["automation", "list"]
            | ["search-health"]
            | ["status"]
    )
}

const MAX_STDOUT: usize = 4 * 1024 * 1024;
const MAX_STDERR: usize = 64 * 1024;

async fn read_limited(
    source: impl tokio::io::AsyncRead + Unpin,
    limit: usize,
    name: &str,
) -> Result<Vec<u8>, String> {
    use tokio::io::AsyncReadExt;
    // Read one byte beyond the limit so exact-limit output and truncation are distinct.
    let mut input = source.take((limit + 1) as u64);
    let mut bytes = Vec::new();
    input
        .read_to_end(&mut bytes)
        .await
        .map_err(|e| format!("读取 {name} 失败：{e}"))?;
    if bytes.len() > limit {
        return Err(format!(
            "命令 {name} 超出 {} 字节上限，未执行后续解析。",
            limit
        ));
    }
    Ok(bytes)
}

async fn bounded_output(
    command: std::process::Command,
    deadline: std::time::Duration,
) -> Result<std::process::Output, String> {
    use std::process::Stdio;
    let mut command = tokio::process::Command::from(command);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|e| format!("无法启动命令：{e}"))?;
    let stdout = child.stdout.take().ok_or("命令 stdout 未连接")?;
    let stderr = child.stderr.take().ok_or("命令 stderr 未连接")?;
    // Drain both streams concurrently. A descendant retaining a pipe cannot keep
    // this worker waiting forever; the total deadline also covers pipe EOF.
    let result = tokio::time::timeout(deadline, async {
        tokio::try_join!(
            read_limited(stdout, MAX_STDOUT, "stdout"),
            read_limited(stderr, MAX_STDERR, "stderr"),
            async { child.wait().await.map_err(|e| format!("等待命令失败：{e}")) }
        )
    })
    .await;
    let error = match result {
        Ok(Ok((stdout, stderr, status))) => {
            return Ok(std::process::Output {
                status,
                stdout,
                stderr,
            })
        }
        Ok(Err(error)) => error,
        Err(_) => format!(
            "命令等待/输出超时（{} ms），结果未确认；请刷新。",
            deadline.as_millis()
        ),
    };
    // No retry or process-name kill. Cancel only the child this command started,
    // reap it when possible, and let kill_on_drop remain the final guard.
    let _ = child.start_kill();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), child.wait()).await;
    Err(error)
}

/// For NativeCommands' existing background worker, not the Slint event thread.
pub(super) fn run_bounded(command: std::process::Command) -> Result<std::process::Output, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("无法启动命令后台运行时：{e}"))?;
    runtime.block_on(bounded_output(command, std::time::Duration::from_secs(20)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Tab(i32),
    Native,
    Refuse(&'static str),
}

fn route(action: HubAction, portable: bool, active_tab: i32) -> Route {
    match action {
        HubAction::OpenClipboardPanel => Route::Tab(3),
        HubAction::OpenImagePreviewPage => Route::Tab(9),
        // The advanced font button on the dedicated font tab deliberately requests the
        // existing standalone app. Only a normal, matching profile may launch it.
        HubAction::OpenFontSettings if active_tab != 2 => Route::Tab(2),
        HubAction::OpenFontSettings if portable => {
            Route::Refuse("便携模式：高级字体窗口可能修改主桌面，未打开。")
        }
        HubAction::OpenFontSettings => Route::Native,
        HubAction::ListWorkflows | HubAction::ListTodos | HubAction::CheckSearchHealth => {
            Route::Native
        }
        _ if portable => Route::Refuse("便携模式：此快捷探测依赖真实桌面或设备，未执行。"),
        _ => Route::Native,
    }
}

fn execute(commands: &NativeCommands, action: HubAction) -> Result<String, String> {
    if action == HubAction::OpenImagePreviewPage {
        return Err("本地预览入口仅用于页面导航。".into());
    }
    let (binary, args) = action.command_spec();
    if action.is_gui_launch() {
        // route() never permits OpenClipboardPanel, portable OpenFontSettings, or
        // any unexpected future GUI action to escape an embedded page.
        if commands.portable.is_some() || !matches!(action, HubAction::OpenFontSettings) {
            return Err("此快捷窗口无法保证实例隔离，未打开。".into());
        }
        let exe = ltk_ui::catalog::resolve_allowlisted_binary(binary)
            .ok_or_else(|| format!("未找到受信任的 {binary}"))?;
        let _ = std::process::Command::new(exe)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("无法启动 {binary}: {e}"))?;
        return Ok("已请求打开高级字体窗口；窗口是否加载成功需在窗口内确认。".into());
    }
    let result = commands.run(binary, args)?;
    // The daemon's CLI can print a structured error envelope with process exit 0.
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&result) {
        if value
            .get("response")
            .and_then(|r| r.get("kind"))
            .and_then(|v| v.as_str())
            == Some("error")
            || value.get("kind").and_then(|v| v.as_str()) == Some("error")
        {
            return Err("命令返回服务错误，未确认操作成功。".into());
        }
    }
    let output: String = result.trim().chars().take(2000).collect();
    Ok(if output.is_empty() {
        "命令正常退出，未返回内容。".into()
    } else {
        output
    })
}

pub(super) fn wire(window: &HubWindow, commands: &NativeCommands) {
    // Explicit, read-only portal capability check. Unlike the local preview
    // page navigation, this requires the normal desktop session.
    let weak = window.as_weak();
    let probe_commands = commands.clone();
    window.on_local_preview_probe(move || {
        let Some(win) = weak.upgrade() else {
            return;
        };
        if win.get_active_tab() != 9 {
            return;
        }
        if !matches!(
            route(
                HubAction::ProbeImagePortal,
                probe_commands.portable.is_some(),
                9
            ),
            Route::Native
        ) {
            win.set_local_preview_note("便携模式：不探测真实桌面截图权限。".into());
            return;
        }
        if win.get_local_preview_busy() || win.get_operation_busy() {
            return;
        }
        let commands = probe_commands.clone();
        win.set_local_preview_note("正在检查系统截图 Portal 是否可用（不截图）…".into());
        background(
            &win,
            move || Ok(execute(&commands, HubAction::ProbeImagePortal)),
            |win, result| {
                let note = match result {
                    Ok(output) => format!(
                        "Portal 探测已返回：{output}。仅检查接口可用性，不代表已授予截图权限。"
                    ),
                    Err(err) => format!("Portal 探测未确认：{err}"),
                };
                win.set_local_preview_note(note.into());
            },
        );
    });
    let weak = window.as_weak();
    let commands = commands.clone();
    let run_action = move |id: SharedString| {
        let Some(win) = weak.upgrade() else {
            return;
        };
        let Some(action) = toolkit_catalog()
            .iter()
            .find(|e| e.id == id.as_str())
            .and_then(|entry| entry.action)
        else {
            win.set_status_bar("此模块暂无独立快捷动作".into());
            return;
        };
        match route(action, commands.portable.is_some(), win.get_active_tab()) {
            Route::Tab(tab) => {
                win.set_active_tab(tab);
                win.invoke_tab_changed(tab);
                win.set_status_bar("已进入同一实例的功能页。".into());
            }
            Route::Refuse(note) => {
                win.set_action_output(note.into());
                win.set_status_bar(note.into());
            }
            Route::Native => {
                if win.get_operation_busy() {
                    win.set_status_bar("另一项操作正在进行，请稍后重试。".into());
                    return;
                }
                let commands = commands.clone();
                win.set_status_bar(format!("正在处理：{}", action.label_zh()).into());
                background(
                    &win,
                    move || Ok(execute(&commands, action)),
                    move |win, result| match result {
                        Ok(output) => {
                            win.set_action_output(output.as_str().into());
                            let status = if action.is_gui_launch() {
                                output
                            } else {
                                format!("命令已返回：{}", action.label_zh())
                            };
                            win.set_status_bar(status.into());
                        }
                        Err(err) => {
                            win.set_action_output(err.into());
                            win.set_status_bar(format!("执行失败：{}", action.label_zh()).into());
                        }
                    },
                );
            }
        }
    };
    window.on_run_module_action(run_action.clone());
    window.on_quick_launch(run_action);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    #[test]
    fn profile_validation_rejects_mixed_config_and_relative_env() {
        let paths = AppPaths::from_root("/private/fixture");
        assert_eq!(
            validated_profile(&paths, None).unwrap(),
            Some(PathBuf::from("/private/fixture"))
        );
        assert_eq!(
            validated_profile(&paths, Some(&paths.config_file())).unwrap(),
            Some(PathBuf::from("/private/fixture"))
        );
        assert!(validated_profile(&paths, Some(Path::new("/another/config.toml"))).is_err());
        let mut normal = paths.clone();
        normal.portable = false;
        assert_eq!(validated_profile(&normal, None).unwrap(), None);
        assert!(validate_portable_env(None, Some("relative/profile".into())).is_err());
        assert!(validate_portable_env(None, Some("/private/env".into())).is_ok());
        assert!(validate_portable_env(
            Some(Path::new("/private/explicit")),
            Some("relative/env".into())
        )
        .is_ok());
    }
    #[test]
    fn profile_directory_overrides_reject_relative_values_without_env_changes() {
        for key in [
            "LTK_CONFIG_DIR",
            "LTK_DATA_DIR",
            "LTK_CACHE_DIR",
            "LTK_STATE_DIR",
            "LTK_RUNTIME_DIR",
        ] {
            let relative = [(key, Some(OsString::from("relative")))];
            assert!(validate_profile_dirs(false, &relative)
                .unwrap_err()
                .contains(key));
            assert!(validate_profile_dirs(true, &relative).is_ok());
            assert!(
                validate_profile_dirs(false, &[(key, Some("/private/fixture".into()))]).is_ok()
            );
            assert!(validate_profile_dirs(false, &[(key, Some(OsString::new()))]).is_ok());
            assert!(validate_profile_dirs(false, &[(key, None)]).is_ok());
        }
    }

    #[tokio::test]
    async fn bounded_pipe_reads_distinguish_exact_limit_and_overflow() {
        assert_eq!(
            read_limited(&b"abc"[..], 3, "fixture").await.unwrap(),
            b"abc"
        );
        assert!(read_limited(&b"abcd"[..], 3, "fixture").await.is_err());
        assert_eq!(read_limited(&b""[..], 3, "fixture").await.unwrap(), b"");
    }

    #[tokio::test]
    async fn bounded_child_execution_reports_actual_status_and_timeout() {
        use std::{process::Command, time::Duration};
        let mut small = Command::new("/bin/printf");
        small.arg("fixture");
        let out = bounded_output(small, Duration::from_secs(3)).await.unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"fixture");
        let out = bounded_output(Command::new("/bin/false"), Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!out.status.success());
        let mut sleeping = Command::new("/bin/sleep");
        sleeping.arg("5");
        assert!(bounded_output(sleeping, Duration::from_millis(100))
            .await
            .unwrap_err()
            .contains("超时"));
    }

    #[test]
    fn shortcuts_use_embedded_pages_and_reject_real_desktop_in_portable() {
        for portable in [false, true] {
            assert_eq!(
                route(HubAction::OpenClipboardPanel, portable, 1),
                Route::Tab(3)
            );
            for tab in [0, 1, 9] {
                assert_eq!(
                    route(HubAction::OpenImagePreviewPage, portable, tab),
                    Route::Tab(9)
                );
            }
            assert_eq!(
                route(HubAction::OpenFontSettings, portable, 1),
                Route::Tab(2)
            );
        }
        assert!(matches!(
            route(HubAction::OpenFontSettings, true, 2),
            Route::Refuse(_)
        ));
        assert_eq!(route(HubAction::OpenFontSettings, false, 2), Route::Native);
        assert_eq!(route(HubAction::ProbeImagePortal, false, 9), Route::Native);
        for action in [
            HubAction::CheckWindowStatus,
            HubAction::ListTrayItems,
            HubAction::ProbeImagePortal,
            HubAction::ProbeTouchpad,
            HubAction::ProbePlatform,
            HubAction::CheckNearbyStatus,
        ] {
            assert!(matches!(route(action, true, 1), Route::Refuse(_)));
        }
        assert_eq!(route(HubAction::CheckSearchHealth, true, 1), Route::Native);
        assert_eq!(route(HubAction::ListWorkflows, true, 1), Route::Native);
    }
    #[test]
    fn portable_cli_routes_only_allowlisted_local_operations() {
        assert!(portable_command_allowed(
            "ltk-daemon",
            &["desktop", "set-tray", "--icon-size", "20"]
        ));
        assert!(portable_command_allowed(
            "ltk-daemon",
            &["automation", "list"]
        ));
        assert!(portable_command_allowed(
            "ltk-daemon",
            &["todo", "add", "--", "fixture"]
        ));
        assert!(!portable_command_allowed("ltk-daemon", &["tray", "list"]));
        assert!(!portable_command_allowed(
            "ltk-daemon",
            &["touchpad", "snapshot", "/fixture/snapshot.json"]
        ));
        assert!(!portable_command_allowed(
            "ltk-daemon",
            &["nearby", "status"]
        ));
        assert!(!portable_command_allowed("ltk-clipboard", &["panel"]));
        assert!(!portable_command_allowed("ltk-daemon", &["desktop", "run"]));
    }
}
