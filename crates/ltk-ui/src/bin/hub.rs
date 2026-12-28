// SPDX-License-Identifier: GPL-3.0-only
//! Unified Slint desktop hub (`ltk-hub`) for LinuxToolKit.

use clap::Parser;
use ltk_core::{create_backup, AppConfig, AppPaths, ConfigStore};
use ltk_platform::{build_compatibility_report, probe_linux_capabilities, MatrixSupport};
use ltk_ui::catalog::{
    filter_catalog, is_module_enabled, resolve_allowlisted_binary, set_module_enabled,
    toolkit_catalog, HubAction, ModuleCategory, ModuleLifecycleTag,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::rc::Rc;

#[path = "hub/clipboard.rs"]
mod clipboard;
#[path = "hub/desktop_controls.rs"]
mod desktop_controls;
#[path = "hub/fonts.rs"]
mod fonts;
#[path = "hub/search.rs"]
mod search;
#[path = "hub/search_setup.rs"]
mod search_setup;
#[path = "hub/todo.rs"]
mod todo;

mod bindings {
    #![allow(missing_docs)]
    slint::slint! {
        #[edition = "1.19"]
        import { ClipRowData, CompatRowData, HubWindow, ModuleCardData, RuleRowData, SearchHitData, ShortcutRowData, TodoRowData } from "hub.slint";
        export { ClipRowData, CompatRowData, HubWindow, ModuleCardData, RuleRowData, SearchHitData, ShortcutRowData, TodoRowData }
    }
}
use bindings::{
    ClipRowData, CompatRowData, HubWindow, ModuleCardData, RuleRowData, SearchHitData,
    ShortcutRowData, TodoRowData,
};

#[derive(Clone)]
struct NativeCommands {
    portable: Option<PathBuf>,
    config: Option<PathBuf>,
}

impl NativeCommands {
    fn output(&self, args: &[&str]) -> Result<String, String> {
        self.run("ltk-daemon", args)
    }

    fn run(&self, binary: &'static str, args: &[&str]) -> Result<String, String> {
        let executable =
            resolve_allowlisted_binary(binary).ok_or_else(|| format!("未找到受信任的 {binary}"))?;
        let mut command = Command::new(executable);
        if binary == "ltk-daemon" && args.first() != Some(&"tray") {
            if let Some(path) = &self.portable {
                command.arg("--portable").arg(path);
            }
            if let Some(path) = &self.config {
                command.arg("--config").arg(path);
            }
        }
        let result = command
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| error.to_string())?;
        if result.status.success() {
            String::from_utf8(result.stdout).map_err(|error| error.to_string())
        } else {
            let reason: String = String::from_utf8_lossy(&result.stderr)
                .trim()
                .chars()
                .take(360)
                .collect();
            Err(if reason.is_empty() {
                format!("{binary} 执行失败 ({})", result.status)
            } else {
                reason
            })
        }
    }

    fn json<T: serde::de::DeserializeOwned>(&self, args: &[&str]) -> Result<T, String> {
        serde_json::from_str(&self.output(args)?)
            .map_err(|error| format!("无法读取命令结果：{error}"))
    }
}

fn background<T: Send + 'static>(
    window: &HubWindow,
    run: impl FnOnce() -> Result<T, String> + Send + 'static,
    done: impl FnOnce(&HubWindow, T) + Send + 'static,
) {
    if window.get_operation_busy() {
        return;
    }
    window.set_operation_busy(true);
    let weak = window.as_weak();
    let worker = std::thread::Builder::new()
        .name("ltk-hub-operation".into())
        .spawn(move || {
            let result = run();
            let _ = weak.upgrade_in_event_loop(move |window| {
                window.set_operation_busy(false);
                match result {
                    Ok(value) => done(&window, value),
                    Err(err) => window.set_status_bar(err.into()),
                }
            });
        });
    if let Err(err) = worker {
        window.set_operation_busy(false);
        window.set_status_bar(format!("无法启动后台操作：{err}").into());
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "ltk-hub",
    about = "LinuxToolKit unified desktop hub and settings UI"
)]
struct Cli {
    /// Optional portable root directory isolating config/data/cache/state/runtime.
    #[arg(long)]
    portable: Option<PathBuf>,
    /// Override config.toml path.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Initial tab index from 0 (home) to 8 (settings and diagnostics).
    #[arg(long, default_value_t = 0)]
    tab: i32,
    /// Print hub snapshot JSON and exit without opening a GUI window (for smoke tests).
    #[arg(long)]
    dump_json: bool,
}

fn support_label(s: MatrixSupport) -> &'static str {
    match s {
        MatrixSupport::VerifiedLive => "实测可用",
        MatrixSupport::Degraded => "受限/降级",
        MatrixSupport::Unsupported => "不支持",
        MatrixSupport::Untested => "未实测",
    }
}

fn category_from_index(idx: i32) -> Option<ModuleCategory> {
    match idx {
        1 => Some(ModuleCategory::CoreAndSearch),
        2 => Some(ModuleCategory::Clipboard),
        3 => Some(ModuleCategory::ImageAndMedia),
        4 => Some(ModuleCategory::DesktopAndInput),
        5 => Some(ModuleCategory::FontsAndAppearance),
        6 => Some(ModuleCategory::Automation),
        7 => Some(ModuleCategory::Nearby),
        _ => None,
    }
}

fn lang_to_index(lang: &str) -> i32 {
    match lang {
        "zh-CN" => 1,
        "en-US" => 2,
        _ => 0,
    }
}

fn index_to_lang(idx: i32) -> &'static str {
    match idx {
        1 => "zh-CN",
        2 => "en-US",
        _ => "auto",
    }
}

fn theme_to_index(theme: &str) -> i32 {
    match theme {
        "light" => 1,
        "dark" => 2,
        _ => 0,
    }
}

fn index_to_theme(idx: i32) -> &'static str {
    match idx {
        1 => "light",
        2 => "dark",
        _ => "system",
    }
}

fn log_to_index(level: &str) -> i32 {
    match level {
        "error" => 0,
        "warn" => 1,
        "debug" => 3,
        _ => 2,
    }
}

fn index_to_log(idx: i32) -> &'static str {
    match idx {
        0 => "error",
        1 => "warn",
        3 => "debug",
        _ => "info",
    }
}

fn build_module_models(
    cfg: &AppConfig,
    category: Option<ModuleCategory>,
    query: &str,
) -> (Vec<ModuleCardData>, i32, i32) {
    let all = toolkit_catalog();
    let total = all.len() as i32;
    let enabled_count = all.iter().filter(|e| is_module_enabled(cfg, e.id)).count() as i32;

    let cards = filter_catalog(category, query)
        .into_iter()
        .map(|entry| {
            let enabled = is_module_enabled(cfg, entry.id);
            let (has_action, action_label) = match entry.action {
                Some(act) => (true, SharedString::from(act.label_zh())),
                None => (false, SharedString::new()),
            };
            ModuleCardData {
                id: SharedString::from(entry.id),
                title: SharedString::from(entry.title),
                description: SharedString::from(entry.description),
                category: SharedString::from(entry.category.label_zh()),
                tag: SharedString::from(entry.tag.label_zh()),
                permission: SharedString::from(entry.permission_note),
                enabled,
                toggleable: entry.toggleable,
                has_action,
                action_label,
                is_maintenance: entry.tag == ModuleLifecycleTag::Maintenance,
            }
        })
        .collect();
    (cards, enabled_count, total)
}

fn build_shortcut_rows(cfg: &AppConfig) -> Vec<ShortcutRowData> {
    cfg.shortcuts
        .iter()
        .map(|(action, accel)| ShortcutRowData {
            action: SharedString::from(action.as_str()),
            accelerator: SharedString::from(accel.as_str()),
        })
        .collect()
}

fn probe_diagnostics() -> (String, String, Vec<CompatRowData>) {
    let caps = probe_linux_capabilities();
    let bundled = {
        let p = PathBuf::from(
            "/usr/share/linuxtoolkit/gnome-extension/linuxtoolkit@linuxtoolkit.local",
        );
        p.is_dir().then_some(p)
    };
    let report = build_compatibility_report(&caps, bundled.as_deref());
    let desktop = report.active_desktop.as_deref().unwrap_or("未知桌面");
    let shell = caps.gnome_shell_version.as_deref().unwrap_or("");
    let session_summary = if shell.is_empty() {
        format!("{:?} · {desktop}", report.active_session)
    } else {
        format!("{:?} · {desktop} · {shell}", report.active_session)
    };
    let ext_summary = if report.gnome_extension.enabled {
        format!(
            "已启用 v{}",
            report
                .gnome_extension
                .installed_version
                .as_deref()
                .unwrap_or("?")
        )
    } else if report.gnome_extension.installed {
        "已安装但未启用".to_string()
    } else {
        "未安装（可选）".to_string()
    };
    let rows = report
        .matrix
        .into_iter()
        .map(|e| CompatRowData {
            feature: SharedString::from(e.feature),
            gnome: SharedString::from(support_label(e.gnome_wayland)),
            kde: SharedString::from(support_label(e.kde_wayland)),
            x11: SharedString::from(support_label(e.x11)),
            note: SharedString::from(e.degradation_note),
        })
        .collect();
    (session_summary, ext_summary, rows)
}

fn check_daemon_status(paths: &AppPaths) -> String {
    let sock = paths.socket_path();
    if !sock.exists() {
        return "守护进程未运行（按需启动）".to_string();
    }
    "IPC socket 就绪（守护进程运行中）".to_string()
}

fn execute_allowlisted_action(
    action: HubAction,
    portable: Option<&PathBuf>,
    config_override: Option<&PathBuf>,
) -> Result<String, String> {
    let (bin_name, args) = action.command_spec();
    let exe = resolve_allowlisted_binary(bin_name)
        .ok_or_else(|| format!("未找到受信任的 {bin_name} 可执行文件"))?;
    let mut cmd = Command::new(&exe);
    if let Some(p) = portable {
        if matches!(bin_name, "ltk-daemon" | "ltk-font-settings") {
            cmd.arg("--portable").arg(p);
        }
    }
    if let Some(c) = config_override {
        if bin_name == "ltk-daemon" {
            cmd.arg("--config").arg(c);
        }
    }
    cmd.args(args).stdin(Stdio::null());
    if action.is_gui_launch() {
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("无法启动 {}: {e}", exe.display()))?;
        return Ok(format!("已启动 {}", bin_name));
    }
    let output = cmd
        .output()
        .map_err(|e| format!("无法执行 {}: {e}", exe.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = if stdout.trim().is_empty() {
        stderr.trim().to_string()
    } else {
        stdout.trim().to_string()
    };
    let capped: String = combined.chars().take(2000).collect();
    if output.status.success() {
        Ok(if capped.is_empty() {
            format!("{} 执行成功", bin_name)
        } else {
            capped
        })
    } else {
        Err(if capped.is_empty() {
            format!("{} 退出码 {:?}", bin_name, output.status.code())
        } else {
            capped
        })
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let paths =
        AppPaths::resolve_with_portable(cli.portable.as_deref()).map_err(|e| e.to_string())?;
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let config_path = cli.config.clone().unwrap_or_else(|| paths.config_file());
    let store = ConfigStore::new(&config_path);
    let loaded = store.load().map_err(|e| e.to_string())?;

    if cli.dump_json {
        let caps = probe_linux_capabilities();
        let report = build_compatibility_report(&caps, None);
        let modules: Vec<serde_json::Value> = toolkit_catalog()
            .iter()
            .map(|e| {
                serde_json::json!({
                    "id": e.id,
                    "title": e.title,
                    "category": e.category.label_zh(),
                    "tag": e.tag.label_zh(),
                    "enabled": is_module_enabled(&loaded.config, e.id),
                    "toggleable": e.toggleable,
                })
            })
            .collect();
        let payload = serde_json::json!({
            "portable": cli.portable.is_some(),
            "session": report.active_session,
            "desktop": report.active_desktop,
            "daemon_status": check_daemon_status(&paths),
            "modules": modules,
            "compat_rows": report.matrix.len(),
        });
        let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{text}");
        return Ok(());
    }

    let window = HubWindow::new().map_err(|e| format!("failed to initialize GUI: {e}"))?;
    window.set_active_tab(cli.tab.clamp(0, 8));
    window.set_portable_mode(cli.portable.is_some());
    window.set_language_index(lang_to_index(&loaded.config.general.language));
    window.set_theme_index(theme_to_index(&loaded.config.general.theme));
    window.set_log_level_index(log_to_index(&loaded.config.general.log_level));

    let (session_summary, ext_summary, compat_rows) = probe_diagnostics();
    window.set_session_summary(SharedString::from(session_summary));
    window.set_extension_summary(SharedString::from(ext_summary));
    window.set_daemon_status(SharedString::from(check_daemon_status(&paths)));
    window.set_compat_rows(ModelRc::new(VecModel::from(compat_rows)));
    window.set_shortcut_rows(ModelRc::new(VecModel::from(build_shortcut_rows(
        &loaded.config,
    ))));

    let (initial_cards, enabled_cnt, total_cnt) = build_module_models(&loaded.config, None, "");
    window.set_modules(ModelRc::new(VecModel::from(initial_cards)));
    window.set_enabled_count(enabled_cnt);
    window.set_total_count(total_cnt);

    let state = Rc::new(RefCell::new(loaded.config));
    let store_rc = Rc::new(store);
    let paths_rc = Rc::new(paths);
    let commands = NativeCommands {
        portable: cli.portable.clone(),
        config: cli.config.clone(),
    };
    desktop_controls::wire(&window, &commands, paths_rc.state_dir.clone());
    fonts::wire(&window, (*paths_rc).clone(), config_path);
    search::wire(&window, paths_rc.socket_path());
    window.set_setup_supported(store_rc.path() == paths_rc.config_file());
    search_setup::wire(&window, Rc::clone(&store_rc), paths_rc.socket_path(), paths_rc.runtime_dir.clone(), store_rc.path() == paths_rc.config_file(), Rc::clone(&state));
    clipboard::wire(&window, paths_rc.socket_path());
    todo::wire(&window, &commands);
    {
        let weak = window.as_weak();
        window.on_tab_changed(move |tab| {
            if let Some(win) = weak.upgrade() {
                if tab == 3 {
                    win.invoke_clip_refresh();
                } else {
                    clipboard::leave(&win);
                }
                if tab == 7 {
                    win.invoke_auto_refresh();
                }
            }
        });
    }
    if window.get_active_tab() == 7 {
        window.invoke_auto_refresh();
    }

    // Search & category filter callbacks
    {
        let weak = window.as_weak();
        let st = Rc::clone(&state);
        let refresh = move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            let cat = category_from_index(win.get_category_index());
            let q = win.get_search_query().to_string();
            let (cards, en, tot) = build_module_models(&st.borrow(), cat, &q);
            win.set_modules(ModelRc::new(VecModel::from(cards)));
            win.set_enabled_count(en);
            win.set_total_count(tot);
        };
        let r1 = refresh.clone();
        window.on_search_changed(r1);
        window.on_category_changed(move |_| refresh());
    }

    // Module enable/disable toggle
    {
        let weak = window.as_weak();
        let st = Rc::clone(&state);
        let store_ref = Rc::clone(&store_rc);
        let runtime = paths_rc.runtime_dir.clone();
        window.on_toggle_module(move |id, enabled| {
            let Some(win) = weak.upgrade() else {
                return;
            };
            let id_str = id.to_string();
            match search_setup::update_config(&store_ref, &runtime, |next| {
                if set_module_enabled(next, &id_str, enabled) { Ok(()) } else { Err("该模块不支持切换".into()) }
            }) {
                Ok(next) => {
                    *st.borrow_mut() = next;
                    let cat = category_from_index(win.get_category_index());
                    let q = win.get_search_query().to_string();
                    let (cards, en, tot) = build_module_models(&st.borrow(), cat, &q);
                    win.set_modules(ModelRc::new(VecModel::from(cards)));
                    win.set_enabled_count(en);
                    win.set_total_count(tot);
                    win.set_status_bar(SharedString::from(format!(
                        "已保存：{} -> {}",
                        id_str,
                        if enabled { "启用" } else { "停用" }
                    )));
                }
                Err(e) => {
                    let cat = category_from_index(win.get_category_index());
                    let q = win.get_search_query().to_string();
                    let (cards, en, tot) = build_module_models(&st.borrow(), cat, &q);
                    win.set_modules(ModelRc::new(VecModel::from(cards)));
                    win.set_enabled_count(en);
                    win.set_total_count(tot);
                    win.set_status_bar(SharedString::from(format!("保存失败：{e}")));
                }
            }
        });
    }

    // Allowlisted quick launch / module action
    {
        let weak = window.as_weak();
        let portable_arg = cli.portable.clone();
        let config_arg = cli.config.clone();
        let run_action = move |id: SharedString| {
            let Some(win) = weak.upgrade() else {
                return;
            };
            let Some(entry) = toolkit_catalog().iter().find(|e| e.id == id.as_str()) else {
                return;
            };
            let Some(act) = entry.action else {
                win.set_status_bar(SharedString::from("此模块暂无独立快捷动作"));
                return;
            };
            match execute_allowlisted_action(act, portable_arg.as_ref(), config_arg.as_ref()) {
                Ok(msg) => {
                    win.set_action_output(SharedString::from(msg.as_str()));
                    win.set_status_bar(SharedString::from(format!("完成：{}", act.label_zh())));
                }
                Err(err) => {
                    win.set_action_output(SharedString::from(err.as_str()));
                    win.set_status_bar(SharedString::from(format!("执行失败：{}", act.label_zh())));
                }
            }
        };
        let r2 = run_action.clone();
        window.on_run_module_action(r2);
        window.on_quick_launch(run_action);
    }

    // Unified settings save
    {
        let weak = window.as_weak();
        let st = Rc::clone(&state);
        let store_ref = Rc::clone(&store_rc);
        let runtime = paths_rc.runtime_dir.clone();
        window.on_save_settings(move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            match search_setup::update_config(&store_ref, &runtime, |next| {
                next.general.language = index_to_lang(win.get_language_index()).to_string();
                next.general.theme = index_to_theme(win.get_theme_index()).to_string();
                next.general.log_level = index_to_log(win.get_log_level_index()).to_string();
                Ok(())
            }) {
                Ok(next) => {
                    *st.borrow_mut() = next;
                    win.set_status_bar(SharedString::from("已原子保存统一设置"));
                }
                Err(e) => {
                    win.set_status_bar(SharedString::from(format!("保存设置失败：{e}")));
                }
            }
        });
    }

    // Backup creation
    {
        let weak = window.as_weak();
        let paths_ref = Rc::clone(&paths_rc);
        let st = Rc::clone(&state);
        window.on_create_backup(move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            let ts_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let dest = paths_ref
                .data_dir
                .join("backups")
                .join(format!("linuxtoolkit-backup-{ts_ms}.json"));
            match create_backup(&paths_ref, &st.borrow(), true, Some(&dest)) {
                Ok(manifest) => {
                    win.set_status_bar(SharedString::from(format!(
                        "备份成功：{} 项 -> {}",
                        manifest.files.len(),
                        dest.display()
                    )));
                }
                Err(e) => {
                    win.set_status_bar(SharedString::from(format!("备份失败：{e}")));
                }
            }
        });
    }

    // Refresh diagnostics
    {
        let weak = window.as_weak();
        let paths_ref = Rc::clone(&paths_rc);
        window.on_refresh_diagnostics(move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            let (sess, ext, rows) = probe_diagnostics();
            win.set_session_summary(SharedString::from(sess));
            win.set_extension_summary(SharedString::from(ext));
            win.set_daemon_status(SharedString::from(check_daemon_status(&paths_ref)));
            win.set_compat_rows(ModelRc::new(VecModel::from(rows)));
            win.set_status_bar(SharedString::from("已刷新桌面兼容性与守护状态"));
        });
    }

    window
        .run()
        .map_err(|e| format!("GUI exited with error: {e}"))
}
