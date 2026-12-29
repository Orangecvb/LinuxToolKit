// SPDX-License-Identifier: GPL-3.0-only
//! Unified Slint desktop hub (`ltk-hub`) for LinuxToolKit.

use clap::Parser;
use ltk_core::{AppConfig, AppPaths, ConfigStore};
use ltk_platform::{build_compatibility_report, probe_linux_capabilities, MatrixSupport};
use ltk_ui::catalog::{
    filter_catalog, is_module_enabled, resolve_allowlisted_binary, set_module_enabled,
    toolkit_catalog, ModuleCategory, ModuleLifecycleTag,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::rc::Rc;

#[path = "hub/backup_ui.rs"]
mod backup_ui;
#[path = "hub/clipboard.rs"]
mod clipboard;
#[path = "hub/desktop_controls.rs"]
mod desktop_controls;
#[path = "hub/fonts.rs"]
mod fonts;
#[path = "hub/image_preview.rs"]
mod image_preview;
#[path = "hub/module_runtime.rs"]
mod module_runtime;
#[path = "hub/profile_actions.rs"]
mod profile_actions;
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
        import { ClipRowData, CompatRowData, HubWindow, ModuleCardData, ModuleRuntimeRowData, RuleRowData, SearchHitData, ShortcutRowData, TodoRowData } from "hub.slint";
        export { ClipRowData, CompatRowData, HubWindow, ModuleCardData, ModuleRuntimeRowData, RuleRowData, SearchHitData, ShortcutRowData, TodoRowData }
    }
}
use bindings::{
    ClipRowData, CompatRowData, HubWindow, ModuleCardData, ModuleRuntimeRowData, RuleRowData,
    SearchHitData, ShortcutRowData, TodoRowData,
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
        if self.portable.is_some() && !profile_actions::portable_command_allowed(binary, args) {
            return Err("便携模式：此命令依赖真实桌面会话，未执行。".into());
        }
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
        command.args(args).stdin(Stdio::null());
        let result = profile_actions::run_bounded(command)?;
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
    /// Initial tab index (0 home, 8 settings/diagnostics, 9 local image preview).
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
        return "当前实例未发现守护进程 socket".to_string();
    }
    "当前实例 socket 存在；尚未确认响应，请刷新实际运行状态".to_string()
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    profile_actions::validate_portable_env(
        cli.portable.as_deref(),
        std::env::var_os("LTK_PORTABLE_DIR"),
    )?;
    let paths =
        AppPaths::resolve_with_portable(cli.portable.as_deref()).map_err(|e| e.to_string())?;
    let keys = [
        "LTK_CONFIG_DIR",
        "LTK_DATA_DIR",
        "LTK_CACHE_DIR",
        "LTK_STATE_DIR",
        "LTK_RUNTIME_DIR",
    ];
    profile_actions::validate_profile_dirs(
        paths.portable,
        &keys.map(|key| (key, std::env::var_os(key))),
    )?;
    let portable_root = profile_actions::validated_profile(&paths, cli.config.as_deref())?;
    let config_path = paths.config_file();
    paths.ensure_dirs().map_err(|e| e.to_string())?;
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
            "portable": paths.portable,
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
    window.set_active_tab(cli.tab.clamp(0, 9));
    window.set_portable_mode(paths.portable);
    window.set_language_index(lang_to_index(&loaded.config.general.language));
    let initial_theme = theme_to_index(&loaded.config.general.theme);
    window.set_theme_index(initial_theme);
    window.invoke_apply_theme_index(initial_theme);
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
        portable: portable_root,
        config: None,
    };
    desktop_controls::wire(&window, &commands, paths_rc.state_dir.clone());
    fonts::wire(&window, (*paths_rc).clone(), config_path);
    search::wire(&window, paths_rc.socket_path());
    window.set_setup_supported(store_rc.path() == paths_rc.config_file());
    search_setup::wire(
        &window,
        Rc::clone(&store_rc),
        paths_rc.socket_path(),
        paths_rc.runtime_dir.clone(),
        store_rc.path() == paths_rc.config_file(),
        Rc::clone(&state),
    );
    clipboard::wire(&window, paths_rc.socket_path());
    todo::wire(&window, &commands);
    module_runtime::wire(&window, paths_rc.socket_path());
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
                if tab == 1 {
                    win.invoke_module_runtime_refresh();
                }
            }
        });
    }
    if window.get_active_tab() == 7 {
        window.invoke_auto_refresh();
    }
    if window.get_active_tab() == 1 {
        window.invoke_module_runtime_refresh();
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
                if set_module_enabled(next, &id_str, enabled) {
                    Ok(())
                } else {
                    Err("该模块不支持切换".into())
                }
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
                        "已保存启动配置：{} -> {}（实际运行请刷新）",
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

    // One profile for both module cards and home-screen shortcuts.
    profile_actions::wire(&window, &commands);
    image_preview::wire(&window);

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
                    win.invoke_apply_theme_index(win.get_theme_index());
                    win.set_status_bar(SharedString::from("已原子保存统一设置"));
                }
                Err(e) => {
                    win.set_status_bar(SharedString::from(format!("保存设置失败：{e}")));
                }
            }
        });
    }

    // Profile-scoped backup preview, explicit creation, and integrity verification.
    backup_ui::wire(&window, (*paths_rc).clone());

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
            win.set_status_bar(SharedString::from(
                "已刷新桌面兼容性，正在核查本实例守护进程",
            ));
            win.invoke_module_runtime_refresh();
        });
    }

    window
        .run()
        .map_err(|e| format!("GUI exited with error: {e}"))
}
