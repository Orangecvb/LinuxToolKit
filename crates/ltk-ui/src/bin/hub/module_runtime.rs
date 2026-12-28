// SPDX-License-Identifier: GPL-3.0-only
//! Explicit lifecycle controls for the selected profile's daemon, independent of config flags.

use super::{HubWindow, ModuleRuntimeRowData};
use ltk_core::{redact_text, ModuleSnapshot, ModuleState};
use ltk_ipc::{send_request, Command, Response, ResponseEnvelope, PROTOCOL_VERSION};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

const STATUS_TIMEOUT_MS: u64 = 5_000;
const ACTION_TIMEOUT_MS: u64 = 20_000;

struct Status {
    pid: u32,
    modules: Vec<ModuleSnapshot>,
}

struct Row {
    id: String,
    title: String,
    state: &'static str,
    detail: String,
    can_start: bool,
    can_stop: bool,
}

struct View {
    rows: Vec<Row>,
    summary: String,
}

fn short_error(message: &str) -> String {
    redact_text(message).chars().take(240).collect()
}

fn has_health_endpoint(id: &str) -> bool {
    matches!(id, "search.index" | "clipboard.manager")
}

fn allowed(id: &str, start: bool) -> bool {
    has_health_endpoint(id) || (start && id == "core.health")
}

fn state_label(state: ModuleState) -> &'static str {
    match state {
        ModuleState::Stopped => "已停止",
        ModuleState::Starting => "启动中",
        ModuleState::Running => "运行中",
        ModuleState::Stopping => "停止中",
        ModuleState::Failed => "失败",
    }
}

fn action_check(modules: &[ModuleSnapshot], id: &str, start: bool) -> Result<(), String> {
    if !allowed(id, start) {
        return Err(if id == "core.health" {
            "核心健康模块只允许显式启动，不允许从此页停止。"
        } else {
            "该模块不允许从此页启停。"
        }
        .into());
    }
    let find = |id: &str| modules.iter().find(|m| m.descriptor.id == id);
    let module = find(id).ok_or("该模块未注册。")?;
    if start {
        if !matches!(module.state, ModuleState::Stopped | ModuleState::Failed) {
            return Err("模块当前状态不允许启动。".into());
        }
        if (id != "core.health"
            && !find("core.health").is_some_and(|m| m.state == ModuleState::Running))
            || module
                .descriptor
                .dependencies
                .iter()
                .any(|dep| !find(dep).is_some_and(|m| m.state == ModuleState::Running))
        {
            return Err("所需核心或依赖未运行；本页不会自动启动其他模块。".into());
        }
    } else {
        if module.state != ModuleState::Running {
            return Err("模块当前状态不允许停止。".into());
        }
        if modules.iter().any(|m| {
            matches!(
                m.state,
                ModuleState::Running | ModuleState::Starting | ModuleState::Stopping
            ) && m.descriptor.dependencies.iter().any(|dep| dep == id)
        }) {
            return Err("仍有活动的依赖模块；本页不会连带停止其他模块。".into());
        }
    }
    Ok(())
}

async fn rpc(socket: &Path, command: Command, timeout: u64) -> Result<Response, String> {
    let reply = send_request(socket, command, timeout)
        .await
        .map_err(|error| format!("守护进程通信失败：{}", short_error(&error.to_string())))?;
    checked_response(reply)
}

fn checked_response(reply: ResponseEnvelope) -> Result<Response, String> {
    if reply.id != 1 || reply.protocol_version != PROTOCOL_VERSION {
        return Err("守护进程响应标识或协议不匹配。".into());
    }
    match reply.response {
        Response::Error { code, message } => Err(format!(
            "守护进程拒绝请求：{}（{}）",
            short_error(&message),
            short_error(&code)
        )),
        response => Ok(response),
    }
}

async fn status(socket: &Path) -> Result<Status, String> {
    let Response::Status {
        pid,
        protocol_version,
        modules,
        ..
    } = rpc(socket, Command::GetStatus, STATUS_TIMEOUT_MS).await?
    else {
        return Err("未收到实际模块状态。".into());
    };
    let mut ids = BTreeSet::new();
    if protocol_version != PROTOCOL_VERSION
        || pid == 0
        || modules
            .iter()
            .any(|m| !ids.insert(m.descriptor.id.as_str()))
    {
        return Err("守护进程状态响应无效。".into());
    }
    Ok(Status { pid, modules })
}

fn search_health(h: ltk_search::index::IndexHealthStatus) -> String {
    use ltk_search::index::IndexHealthState::*;
    let state = match h.state {
        Healthy => "正常",
        Degraded => "降级",
        Recovering => "恢复中",
        Failed => "失败",
    };
    format!(
        "索引健康：{state}；同步待处理：{}；持有写锁：{}",
        yes_no(h.pending_sync),
        yes_no(h.writer_lock_held)
    )
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "是"
    } else {
        "否"
    }
}

fn clipboard_health(h: ltk_clipboard::ClipboardHealth) -> String {
    let capability = if h.private_mode {
        "隐私模式"
    } else if h.paused {
        "记录暂停"
    } else if h.can_monitor {
        "支持被动监听（并非已验证捕获）"
    } else {
        "被动监听不可用或受限"
    };
    let error = if h.last_error.is_some() {
        "有错误"
    } else {
        "未报告错误"
    };
    format!(
        "剪贴板：{capability}；{error}；持有写锁：{}",
        yes_no(h.writer_lock_held)
    )
}

async fn health(socket: &Path, id: &str) -> Result<String, String> {
    match id {
        "search.index" => {
            let Response::SearchData { json } =
                rpc(socket, Command::GetSearchHealth, STATUS_TIMEOUT_MS).await?
            else {
                return Err("未收到索引健康响应。".into());
            };
            serde_json::from_str(&json)
                .map(search_health)
                .map_err(|_| "索引健康响应无法解析。".into())
        }
        "clipboard.manager" => {
            let Response::ClipboardData { json } =
                rpc(socket, Command::GetClipboardHealth, STATUS_TIMEOUT_MS).await?
            else {
                return Err("未收到剪贴板健康响应。".into());
            };
            serde_json::from_str(&json)
                .map(clipboard_health)
                .map_err(|_| "剪贴板健康响应无法解析。".into())
        }
        _ => Err("接口未提供此模块的独立健康状态。".into()),
    }
}

fn health_detail(result: Result<String, String>) -> String {
    result.unwrap_or_else(|error| format!("健康未知：{}", short_error(&error)))
}

async fn view(socket: &Path, snapshot: Status, note: String) -> Result<View, String> {
    let mut rows = Vec::with_capacity(snapshot.modules.len());
    for entry in &snapshot.modules {
        let id = entry.descriptor.id.as_str();
        let mut detail = if entry.state != ModuleState::Running {
            "未运行或正在转换；不作健康判断。".to_string()
        } else if has_health_endpoint(id) {
            // A failed health probe is not proof the module stopped. Keep only the
            // authoritative lifecycle snapshot (rechecked below) and label health unknown.
            health_detail(health(socket, id).await)
        } else {
            "仅注册生命周期；接口未提供独立健康，此状态不代表桌面功能已实测。".to_string()
        };
        if let Some(error) = &entry.last_error {
            detail.push_str(&format!(" 最近生命周期错误：{}", short_error(error)));
        }
        let start = action_check(&snapshot.modules, id, true);
        let stop = action_check(&snapshot.modules, id, false);
        if allowed(id, true) && matches!(entry.state, ModuleState::Stopped | ModuleState::Failed) {
            if let Err(reason) = &start {
                detail.push_str(&format!(" 无法启动：{reason}"));
            }
        }
        if id == "core.health" {
            detail.push_str(" 核心健康模块仅允许显式启动，不提供停止操作。");
        }
        rows.push(Row {
            id: id.into(),
            title: entry.descriptor.display_name.clone(),
            state: state_label(entry.state),
            detail,
            can_start: start.is_ok(),
            can_stop: stop.is_ok(),
        });
    }
    // The two health calls and registry status are distinct IPC requests. Recheck the
    // registry after querying health rather than displaying contradictory stale rows.
    let confirmed = status(socket).await?;
    if snapshot.pid != confirmed.pid
        || snapshot.modules.len() != confirmed.modules.len()
        || snapshot
            .modules
            .iter()
            .zip(&confirmed.modules)
            .any(|(old, new)| {
                old.descriptor.id != new.descriptor.id
                    || old.descriptor.dependencies != new.descriptor.dependencies
                    || old.state != new.state
                    || old.last_error != new.last_error
            })
    {
        return Err("查询期间守护进程或模块状态已变化，请刷新。".into());
    }
    Ok(View {
        summary: format!(
            "{note} 守护进程 PID {}；已注册 {} 个模块。启停仅影响当前运行，不修改保存配置。",
            snapshot.pid,
            rows.len()
        ),
        rows,
    })
}

async fn run(socket: &Path, action: Option<(String, bool)>) -> Result<View, String> {
    let before = status(socket).await?;
    let Some((id, start)) = action else {
        return view(socket, before, "已读取当前运行状态。".into()).await;
    };
    // The UI row may have become stale. Revalidate a fresh daemon snapshot before
    // requesting exactly one allowlisted transition; never infer a dependency start.
    let request = match action_check(&before.modules, &id, start) {
        Ok(()) => {
            let command = if start {
                Command::StartModule {
                    module_id: id.clone(),
                }
            } else {
                Command::StopModule {
                    module_id: id.clone(),
                }
            };
            match rpc(socket, command, ACTION_TIMEOUT_MS).await {
                Ok(Response::Ok { .. }) => Ok(()),
                Ok(_) => Err("操作响应类型不匹配。".into()),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    };
    let after = status(socket).await.map_err(|error| {
        format!(
            "{}；无法读取操作后状态，实际状态未知：{error}",
            request
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("已收到操作回执")
        )
    })?;
    if before.pid != after.pid {
        return Err(format!(
            "{}；守护进程在操作期间已变更，结果未知，请刷新。",
            request
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("已收到操作回执")
        ));
    }
    let expected = if start {
        ModuleState::Running
    } else {
        ModuleState::Stopped
    };
    let actual = after
        .modules
        .iter()
        .find(|m| m.descriptor.id == id)
        .map(|m| m.state);
    let note = match request {
        Err(error) => format!("操作未确认成功：{error}。已重新读取实际状态。"),
        Ok(()) if actual == Some(expected) => {
            format!("{id}：已由守护进程读回确认{}。", state_label(expected))
        }
        Ok(()) => format!("{id}：回执与读回状态不一致，未确认操作成功。"),
    };
    view(socket, after, note.clone())
        .await
        .map_err(|error| format!("{note} 最终状态无法确认：{error}"))
}

fn clear(window: &HubWindow) {
    window.set_module_runtime_rows(ModelRc::new(VecModel::<ModuleRuntimeRowData>::default()));
}

fn begin(window: &HubWindow, socket: PathBuf, action: Option<(String, bool)>) {
    if window.get_module_runtime_busy() {
        return;
    }
    clear(window);
    window.set_module_runtime_busy(true);
    window.set_module_runtime_summary("正在查询实际运行状态…".into());
    let weak = window.as_weak();
    let worker = std::thread::Builder::new()
        .name("ltk-module-runtime".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| {
                    format!("无法启动模块状态查询：{}", short_error(&error.to_string()))
                })
                .and_then(|runtime| runtime.block_on(run(&socket, action)));
            let _ = weak.upgrade_in_event_loop(move |window| {
                match result {
                    Ok(view) => {
                        window.set_module_runtime_rows(ModelRc::new(VecModel::from(
                            view.rows
                                .into_iter()
                                .map(|row| ModuleRuntimeRowData {
                                    id: row.id.into(),
                                    title: row.title.into(),
                                    state: row.state.into(),
                                    detail: row.detail.into(),
                                    can_start: row.can_start,
                                    can_stop: row.can_stop,
                                })
                                .collect::<Vec<_>>(),
                        )));
                        window.set_module_runtime_summary(view.summary.into());
                    }
                    Err(error) => {
                        clear(&window);
                        window.set_module_runtime_summary(format!("实际状态未知：{error}").into());
                    }
                }
                window.set_module_runtime_busy(false);
            });
        });
    if let Err(error) = worker {
        window.set_module_runtime_busy(false);
        window.set_module_runtime_summary(
            format!(
                "实际状态未知：无法启动后台查询：{}",
                short_error(&error.to_string())
            )
            .into(),
        );
    }
}

pub(super) fn wire(window: &HubWindow, socket: PathBuf) {
    let weak = window.as_weak();
    let refresh_socket = socket.clone();
    window.on_module_runtime_refresh(move || {
        if let Some(window) = weak.upgrade() {
            begin(&window, refresh_socket.clone(), None);
        }
    });
    let weak = window.as_weak();
    window.on_module_runtime_action(move |id, start| {
        if let Some(window) = weak.upgrade() {
            begin(&window, socket.clone(), Some((id.to_string(), start)));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::ModuleDescriptor;

    fn module(id: &str, state: ModuleState, deps: &[&str]) -> ModuleSnapshot {
        ModuleSnapshot {
            descriptor: ModuleDescriptor {
                id: id.into(),
                display_name: id.into(),
                version: "test".into(),
                dependencies: deps.iter().map(|dep| (*dep).into()).collect(),
                permissions: vec![],
                timeout_ms: 100,
            },
            state,
            last_error: None,
        }
    }

    #[test]
    fn state_mapping_and_exact_allowlist() {
        use ModuleState::*;
        assert_eq!(
            [Stopped, Starting, Running, Stopping, Failed].map(state_label),
            ["已停止", "启动中", "运行中", "停止中", "失败"]
        );
        for id in ["search.index", "clipboard.manager"] {
            assert!(allowed(id, true));
            assert!(allowed(id, false));
        }
        for id in [
            "",
            "search.index ",
            "Search.index",
            "nearby.mta",
            "automation.engine",
            "desktop.windows",
            "tray.enhanced",
            "input.gestures",
        ] {
            assert!(!allowed(id, true));
            assert!(!allowed(id, false));
            assert!(action_check(&[module(id, Stopped, &[])], id, true).is_err());
            assert!(action_check(&[module(id, Running, &[])], id, false).is_err());
        }
    }

    #[test]
    fn core_requires_explicit_start_and_never_offers_stop() {
        use ModuleState::*;
        assert!(allowed("core.health", true));
        assert!(!allowed("core.health", false));
        for state in [Stopped, Failed, Running, Starting, Stopping] {
            let modules = [
                module("core.health", state, &[]),
                module("search.index", Stopped, &["core.health"]),
            ];
            assert_eq!(
                action_check(&modules, "core.health", true).is_ok(),
                matches!(state, Stopped | Failed)
            );
            assert!(action_check(&modules, "core.health", false).is_err());
            assert_eq!(
                action_check(&modules, "search.index", true).is_ok(),
                state == Running
            );
        }
        assert!(action_check(&[], "core.health", true).is_err());
        assert!(action_check(
            &[module("core.health", Stopped, &["missing"])],
            "core.health",
            true
        )
        .is_err());
    }

    #[test]
    fn failed_health_does_not_masquerade_as_stopped_or_healthy() {
        assert_eq!(health_detail(Ok("索引健康：正常".into())), "索引健康：正常");
        assert_eq!(health_detail(Err("请求超时".into())), "健康未知：请求超时");
        let modules = [
            module("core.health", ModuleState::Running, &[]),
            module("search.index", ModuleState::Running, &["core.health"]),
        ];
        assert_eq!(state_label(modules[1].state), "运行中");
        assert!(action_check(&modules, "search.index", false).is_ok());
        assert!(!has_health_endpoint("core.health"));
    }

    #[test]
    fn explicit_actions_fail_closed_when_state_or_dependencies_disagree() {
        use ModuleState::*;
        for id in ["search.index", "clipboard.manager"] {
            let mut modules = vec![
                module("core.health", Stopped, &[]),
                module(id, Stopped, &["core.health", "extra"]),
            ];
            assert!(action_check(&modules, id, true).is_err());
            modules[0].state = Running;
            assert!(action_check(&modules, id, true).is_err());
            modules.push(module("extra", Running, &[]));
            for state in [Stopped, Failed] {
                modules[1].state = state;
                assert!(action_check(&modules, id, true).is_ok());
                assert!(action_check(&modules, id, false).is_err());
            }
            for state in [Starting, Stopping] {
                modules[1].state = state;
                assert!(action_check(&modules, id, true).is_err());
                assert!(action_check(&modules, id, false).is_err());
            }
            modules[1].state = Running;
            assert!(action_check(&modules, id, true).is_err());
            assert!(action_check(&modules, id, false).is_ok());
            modules.push(module("dependent", Running, &[id]));
            assert!(action_check(&modules, id, false).is_err());
            assert!(action_check(&modules, "not-registered", true).is_err());
        }
        assert!(action_check(&[], "search.index", true).is_err());
    }

    #[test]
    fn response_matches_correlation_and_preserves_daemon_error() {
        let envelope = |id, protocol_version, response| ResponseEnvelope {
            id,
            protocol_version,
            response,
        };
        let response = || Response::Ok {
            message: "ack".into(),
        };
        assert!(checked_response(envelope(2, PROTOCOL_VERSION, response())).is_err());
        assert!(checked_response(envelope(1, PROTOCOL_VERSION + 1, response())).is_err());
        assert!(matches!(
            checked_response(envelope(1, PROTOCOL_VERSION, response())),
            Ok(Response::Ok { .. })
        ));
        let refused = checked_response(envelope(
            1,
            PROTOCOL_VERSION,
            Response::Error {
                code: "module_start_failed".into(),
                message: "dependency not running".into(),
            },
        ));
        assert!(
            matches!(refused, Err(error) if error.contains("module_start_failed")
            && error.contains("dependency not running"))
        );
    }

    #[test]
    fn error_messages_are_bounded() {
        assert!(short_error(&"x".repeat(500)).chars().count() <= 240);
    }
}
