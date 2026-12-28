// SPDX-License-Identifier: GPL-3.0-only
//! Local automation inventory and todo controls through existing native CLI commands.
use super::{HubWindow, NativeCommands, TodoRowData};
use serde::Deserialize;
use slint::{ComponentHandle, ModelRc, VecModel};

#[derive(Deserialize)]
struct TodoSummary {
    id: String,
    title: String,
    priority: String,
    status: String,
    due_at: Option<String>,
    recurrence: Option<serde_json::Value>,
}

impl TodoSummary {
    fn into_row(self) -> TodoRowData {
        let recurring = self.recurrence.is_some();
        let status = match self.status.as_str() {
            "open" => "待处理",
            "in_progress" => "进行中",
            "done" => "已完成",
            "cancelled" => "已取消",
            _ => "未知状态",
        };
        TodoRowData {
            id: self.id.into(),
            title: self.title.into(),
            priority: match self.priority.as_str() {
                "low" => "低",
                "medium" => "中",
                "high" => "高",
                "urgent" => "紧急",
                _ => "未知",
            }
            .into(),
            status: if recurring {
                format!("{status} · 周期")
            } else {
                status.to_string()
            }
            .into(),
            can_complete: !recurring && matches!(self.status.as_str(), "open" | "in_progress"),
            due: self.due_at.unwrap_or_default().into(),
        }
    }
}

#[derive(Clone)]
enum Action {
    Refresh,
    Add(String, &'static str),
    Complete(String),
}

fn priority(index: i32) -> &'static str {
    match index {
        0 => "low",
        2 => "high",
        _ => "medium",
    }
}

fn valid_title(title: &str) -> bool {
    !title.trim().is_empty() && title.len() <= 256 && !title.contains('\0')
}

fn dispatch(window: &HubWindow, command: NativeCommands, action: Action) {
    if window.get_todo_busy() || window.get_active_tab() != 7 {
        return;
    }
    if command.config.is_some() {
        window.set_workflow_summary(
            "待办命令不支持独立 --config，请使用 --portable 启动工具箱。".into(),
        );
        return;
    }
    window.set_todo_busy(true);
    window.set_workflow_summary("正在读取本地待办…".into());
    let weak = window.as_weak();
    let worker = std::thread::Builder::new()
        .name("ltk-hub-todo".into())
        .spawn(move || {
            let added = matches!(&action, Action::Add(_, _));
            let op = match &action {
                Action::Refresh => Ok(String::new()),
                Action::Add(title, priority) => {
                    command.output(&["todo", "add", "--priority", priority, "--", title])
                }
                Action::Complete(id) => command.output(&["todo", "complete-once", "--", id]),
            };
            let todos = command.json::<Vec<TodoSummary>>(&["todo", "list"]);
            let workflows = command.json::<Vec<String>>(&["automation", "list"]);
            let _ = weak.upgrade_in_event_loop(move |window| {
                window.set_todo_busy(false);
                if added && op.is_ok() {
                    window.set_new_todo_title("".into());
                }
                if window.get_active_tab() != 7 {
                    return;
                }
                window.set_todo_rows(ModelRc::new(VecModel::<TodoRowData>::default()));
                let summary = match todos {
                    Ok(items) => {
                        let n = items.len();
                        window.set_todo_rows(ModelRc::new(VecModel::from(
                            items
                                .into_iter()
                                .map(TodoSummary::into_row)
                                .collect::<Vec<_>>(),
                        )));
                        let wf = workflows
                            .map(|items| format!("{} 个工作流（仅查看）", items.len()))
                            .unwrap_or_else(|_| "无法读取工作流".to_string());
                        format!("共 {n} 条待办。{wf}。")
                    }
                    Err(_) => "无法读取当前配置的待办，请刷新。".to_string(),
                };
                let note = if op.is_ok() {
                    summary
                } else {
                    format!("待办操作失败或未能确认，请刷新后核对。{summary}")
                };
                window.set_workflow_summary(note.into());
            });
        });
    if worker.is_err() {
        window.set_todo_busy(false);
        window.set_workflow_summary("无法启动待办查询。".into());
    }
}

pub(super) fn wire(window: &HubWindow, command: &NativeCommands) {
    let cmd = command.clone();
    let weak = window.as_weak();
    window.on_auto_refresh(move || {
        if let Some(window) = weak.upgrade() {
            dispatch(&window, cmd.clone(), Action::Refresh);
        }
    });
    let cmd = command.clone();
    let weak = window.as_weak();
    window.on_todo_add(move || {
        if let Some(window) = weak.upgrade() {
            let title = window.get_new_todo_title().to_string();
            if !valid_title(&title) {
                window.set_workflow_summary("待办标题不能为空或超过 256 字节。".into());
                return;
            }
            let p = priority(window.get_new_todo_priority());
            dispatch(&window, cmd.clone(), Action::Add(title, p));
        }
    });
    let cmd = command.clone();
    let weak = window.as_weak();
    window.on_todo_complete(move |id| {
        if let Some(window) = weak.upgrade() {
            dispatch(&window, cmd.clone(), Action::Complete(id.to_string()));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn title_and_completion_are_bounded() {
        assert!(valid_title("--a"));
        assert!(!valid_title("   "));
        assert!(!valid_title(&"x".repeat(257)));
        assert!(valid_title(&"x".repeat(256)));
        assert!(!valid_title(&format!("{}a", " ".repeat(256))));
        assert_eq!(priority(2), "high");
        for (status, recurring, expected) in [
            ("open", false, true),
            ("in_progress", false, true),
            ("done", false, false),
            ("cancelled", false, false),
            ("open", true, false),
        ] {
            let item = TodoSummary {
                id: "todo-01".into(),
                title: "test".into(),
                priority: "medium".into(),
                status: status.into(),
                due_at: None,
                recurrence: recurring.then(|| serde_json::json!({})),
            };
            assert_eq!(item.into_row().can_complete, expected);
        }
    }
}
