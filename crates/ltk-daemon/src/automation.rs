//! CLI integration for P7 workflows, optional Lua sandbox, and todos.

use chrono::{DateTime, FixedOffset, Local, Utc};
use clap::Subcommand;
use ltk_automation::{
    eval_sandbox, plan_todos_offline, resume_workflow, run_workflow, AutomationPaths,
    ConflictPolicy, JournalStore, PermissionGrant, Priority, RecurrenceRule, SandboxLimits,
    TodoItem, TodoQuery, TodoStatus, TodoStore, WorkflowDefinition, WorkflowStore,
};
use ltk_core::{AppPaths, CancellationSource, SingleInstanceLock};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Subcommands under `ltk-daemon automation`.
#[derive(Debug, Subcommand)]
pub(crate) enum AutomationCommand {
    /// Lists stored workflow IDs.
    List,
    /// Validates and saves a workflow JSON file.
    Save {
        /// Path to workflow JSON file.
        file: PathBuf,
    },
    /// Prints a stored workflow definition as JSON.
    Show {
        /// Workflow ID.
        id: String,
    },
    /// Deletes a stored workflow.
    Delete {
        /// Workflow ID.
        id: String,
    },
    /// Previews required capabilities, risk level, and dangerous actions before execution.
    Preview {
        /// Workflow ID.
        id: String,
    },
    /// Runs a stored workflow with explicit capability flags.
    Run {
        /// Workflow ID.
        id: String,
        /// Initial variable override (`key=value`, repeatable).
        #[arg(long = "var")]
        vars: Vec<String>,
        /// Allow outbound network capability (restricted to `--allow-host`).
        #[arg(long)]
        allow_network: bool,
        /// Allowed hostname for network nodes (repeatable).
        #[arg(long = "allow-host")]
        allowed_hosts: Vec<String>,
        /// Allow file writes (restricted to `--allow-write-dir`).
        #[arg(long)]
        allow_file_write: bool,
        /// Allowed directory prefix for file write nodes (repeatable).
        #[arg(long = "allow-write-dir")]
        allowed_write_dirs: Vec<PathBuf>,
        /// Allow direct binary execution (restricted to `--allow-command`).
        #[arg(long)]
        allow_exec: bool,
        /// Allowed program name or path (`argv[0]`, repeatable).
        #[arg(long = "allow-command")]
        allowed_commands: Vec<String>,
        /// Explicitly confirm execution of any dangerous actions.
        #[arg(long)]
        confirm_dangerous: bool,
    },
    /// Resumes a previously saved run journal, skipping already-succeeded nodes.
    Resume {
        /// Run journal ID.
        run_id: String,
        /// Allow file writes (restricted to `--allow-write-dir`).
        #[arg(long)]
        allow_file_write: bool,
        /// Allowed directory prefix for file write nodes.
        #[arg(long = "allow-write-dir")]
        allowed_write_dirs: Vec<PathBuf>,
        /// Allow direct binary execution (restricted to `--allow-command`).
        #[arg(long)]
        allow_exec: bool,
        /// Allowed program name or path.
        #[arg(long = "allow-command")]
        allowed_commands: Vec<String>,
        /// Explicitly confirm dangerous actions.
        #[arg(long)]
        confirm_dangerous: bool,
    },
    /// Lists stored run journal IDs.
    Runs,
    /// Prints a stored run journal as JSON.
    RunShow {
        /// Run journal ID.
        run_id: String,
    },
    /// Evaluates code inside the pure-Rust bounded Lua subset sandbox.
    LuaEval {
        /// Lua script source code.
        code: String,
        /// Initial variable (`key=value`, repeatable).
        #[arg(long = "var")]
        vars: Vec<String>,
        /// Step budget limit (default 50000).
        #[arg(long, default_value_t = 50_000)]
        max_steps: u64,
    },
}

/// Subcommands under `ltk-daemon todo`.
#[derive(Debug, Subcommand)]
pub(crate) enum TodoCommand {
    /// Adds a new local todo item.
    Add {
        /// Task title.
        title: String,
        /// Optional notes.
        #[arg(long, default_value = "")]
        notes: String,
        /// Priority (`low`, `medium`, `high`, `urgent`).
        #[arg(long, default_value = "medium")]
        priority: String,
        /// Tag (repeatable).
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Due timestamp in RFC 3339 format with explicit timezone offset.
        #[arg(long)]
        due: Option<String>,
        /// Reminder timestamp in RFC 3339 format with explicit timezone offset.
        #[arg(long)]
        remind: Option<String>,
        /// Recurrence rule (`daily:N`, `weekly:N`, `monthly:N[:day]`, `yearly:N`).
        #[arg(long)]
        repeat: Option<String>,
    },
    /// Lists all todos as JSON.
    List,
    /// Searches todos with text, regex, tag, status, or priority filters.
    Search {
        /// Substring query.
        #[arg(long)]
        text: Option<String>,
        /// Bounded regular expression query.
        #[arg(long)]
        regex: Option<String>,
        /// Exact tag filter.
        #[arg(long)]
        tag: Option<String>,
        /// Status filter (`open`, `in_progress`, `done`, `cancelled`).
        #[arg(long)]
        status: Option<String>,
        /// Minimum priority (`low`, `medium`, `high`, `urgent`).
        #[arg(long)]
        min_priority: Option<String>,
    },
    /// Marks a todo complete (advancing recurring rules automatically).
    Complete {
        /// Todo ID.
        id: String,
    },
    /// Marks only an active non-recurring todo complete; refuses stale or recurring tasks.
    CompleteOnce {
        /// Todo ID.
        id: String,
    },
    /// Deletes a todo by ID.
    Delete {
        /// Todo ID.
        id: String,
    },
    /// Lists unacknowledged reminders due at or before now (or `--at`).
    Due {
        /// Optional RFC 3339 reference time.
        #[arg(long)]
        at: Option<String>,
    },
    /// Exports todos atomically to a JSON file.
    Export {
        /// Output file path.
        file: PathBuf,
        /// Overwrite existing file.
        #[arg(long)]
        force: bool,
    },
    /// Imports todos from a JSON file with explicit conflict handling.
    Import {
        /// Input file path.
        file: PathBuf,
        /// Conflict policy (`skip`, `overwrite`, `keep_both`, `keep_newer`, `fail`).
        #[arg(long, default_value = "skip")]
        conflict: String,
    },
    /// Generates an offline, non-executing draft todo plan for user review.
    Plan {
        /// Goal or checklist text.
        goal: String,
        /// Optional RFC 3339 start timestamp preserving timezone offset.
        #[arg(long)]
        start: Option<String>,
    },
}

fn paths(
    override_config: Option<&std::path::Path>,
    portable: Option<&std::path::Path>,
) -> Result<AutomationPaths, String> {
    if override_config.is_some() {
        return Err(
            "--config is not supported for automation/todo subcommands; use --portable instead"
                .to_string(),
        );
    }
    let app = AppPaths::resolve_with_portable(portable).map_err(|err| err.to_string())?;
    Ok(AutomationPaths::from_app_paths(&app))
}

fn parse_vars(pairs: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for pair in pairs {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| format!("expected key=value, got '{pair}'"))?;
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

fn persist_created_todos(
    todos_file: &std::path::Path,
    store: &mut TodoStore,
    created: &[ltk_automation::TodoItem],
) -> Result<(), String> {
    if created.is_empty() {
        return Ok(());
    }
    let mut changed = false;
    for item in created {
        if store.get(&item.id).is_none() {
            store.add(item.clone()).map_err(|e| e.to_string())?;
            changed = true;
        }
    }
    if changed {
        store.save(todos_file).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(value).map_err(|err| err.to_string())?;
    println!("{s}");
    Ok(())
}

pub(crate) async fn dispatch_automation(
    command: AutomationCommand,
    override_config: Option<&std::path::Path>,
    portable: Option<&std::path::Path>,
) -> Result<(), String> {
    let p = paths(override_config, portable)?;
    let wf_store = WorkflowStore::new(&p.workflows_dir);
    let journal_store = JournalStore::new(&p.runs_dir);

    match command {
        AutomationCommand::List => print_json(&wf_store.list_ids().map_err(|e| e.to_string())?),
        AutomationCommand::Save { file } => {
            let bytes = std::fs::read(&file).map_err(|e| e.to_string())?;
            let wf: WorkflowDefinition =
                serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            let saved = wf_store.save(&wf).map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({ "id": wf.id, "path": saved }))
        }
        AutomationCommand::Show { id } => {
            print_json(&wf_store.load(&id).map_err(|e| e.to_string())?)
        }
        AutomationCommand::Delete { id } => {
            wf_store.delete(&id).map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({ "deleted": id }))
        }
        AutomationCommand::Preview { id } => {
            let wf = wf_store.load(&id).map_err(|e| e.to_string())?;
            let preview = wf.preview_permissions(&PermissionGrant::default());
            print_json(&preview)
        }
        AutomationCommand::Run {
            id,
            vars,
            allow_network,
            allowed_hosts,
            allow_file_write,
            allowed_write_dirs,
            allow_exec,
            allowed_commands,
            confirm_dangerous,
        } => {
            let wf = wf_store.load(&id).map_err(|e| e.to_string())?;
            let grant = PermissionGrant {
                allow_network,
                allowed_hosts,
                allow_file_write,
                allowed_write_dirs,
                allow_exec,
                allowed_commands,
                confirm_dangerous,
            };
            let init = parse_vars(&vars)?;
            let (_src, cancel) = CancellationSource::new();
            let journal = run_workflow(&wf, &init, &grant, &cancel)
                .await
                .map_err(|e| e.to_string())?;
            // Preserve the completed workflow journal even if todo writeback is busy.
            journal_store.save(&journal).map_err(|e| e.to_string())?;
            if !journal.created_todos.is_empty() {
                let _todo_lock = lock_todos(&p).map_err(|err| {
                    format!("workflow journal saved; created todos not applied: {err}")
                })?;
                let mut existing_todos =
                    TodoStore::load(&p.todos_file).map_err(|e| e.to_string())?;
                persist_created_todos(&p.todos_file, &mut existing_todos, &journal.created_todos)?;
            }
            print_json(&journal)
        }
        AutomationCommand::Resume {
            run_id,
            allow_file_write,
            allowed_write_dirs,
            allow_exec,
            allowed_commands,
            confirm_dangerous,
        } => {
            let prev = journal_store.load(&run_id).map_err(|e| e.to_string())?;
            let wf = wf_store
                .load(&prev.workflow_id)
                .map_err(|e| e.to_string())?;
            let grant = PermissionGrant {
                allow_network: false,
                allowed_hosts: Vec::new(),
                allow_file_write,
                allowed_write_dirs,
                allow_exec,
                allowed_commands,
                confirm_dangerous,
            };
            let (_src, cancel) = CancellationSource::new();
            let updated = resume_workflow(&wf, prev, &grant, &cancel)
                .await
                .map_err(|e| e.to_string())?;
            // Preserve the completed workflow journal even if todo writeback is busy.
            journal_store.save(&updated).map_err(|e| e.to_string())?;
            if !updated.created_todos.is_empty() {
                let _todo_lock = lock_todos(&p).map_err(|err| {
                    format!("workflow journal saved; created todos not applied: {err}")
                })?;
                let mut existing_todos =
                    TodoStore::load(&p.todos_file).map_err(|e| e.to_string())?;
                persist_created_todos(&p.todos_file, &mut existing_todos, &updated.created_todos)?;
            }
            print_json(&updated)
        }
        AutomationCommand::Runs => {
            print_json(&journal_store.list_ids().map_err(|e| e.to_string())?)
        }
        AutomationCommand::RunShow { run_id } => {
            print_json(&journal_store.load(&run_id).map_err(|e| e.to_string())?)
        }
        AutomationCommand::LuaEval {
            code,
            vars,
            max_steps,
        } => {
            let init = parse_vars(&vars)?;
            let limits = SandboxLimits {
                max_steps: max_steps.clamp(1, 500_000),
                ..SandboxLimits::default()
            };
            let (_src, cancel) = CancellationSource::new();
            let out =
                eval_sandbox(&code, &init, &[], &limits, &cancel).map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({
                "return_value": out.return_value,
                "variables": out.variables,
                "logs": out.logs,
                "steps": out.steps
            }))
        }
    }
}

fn lock_todos(paths: &AutomationPaths) -> Result<SingleInstanceLock, String> {
    SingleInstanceLock::acquire(paths.todos_file.with_extension("lock"))
        .map_err(|_| "todo store unavailable or busy; refresh before retrying".to_string())
}

pub(crate) async fn dispatch_todo(
    command: TodoCommand,
    override_config: Option<&std::path::Path>,
    portable: Option<&std::path::Path>,
) -> Result<(), String> {
    let p = paths(override_config, portable)?;
    let _todo_lock = if matches!(
        &command,
        TodoCommand::Add { .. }
            | TodoCommand::Complete { .. }
            | TodoCommand::CompleteOnce { .. }
            | TodoCommand::Delete { .. }
            | TodoCommand::Import { .. }
    ) {
        Some(lock_todos(&p)?)
    } else {
        None
    };
    let mut store = TodoStore::load(&p.todos_file).map_err(|e| e.to_string())?;

    match command {
        TodoCommand::Add {
            title,
            notes,
            priority,
            tags,
            due,
            remind,
            repeat,
        } => {
            let prio = parse_priority(&priority)?;
            let rec = match repeat {
                Some(raw) => Some(parse_recurrence(&raw)?),
                None => None,
            };
            let item = TodoItem::new(title, notes, prio, tags, due, remind, rec)
                .map_err(|e| e.to_string())?;
            let added = store.add(item).map_err(|e| e.to_string())?;
            store.save(&p.todos_file).map_err(|e| e.to_string())?;
            print_json(&added)
        }
        TodoCommand::List => print_json(&store.list()),
        TodoCommand::Search {
            text,
            regex,
            tag,
            status,
            min_priority,
        } => {
            let q = TodoQuery {
                text,
                regex,
                tag,
                status: match status {
                    Some(s) => Some(parse_status(&s)?),
                    None => None,
                },
                min_priority: match min_priority {
                    Some(m) => Some(parse_priority(&m)?),
                    None => None,
                },
                due_before: None,
            };
            print_json(&store.search(&q).map_err(|e| e.to_string())?)
        }
        TodoCommand::Complete { id } => {
            let updated = store.complete(&id).map_err(|e| e.to_string())?;
            store.save(&p.todos_file).map_err(|e| e.to_string())?;
            print_json(&updated)
        }
        TodoCommand::CompleteOnce { id } => {
            match store.get(&id) {
                Some(item)
                    if item.recurrence.is_none()
                        && matches!(item.status, TodoStatus::Open | TodoStatus::InProgress) => {}
                _ => return Err("todo is not an active non-recurring task".into()),
            }
            let updated = store.complete(&id).map_err(|e| e.to_string())?;
            store.save(&p.todos_file).map_err(|e| e.to_string())?;
            print_json(&updated)
        }
        TodoCommand::Delete { id } => {
            let removed = store.delete(&id).map_err(|e| e.to_string())?;
            store.save(&p.todos_file).map_err(|e| e.to_string())?;
            print_json(&removed)
        }
        TodoCommand::Due { at } => {
            let now = match at {
                Some(raw) => DateTime::parse_from_rfc3339(&raw)
                    .map_err(|e| format!("invalid --at timestamp: {e}"))?
                    .with_timezone(&Utc),
                None => Utc::now(),
            };
            print_json(&store.due_reminders(now))
        }
        TodoCommand::Export { file, force } => {
            let count = store.export_json(&file, force).map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({ "exported": count, "path": file }))
        }
        TodoCommand::Import { file, conflict } => {
            let policy = parse_conflict(&conflict)?;
            let report = store
                .import_json(&file, policy)
                .map_err(|e| e.to_string())?;
            store.save(&p.todos_file).map_err(|e| e.to_string())?;
            print_json(&report)
        }
        TodoCommand::Plan { goal, start } => {
            let start_at: DateTime<FixedOffset> = match start {
                Some(raw) => DateTime::parse_from_rfc3339(&raw)
                    .map_err(|e| format!("invalid --start timestamp: {e}"))?,
                None => Local::now().fixed_offset(),
            };
            let plan = plan_todos_offline(&goal, start_at).map_err(|e| e.to_string())?;
            print_json(&plan)
        }
    }
}

fn parse_priority(raw: &str) -> Result<Priority, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => Ok(Priority::Low),
        "medium" => Ok(Priority::Medium),
        "high" => Ok(Priority::High),
        "urgent" => Ok(Priority::Urgent),
        other => Err(format!("invalid priority '{other}'")),
    }
}

fn parse_status(raw: &str) -> Result<TodoStatus, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "open" => Ok(TodoStatus::Open),
        "in_progress" => Ok(TodoStatus::InProgress),
        "done" => Ok(TodoStatus::Done),
        "cancelled" => Ok(TodoStatus::Cancelled),
        other => Err(format!("invalid status '{other}'")),
    }
}

fn parse_conflict(raw: &str) -> Result<ConflictPolicy, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "skip" => Ok(ConflictPolicy::Skip),
        "overwrite" => Ok(ConflictPolicy::Overwrite),
        "keep_both" => Ok(ConflictPolicy::KeepBoth),
        "keep_newer" => Ok(ConflictPolicy::KeepNewer),
        "fail" => Ok(ConflictPolicy::Fail),
        other => Err(format!("invalid conflict policy '{other}'")),
    }
}

fn parse_recurrence(raw: &str) -> Result<RecurrenceRule, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    match parts.as_slice() {
        ["daily", n] => Ok(RecurrenceRule::Daily {
            interval: n.parse().map_err(|_| "invalid daily interval")?,
        }),
        ["weekly", n] => Ok(RecurrenceRule::Weekly {
            interval: n.parse().map_err(|_| "invalid weekly interval")?,
        }),
        ["monthly", n] => Ok(RecurrenceRule::Monthly {
            interval: n.parse().map_err(|_| "invalid monthly interval")?,
            day: None,
        }),
        ["monthly", n, d] => Ok(RecurrenceRule::Monthly {
            interval: n.parse().map_err(|_| "invalid monthly interval")?,
            day: Some(d.parse().map_err(|_| "invalid monthly day")?),
        }),
        ["yearly", n] => Ok(RecurrenceRule::Yearly {
            interval: n.parse().map_err(|_| "invalid yearly interval")?,
        }),
        _ => Err(format!(
            "invalid recurrence '{raw}' (use daily:N, weekly:N, monthly:N[:day], yearly:N)"
        )),
    }
}
