//! Automation, DAG workflows, optional pure-Rust Lua sandbox, todos, reminders,
//! and offline planning for LinuxToolKit (`P7`).

pub mod error;
#[cfg(feature = "lua")]
pub mod lua_sandbox;
pub mod permissions;
pub mod store;
pub mod todo;
pub mod workflow;

pub use error::{AutomationError, Result};
#[cfg(feature = "lua")]
pub use lua_sandbox::{eval_sandbox, scan_blocked_identifiers, SandboxLimits, SandboxOutput};
pub use permissions::{
    Capability, DangerousActionPreview, PermissionGrant, PermissionPreview, RiskLevel,
};
pub use store::{AutomationPaths, JournalStore, WorkflowStore};
pub use todo::{
    plan_todos_offline, ConflictPolicy, ImportReport, PlanProposal, Priority, RecurrenceRule,
    TodoDocument, TodoDraft, TodoItem, TodoQuery, TodoStatus, TodoStore, TODO_SCHEMA_VERSION,
};
pub use workflow::{
    format_notification_payload, render_template, resume_workflow, run_workflow,
    run_workflow_with_notifications, send_desktop_notification, ActionKind, ActionNode,
    ConditionOp, ExecutionJournal, LocalNotification, NodeRunRecord, RetryPolicy, RunStatus,
    RunWhen, TriggerSpec, WorkflowDefinition, WORKFLOW_SCHEMA_VERSION,
};
