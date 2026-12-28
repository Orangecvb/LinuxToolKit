//! Workflow DAG definitions, validation, permission preview, execution, and recovery.

use crate::error::{AutomationError, Result};
#[cfg(feature = "lua")]
use crate::lua_sandbox::{eval_sandbox, scan_blocked_identifiers, SandboxLimits};
use crate::permissions::{
    Capability, DangerousActionPreview, PermissionGrant, PermissionPreview, RiskLevel,
};
use crate::todo::{Priority, TodoItem};
use chrono::{DateTime, Utc};
use ltk_core::{
    random_hex_id, redact_text, write_atomic_private_file, CancellationToken, PrivacyConfig,
};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Supported workflow schema version.
pub const WORKFLOW_SCHEMA_VERSION: u32 = 1;
/// Maximum nodes allowed in a single workflow DAG.
pub const MAX_WORKFLOW_NODES: usize = 64;
/// Maximum allowed timeout in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 300;
/// Maximum captured stdout/stderr bytes per command node.
const MAX_CMD_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum template variable expansion length.
const MAX_RENDERED_LEN: usize = 128 * 1024;
/// Maximum execution log entries retained per run journal.
const MAX_JOURNAL_LOGS: usize = 512;
/// Fixed path to the desktop notification CLI binary (never invoked via a shell).
const NOTIFY_SEND_BIN: &str = "/usr/bin/notify-send";
/// Maximum character count allowed for a desktop notification title.
const MAX_NOTIFICATION_TITLE_CHARS: usize = 120;
/// Maximum character count allowed for a desktop notification body.
const MAX_NOTIFICATION_BODY_CHARS: usize = 400;
/// Maximum wall-clock wait time for `/usr/bin/notify-send`.
const NOTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);

/// Event trigger specification for a workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerSpec {
    /// Run manually via CLI or UI.
    Manual,
    /// Periodic trigger every `interval_secs` seconds (`>= 10`).
    Interval {
        /// Interval in seconds.
        interval_secs: u64,
    },
    /// One-shot scheduled trigger at an RFC 3339 timestamp.
    ScheduleAt {
        /// Target RFC 3339 timestamp with explicit timezone offset.
        at_rfc3339: String,
    },
    /// Trigger on authorized file events.
    FileEvent {
        /// Watched path prefix.
        path: String,
        /// Event name (`created`, `modified`, `deleted`).
        event: String,
    },
    /// Trigger on clipboard pattern matches (metadata/opt-in only).
    ClipboardPattern {
        /// Bounded regular expression.
        pattern: String,
    },
    /// Trigger on local todo state changes.
    TodoEvent {
        /// Event name (`created`, `completed`, `due`).
        event: String,
    },
}

/// Condition under which a node runs after its dependencies complete.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunWhen {
    /// Run only if all dependencies succeeded (default).
    #[default]
    OnSuccess,
    /// Run if at least one dependency failed (useful for recovery/cleanup nodes).
    OnFailure,
    /// Run regardless of whether dependencies succeeded or failed.
    Always,
    /// Run only when variable `key` equals `equals`.
    VarEquals {
        /// Variable name.
        key: String,
        /// Expected value.
        equals: String,
    },
}

/// Retry policy for a workflow or individual node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Maximum retry attempts after the initial attempt (`0..=3`).
    #[serde(default)]
    pub max_retries: u8,
    /// Backoff delay between retries in milliseconds (`0..=5000`).
    #[serde(default = "default_backoff_ms")]
    pub backoff_ms: u64,
}

fn default_backoff_ms() -> u64 {
    200
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 0,
            backoff_ms: default_backoff_ms(),
        }
    }
}

/// Condition comparison operator for `ActionKind::Condition`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOp {
    /// Exact equality.
    Eq,
    /// Inequality.
    Ne,
    /// Substring match.
    Contains,
    /// Bounded regex match.
    Regex,
    /// True if variable is non-empty after trim.
    NonEmpty,
}

/// Action executed by a single DAG node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionKind {
    /// Emit a redacted log message.
    Log {
        /// Message template supporting `{{var}}`.
        message: String,
    },
    /// Assign a workflow variable.
    SetVar {
        /// Variable key.
        key: String,
        /// Value template supporting `{{var}}`.
        value: String,
    },
    /// Evaluate a condition and store `"true"` / `"false"` into `output_var`.
    Condition {
        /// Variable key to inspect.
        var: String,
        /// Comparison operator.
        op: ConditionOp,
        /// Target operand template.
        #[serde(default)]
        value: String,
        /// Variable receiving `"true"` or `"false"`.
        output_var: String,
    },
    /// Emit a local notification event record (never sends remotely).
    Notify {
        /// Notification title template.
        title: String,
        /// Notification body template.
        body: String,
    },
    /// Create a local todo item (never sends or executes externally).
    CreateTodo {
        /// Todo title template.
        title: String,
        /// Priority level.
        #[serde(default)]
        priority: Priority,
        /// Optional due RFC 3339 timestamp template.
        #[serde(default)]
        due_at: Option<String>,
        /// Tags assigned to the new todo.
        #[serde(default)]
        tags: Vec<String>,
    },
    /// Execute a script inside the optional pure-Rust Lua sandbox.
    LuaScript {
        /// Lua subset source code.
        code: String,
        /// Additional capabilities requested (dangerous ones still require grants).
        #[serde(default)]
        requested_caps: Vec<Capability>,
    },
    /// Write content atomically to an explicitly authorized directory (DANGEROUS).
    FileWrite {
        /// Absolute path template.
        path: String,
        /// File content template.
        content: String,
        /// Append instead of atomic replace.
        #[serde(default)]
        append: bool,
    },
    /// Execute an allowlisted binary directly without a shell (DANGEROUS).
    CommandExec {
        /// Program name or absolute path (`argv[0]`).
        program: String,
        /// Argument templates passed directly via argv.
        #[serde(default)]
        args: Vec<String>,
    },
    /// Outbound HTTP request stub gated by explicit host allowlist (DANGEROUS).
    HttpRequest {
        /// HTTP method (`GET`, `POST`, etc.).
        method: String,
        /// Target URL.
        url: String,
        /// Optional request body.
        #[serde(default)]
        body: Option<String>,
    },
}

impl ActionKind {
    /// Returns the capabilities required by this action.
    pub fn capabilities(&self) -> Vec<Capability> {
        match self {
            Self::Log { .. } => vec![Capability::Log],
            Self::SetVar { .. } | Self::Condition { .. } => vec![Capability::Variables],
            Self::Notify { .. } => vec![Capability::Notify],
            Self::CreateTodo { .. } => vec![Capability::TodoWrite],
            Self::LuaScript { requested_caps, .. } => {
                let mut caps = vec![Capability::LuaScript];
                caps.extend(requested_caps.iter().copied());
                caps
            }
            Self::FileWrite { .. } => vec![Capability::FileWrite],
            Self::CommandExec { .. } => vec![Capability::CommandExec],
            Self::HttpRequest { .. } => vec![Capability::Network],
        }
    }
}

/// Single node in a workflow DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionNode {
    /// Unique node identifier within the workflow.
    pub id: String,
    /// Optional human-readable label.
    #[serde(default)]
    pub label: String,
    /// IDs of upstream nodes that must finish before this node starts.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Execution predicate evaluated once dependencies settle.
    #[serde(default)]
    pub when: RunWhen,
    /// Optional per-node retry policy override.
    #[serde(default)]
    pub retry: Option<RetryPolicy>,
    /// Action payload.
    pub action: ActionKind,
}

/// Full versioned workflow definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowDefinition {
    /// Format schema version (`1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Stable workflow identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: String,
    /// Whether triggers are active.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Configured triggers.
    #[serde(default = "default_triggers")]
    pub triggers: Vec<TriggerSpec>,
    /// Initial workflow variables.
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    /// Overall workflow execution timeout in seconds (`1..=300`).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Default retry policy for nodes without an override.
    #[serde(default)]
    pub retry_policy: RetryPolicy,
    /// DAG action nodes.
    pub nodes: Vec<ActionNode>,
}

fn default_schema_version() -> u32 {
    WORKFLOW_SCHEMA_VERSION
}
fn default_true() -> bool {
    true
}
fn default_triggers() -> Vec<TriggerSpec> {
    vec![TriggerSpec::Manual]
}
fn default_timeout_secs() -> u64 {
    30
}

impl WorkflowDefinition {
    /// Validates schema, IDs, timeouts, retries, triggers, and DAG acyclicity.
    ///
    /// Returns node indices in a valid topological execution order.
    pub fn validate(&self) -> Result<Vec<usize>> {
        if self.schema_version != WORKFLOW_SCHEMA_VERSION {
            return Err(AutomationError::Validation(format!(
                "unsupported workflow schema_version {}",
                self.schema_version
            )));
        }
        validate_id(&self.id, "workflow id")?;
        if self.name.trim().is_empty() {
            return Err(AutomationError::Validation("workflow name is empty".into()));
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(AutomationError::Validation(format!(
                "timeout_secs must be 1..={MAX_TIMEOUT_SECS}"
            )));
        }
        if self.retry_policy.max_retries > 3 || self.retry_policy.backoff_ms > 5_000 {
            return Err(AutomationError::Validation(
                "retry_policy exceeds safe bounds (max_retries<=3, backoff_ms<=5000)".into(),
            ));
        }
        if self.nodes.is_empty() || self.nodes.len() > MAX_WORKFLOW_NODES {
            return Err(AutomationError::Validation(format!(
                "nodes count must be 1..={MAX_WORKFLOW_NODES}"
            )));
        }
        for trig in &self.triggers {
            match trig {
                TriggerSpec::Interval { interval_secs } if *interval_secs < 10 => {
                    return Err(AutomationError::Validation(
                        "interval trigger requires interval_secs >= 10".into(),
                    ));
                }
                TriggerSpec::ScheduleAt { at_rfc3339 } => {
                    DateTime::parse_from_rfc3339(at_rfc3339).map_err(|err| {
                        AutomationError::Validation(format!("invalid schedule_at: {err}"))
                    })?;
                }
                TriggerSpec::ClipboardPattern { pattern } => {
                    RegexBuilder::new(pattern)
                        .size_limit(64 * 1024)
                        .build()
                        .map_err(|err| {
                            AutomationError::Validation(format!("invalid clipboard regex: {err}"))
                        })?;
                }
                _ => {}
            }
        }

        let mut index_by_id = BTreeMap::new();
        for (idx, node) in self.nodes.iter().enumerate() {
            validate_id(&node.id, "node id")?;
            if index_by_id.insert(node.id.as_str(), idx).is_some() {
                return Err(AutomationError::Validation(format!(
                    "duplicate node id '{}'",
                    node.id
                )));
            }
            if let Some(r) = &node.retry {
                if r.max_retries > 3 || r.backoff_ms > 5_000 {
                    return Err(AutomationError::Validation(format!(
                        "node '{}' retry policy exceeds safe bounds",
                        node.id
                    )));
                }
            }
        }

        // Kahn topological sort to validate references and detect cycles.
        let n = self.nodes.len();
        let mut indegree = vec![0usize; n];
        let mut dependents = vec![Vec::<usize>::new(); n];
        for (idx, node) in self.nodes.iter().enumerate() {
            let mut seen_deps = BTreeSet::new();
            for dep in &node.depends_on {
                if !seen_deps.insert(dep.as_str()) {
                    continue;
                }
                let &dep_idx = index_by_id.get(dep.as_str()).ok_or_else(|| {
                    AutomationError::Validation(format!(
                        "node '{}' depends on unknown node '{dep}'",
                        node.id
                    ))
                })?;
                if dep_idx == idx {
                    return Err(AutomationError::Validation(format!(
                        "node '{}' cannot depend on itself",
                        node.id
                    )));
                }
                indegree[idx] += 1;
                dependents[dep_idx].push(idx);
            }
        }

        let mut queue = VecDeque::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                queue.push_back(idx);
            }
        }
        let mut order = Vec::with_capacity(n);
        while let Some(u) = queue.pop_front() {
            order.push(u);
            for &v in &dependents[u] {
                indegree[v] -= 1;
                if indegree[v] == 0 {
                    queue.push_back(v);
                }
            }
        }
        if order.len() != n {
            return Err(AutomationError::Validation(
                "workflow DAG contains a cycle".into(),
            ));
        }
        Ok(order)
    }

    /// Computes a full permission and risk preview before execution.
    pub fn preview_permissions(&self, grant: &PermissionGrant) -> PermissionPreview {
        let mut required = BTreeSet::new();
        let mut dangerous_actions = Vec::new();
        let mut warnings = Vec::new();

        for node in &self.nodes {
            for cap in node.action.capabilities() {
                required.insert(cap);
            }
            match &node.action {
                ActionKind::FileWrite { path, .. } => {
                    dangerous_actions.push(DangerousActionPreview {
                        node_id: node.id.clone(),
                        capability: Capability::FileWrite,
                        target: path.clone(),
                    });
                }
                ActionKind::CommandExec { program, args } => {
                    dangerous_actions.push(DangerousActionPreview {
                        node_id: node.id.clone(),
                        capability: Capability::CommandExec,
                        target: if args.is_empty() {
                            program.clone()
                        } else {
                            format!("{program} {}", args.join(" "))
                        },
                    });
                }
                ActionKind::HttpRequest { method, url, .. } => {
                    dangerous_actions.push(DangerousActionPreview {
                        node_id: node.id.clone(),
                        capability: Capability::Network,
                        target: format!("{method} {url}"),
                    });
                }
                ActionKind::LuaScript { code, .. } => {
                    #[cfg(feature = "lua")]
                    {
                        let blocked = scan_blocked_identifiers(code);
                        if !blocked.is_empty() {
                            warnings.push(format!(
                                "node '{}' Lua script references blocked globals: {}",
                                node.id,
                                blocked.join(", ")
                            ));
                        }
                    }
                    #[cfg(not(feature = "lua"))]
                    {
                        let _ = code;
                        warnings.push(format!(
                            "node '{}' requires optional 'lua' feature which is disabled",
                            node.id
                        ));
                    }
                }
                _ => {}
            }
        }

        let missing: BTreeSet<Capability> = required
            .iter()
            .copied()
            .filter(|c| !grant.allows(*c))
            .collect();
        if !dangerous_actions.is_empty() && !grant.confirm_dangerous {
            warnings.push(
                "dangerous actions require explicit confirm_dangerous=true authorization".into(),
            );
        }
        let risk = if !dangerous_actions.is_empty() {
            RiskLevel::High
        } else if required.iter().any(|c| {
            matches!(
                c,
                Capability::LuaScript | Capability::Notify | Capability::TodoWrite
            )
        }) {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        };
        let authorized =
            missing.is_empty() && (dangerous_actions.is_empty() || grant.confirm_dangerous);

        PermissionPreview {
            workflow_id: self.id.clone(),
            risk,
            required,
            missing,
            dangerous_actions,
            authorized,
            warnings,
        }
    }
}

/// Lifecycle state of a single node or workflow run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    /// Not started yet.
    Pending,
    /// Currently running.
    Running,
    /// Completed successfully.
    Succeeded,
    /// Failed with an error.
    Failed,
    /// Skipped due to `when` predicate or upstream failure.
    Skipped,
    /// Cancelled cooperatively.
    Cancelled,
    /// Exceeded configured timeout.
    TimedOut,
    /// Blocked due to missing explicit permission.
    Blocked,
}

/// Per-node execution record persisted inside the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRunRecord {
    /// Node identifier.
    pub node_id: String,
    /// Final or current node status.
    pub status: RunStatus,
    /// Total attempts executed.
    pub attempts: u8,
    /// Elapsed wall duration in milliseconds.
    pub duration_ms: u64,
    /// Redacted output or summary.
    pub output: String,
    /// Redacted error message if failed.
    #[serde(default)]
    pub error: Option<String>,
}

/// Emitted local notification event recorded by `ActionKind::Notify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNotification {
    /// Redacted title.
    pub title: String,
    /// Redacted body.
    pub body: String,
    /// Timestamp emitted.
    pub at: DateTime<Utc>,
}

/// Persistent, resumable execution journal for one workflow run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionJournal {
    /// Unique run identifier.
    pub run_id: String,
    /// Workflow identifier.
    pub workflow_id: String,
    /// Run status.
    pub status: RunStatus,
    /// Run start time (UTC).
    pub started_at: DateTime<Utc>,
    /// Run completion time (UTC).
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    /// Live variables snapshot (persisted for recovery/resume).
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    /// Node states keyed by node ID.
    #[serde(default)]
    pub nodes: BTreeMap<String, NodeRunRecord>,
    /// Redacted execution log entries.
    #[serde(default)]
    pub logs: Vec<String>,
    /// Local notification events emitted during the run.
    #[serde(default)]
    pub notifications: Vec<LocalNotification>,
    /// Todo items created locally by `CreateTodo` nodes.
    #[serde(default)]
    pub created_todos: Vec<TodoItem>,
}

impl ExecutionJournal {
    fn push_log(&mut self, msg: &str) {
        if self.logs.len() < MAX_JOURNAL_LOGS {
            self.logs.push(redact_text(msg));
        }
    }
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut out: String = input.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Redacts sensitive values, strips NUL bytes (and title newlines), and truncates
/// a desktop notification title (max 120 chars) and body (max 400 chars).
pub fn format_notification_payload(title: &str, body: &str) -> (String, String) {
    let redacted_title = redact_text(title)
        .replace('\0', "")
        .replace(['\r', '\n'], " ");
    let redacted_body = redact_text(body).replace('\0', "");
    (
        truncate_chars(&redacted_title, MAX_NOTIFICATION_TITLE_CHARS),
        truncate_chars(&redacted_body, MAX_NOTIFICATION_BODY_CHARS),
    )
}

/// Sends a desktop notification via `/usr/bin/notify-send` directly without a shell.
///
/// Redacts secrets and truncates payloads via [`format_notification_payload`], waits up to
/// 2 seconds, reaps the child process cleanly, and returns `false` silently when
/// `/usr/bin/notify-send` is missing, times out, or fails.
pub fn send_desktop_notification(title: &str, body: &str) -> bool {
    let (safe_title, safe_body) = format_notification_payload(title, body);
    let Ok(mut child) = std::process::Command::new(NOTIFY_SEND_BIN)
        .args(["--app-name=LinuxToolKit", "--", &safe_title, &safe_body])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    let deadline = Instant::now() + NOTIFICATION_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// Runs a workflow from scratch after validating DAG and explicit permissions.
///
/// Desktop notifications are disabled by default; call [`run_workflow_with_notifications`]
/// to opt in to `/usr/bin/notify-send` delivery.
pub async fn run_workflow(
    workflow: &WorkflowDefinition,
    initial_vars: &BTreeMap<String, String>,
    grant: &PermissionGrant,
    cancel: &CancellationToken,
) -> Result<ExecutionJournal> {
    run_workflow_with_notifications(workflow, initial_vars, grant, cancel, false).await
}

/// Runs a workflow from scratch with opt-in desktop notification delivery via
/// [`send_desktop_notification`].
pub async fn run_workflow_with_notifications(
    workflow: &WorkflowDefinition,
    initial_vars: &BTreeMap<String, String>,
    grant: &PermissionGrant,
    cancel: &CancellationToken,
    emit_desktop_notifications: bool,
) -> Result<ExecutionJournal> {
    let run_id =
        random_hex_id().unwrap_or_else(|_| format!("run-{}", Utc::now().timestamp_millis()));
    let mut vars = workflow.variables.clone();
    for (k, v) in initial_vars {
        vars.insert(k.clone(), v.clone());
    }
    let journal = ExecutionJournal {
        run_id,
        workflow_id: workflow.id.clone(),
        status: RunStatus::Running,
        started_at: Utc::now(),
        finished_at: None,
        variables: vars,
        nodes: BTreeMap::new(),
        logs: Vec::new(),
        notifications: Vec::new(),
        created_todos: Vec::new(),
    };
    execute_with_journal(workflow, journal, grant, cancel, emit_desktop_notifications).await
}

/// Resumes a previously failed, cancelled, or timed-out run, skipping nodes
/// that already reached `RunStatus::Succeeded`.
pub async fn resume_workflow(
    workflow: &WorkflowDefinition,
    mut journal: ExecutionJournal,
    grant: &PermissionGrant,
    cancel: &CancellationToken,
) -> Result<ExecutionJournal> {
    if journal.workflow_id != workflow.id {
        return Err(AutomationError::Validation(
            "journal workflow_id does not match workflow".into(),
        ));
    }
    journal.status = RunStatus::Running;
    journal.finished_at = None;
    journal.push_log("resuming workflow execution from saved journal");
    execute_with_journal(workflow, journal, grant, cancel, false).await
}

async fn execute_with_journal(
    workflow: &WorkflowDefinition,
    mut journal: ExecutionJournal,
    grant: &PermissionGrant,
    cancel: &CancellationToken,
    emit_desktop_notifications: bool,
) -> Result<ExecutionJournal> {
    let order = workflow.validate()?;
    let preview = workflow.preview_permissions(grant);
    if !preview.authorized {
        let missing: Vec<&str> = preview.missing.iter().map(|c| c.label()).collect();
        return Err(AutomationError::PermissionDenied(format!(
            "workflow '{}' requires explicit authorization for: {}",
            workflow.id,
            if missing.is_empty() {
                "confirm_dangerous=true".to_string()
            } else {
                missing.join(", ")
            }
        )));
    }

    let excluded_dirs = PrivacyConfig::default().excluded_dirs;
    let deadline = Instant::now() + Duration::from_secs(workflow.timeout_secs);
    let mut overall_failed = false;
    let mut overall_cancelled = false;
    let mut overall_timed_out = false;

    for idx in order {
        let node = &workflow.nodes[idx];
        // Resume optimization: preserve completed nodes without re-running side effects.
        if journal
            .nodes
            .get(&node.id)
            .is_some_and(|r| r.status == RunStatus::Succeeded)
        {
            journal.push_log(&format!(
                "[{}] already succeeded, skipping on resume",
                node.id
            ));
            continue;
        }
        if cancel.is_cancelled() {
            overall_cancelled = true;
            journal.nodes.insert(
                node.id.clone(),
                NodeRunRecord {
                    node_id: node.id.clone(),
                    status: RunStatus::Cancelled,
                    attempts: 0,
                    duration_ms: 0,
                    output: String::new(),
                    error: Some("workflow cancelled".into()),
                },
            );
            continue;
        }
        if Instant::now() > deadline {
            overall_timed_out = true;
            journal.nodes.insert(
                node.id.clone(),
                NodeRunRecord {
                    node_id: node.id.clone(),
                    status: RunStatus::TimedOut,
                    attempts: 0,
                    duration_ms: 0,
                    output: String::new(),
                    error: Some("workflow timeout exceeded".into()),
                },
            );
            continue;
        }

        if !should_run_node(node, &journal) {
            journal.nodes.insert(
                node.id.clone(),
                NodeRunRecord {
                    node_id: node.id.clone(),
                    status: RunStatus::Skipped,
                    attempts: 0,
                    duration_ms: 0,
                    output: "skipped by condition".into(),
                    error: None,
                },
            );
            continue;
        }

        let retry = node.retry.as_ref().unwrap_or(&workflow.retry_policy);
        let max_attempts = retry.max_retries.saturating_add(1);
        let started = Instant::now();
        let mut attempts = 0u8;
        let mut last_err: Option<AutomationError> = None;
        let mut succeeded_output: Option<String> = None;

        while attempts < max_attempts {
            attempts = attempts.saturating_add(1);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last_err = Some(AutomationError::Timeout("workflow timeout exceeded".into()));
                break;
            }
            let step_res = tokio::time::timeout(
                remaining,
                exec_node_action(
                    node,
                    &mut journal,
                    grant,
                    &excluded_dirs,
                    cancel,
                    remaining,
                    emit_desktop_notifications,
                ),
            )
            .await;

            match step_res {
                Ok(Ok(out)) => {
                    succeeded_output = Some(out);
                    last_err = None;
                    break;
                }
                Ok(Err(err)) => {
                    let retryable = !matches!(
                        err,
                        AutomationError::PermissionDenied(_)
                            | AutomationError::Cancelled(_)
                            | AutomationError::Sandbox(_)
                    );
                    last_err = Some(err);
                    if !retryable || attempts >= max_attempts {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(retry.backoff_ms)).await;
                }
                Err(_) => {
                    last_err = Some(AutomationError::Timeout(format!(
                        "node '{}' timed out",
                        node.id
                    )));
                    break;
                }
            }
        }

        let elapsed_ms = started.elapsed().as_millis() as u64;
        match (succeeded_output, last_err) {
            (Some(out), None) => {
                let redacted = redact_text(&out);
                journal.push_log(&format!(
                    "[{}] succeeded ({elapsed_ms} ms): {redacted}",
                    node.id
                ));
                journal.nodes.insert(
                    node.id.clone(),
                    NodeRunRecord {
                        node_id: node.id.clone(),
                        status: RunStatus::Succeeded,
                        attempts,
                        duration_ms: elapsed_ms,
                        output: redacted,
                        error: None,
                    },
                );
            }
            (_, Some(err)) => {
                let status = match err {
                    AutomationError::Cancelled(_) => {
                        overall_cancelled = true;
                        RunStatus::Cancelled
                    }
                    AutomationError::Timeout(_) => {
                        overall_timed_out = true;
                        RunStatus::TimedOut
                    }
                    AutomationError::PermissionDenied(_) => {
                        overall_failed = true;
                        RunStatus::Blocked
                    }
                    _ => {
                        overall_failed = true;
                        RunStatus::Failed
                    }
                };
                let msg = redact_text(&err.to_string());
                journal.push_log(&format!("[{}] {status:?}: {msg}", node.id));
                journal.nodes.insert(
                    node.id.clone(),
                    NodeRunRecord {
                        node_id: node.id.clone(),
                        status,
                        attempts,
                        duration_ms: elapsed_ms,
                        output: String::new(),
                        error: Some(msg),
                    },
                );
            }
            (None, None) => {
                overall_failed = true;
            }
        }
    }

    journal.status = if overall_cancelled {
        RunStatus::Cancelled
    } else if overall_timed_out {
        RunStatus::TimedOut
    } else if overall_failed {
        RunStatus::Failed
    } else {
        RunStatus::Succeeded
    };
    journal.finished_at = Some(Utc::now());
    Ok(journal)
}

fn should_run_node(node: &ActionNode, journal: &ExecutionJournal) -> bool {
    let dep_statuses: Vec<RunStatus> = node
        .depends_on
        .iter()
        .filter_map(|id| journal.nodes.get(id).map(|r| r.status))
        .collect();
    match &node.when {
        RunWhen::Always => true,
        RunWhen::OnSuccess => dep_statuses
            .iter()
            .all(|s| matches!(s, RunStatus::Succeeded | RunStatus::Skipped)),
        RunWhen::OnFailure => dep_statuses.iter().any(|s| {
            matches!(
                s,
                RunStatus::Failed | RunStatus::TimedOut | RunStatus::Blocked
            )
        }),
        RunWhen::VarEquals { key, equals } => {
            dep_statuses
                .iter()
                .all(|s| matches!(s, RunStatus::Succeeded | RunStatus::Skipped))
                && journal.variables.get(key).is_some_and(|v| v == equals)
        }
    }
}

async fn exec_node_action(
    node: &ActionNode,
    journal: &mut ExecutionJournal,
    grant: &PermissionGrant,
    excluded_dirs: &[String],
    cancel: &CancellationToken,
    remaining: Duration,
    emit_desktop_notifications: bool,
) -> Result<String> {
    match &node.action {
        ActionKind::Log { message } => {
            let rendered = render_template(message, &journal.variables)?;
            Ok(rendered)
        }
        ActionKind::SetVar { key, value } => {
            let rendered = render_template(value, &journal.variables)?;
            journal.variables.insert(key.clone(), rendered.clone());
            Ok(format!("{key} set ({} bytes)", rendered.len()))
        }
        ActionKind::Condition {
            var,
            op,
            value,
            output_var,
        } => {
            let actual = journal.variables.get(var).map(String::as_str).unwrap_or("");
            let expected = render_template(value, &journal.variables)?;
            let matched = match op {
                ConditionOp::Eq => actual == expected,
                ConditionOp::Ne => actual != expected,
                ConditionOp::Contains => actual.contains(&expected),
                ConditionOp::NonEmpty => !actual.trim().is_empty(),
                ConditionOp::Regex => RegexBuilder::new(&expected)
                    .size_limit(64 * 1024)
                    .build()
                    .map_err(|err| AutomationError::Validation(format!("invalid regex: {err}")))?
                    .is_match(actual),
            };
            let result = if matched { "true" } else { "false" };
            journal
                .variables
                .insert(output_var.clone(), result.to_string());
            Ok(format!("{output_var}={result}"))
        }
        ActionKind::Notify { title, body } => {
            let t = redact_text(&render_template(title, &journal.variables)?);
            let b = redact_text(&render_template(body, &journal.variables)?);
            if emit_desktop_notifications {
                let t_send = t.clone();
                let b_send = b.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    send_desktop_notification(&t_send, &b_send)
                })
                .await;
            }
            journal.notifications.push(LocalNotification {
                title: t.clone(),
                body: b,
                at: Utc::now(),
            });
            Ok(format!("notified: {t}"))
        }
        ActionKind::CreateTodo {
            title,
            priority,
            due_at,
            tags,
        } => {
            let rendered_title = render_template(title, &journal.variables)?;
            let rendered_due = match due_at {
                Some(raw) => Some(render_template(raw, &journal.variables)?),
                None => None,
            };
            let item = TodoItem::new(
                rendered_title,
                String::new(),
                *priority,
                tags.clone(),
                rendered_due,
                None,
                None,
            )?;
            let id = item.id.clone();
            journal.created_todos.push(item);
            Ok(format!("created local todo {id}"))
        }
        ActionKind::LuaScript {
            code,
            requested_caps,
        } => {
            #[cfg(feature = "lua")]
            {
                let limits = SandboxLimits {
                    timeout: remaining.min(Duration::from_secs(5)),
                    ..SandboxLimits::default()
                };
                let granted: Vec<Capability> = requested_caps
                    .iter()
                    .copied()
                    .filter(|c| grant.allows(*c))
                    .collect();
                let out = eval_sandbox(code, &journal.variables, &granted, &limits, cancel)?;
                for line in out.logs {
                    journal.push_log(&format!("[{}:lua] {line}", node.id));
                }
                journal.variables = out.variables;
                Ok(out.return_value)
            }
            #[cfg(not(feature = "lua"))]
            {
                let _ = (code, requested_caps, remaining, cancel, grant);
                Err(AutomationError::Validation(
                    "optional 'lua' feature is disabled in this build".into(),
                ))
            }
        }
        ActionKind::FileWrite {
            path,
            content,
            append,
        } => {
            let rendered_path = render_template(path, &journal.variables)?;
            let target = Path::new(&rendered_path);
            let Some(resolved) = grant.resolve_authorized_write_path(target, excluded_dirs) else {
                return Err(AutomationError::PermissionDenied(format!(
                    "file write denied for path '{rendered_path}'"
                )));
            };
            let rendered_content = render_template(content, &journal.variables)?;
            let max_write: usize = 16 * 1024 * 1024;
            let final_bytes = if *append && resolved.exists() {
                use std::io::Read as _;
                use std::os::unix::fs::OpenOptionsExt as _;
                let nofollow = rustix::fs::OFlags::NOFOLLOW.bits() as i32;
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(nofollow)
                    .open(&resolved)?;
                let mut existing = Vec::new();
                file.take(max_write as u64 + 1).read_to_end(&mut existing)?;
                if existing.len().saturating_add(rendered_content.len()) > max_write {
                    return Err(AutomationError::Validation(
                        "file write exceeds 16 MiB cap".into(),
                    ));
                }
                existing.extend_from_slice(rendered_content.as_bytes());
                existing
            } else {
                if rendered_content.len() > max_write {
                    return Err(AutomationError::Validation(
                        "file write exceeds 16 MiB cap".into(),
                    ));
                }
                rendered_content.into_bytes()
            };
            write_atomic_private_file(&resolved, &final_bytes)?;
            Ok(format!(
                "wrote {} bytes to {}",
                final_bytes.len(),
                resolved.display()
            ))
        }
        ActionKind::CommandExec { program, args } => {
            if !grant.is_command_allowed(program) {
                return Err(AutomationError::PermissionDenied(format!(
                    "command execution denied for '{program}'"
                )));
            }
            let mut rendered_args = Vec::with_capacity(args.len());
            for arg in args {
                rendered_args.push(render_template(arg, &journal.variables)?);
            }
            let mut child = Command::new(program)
                .args(&rendered_args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;

            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();
            let read_stdout = drain_pipe_capped(stdout_pipe, MAX_CMD_OUTPUT_BYTES);
            let read_stderr = drain_pipe_capped(stderr_pipe, MAX_CMD_OUTPUT_BYTES);

            let mut cancel_tok = cancel.clone();
            let (wait_res, stdout_buf, stderr_buf) = tokio::select! {
                res = async {
                    let (out_b, err_b, status) = tokio::join!(read_stdout, read_stderr, child.wait());
                    status.map(|s| (s, out_b, err_b))
                } => {
                    let (s, o, e) = res.map_err(AutomationError::Io)?;
                    (s, o, e)
                }
                _ = cancel_tok.cancelled() => {
                    let _ = child.kill().await;
                    return Err(AutomationError::Cancelled(format!("command '{program}' cancelled")));
                }
                _ = tokio::time::sleep(remaining) => {
                    let _ = child.kill().await;
                    return Err(AutomationError::Timeout(format!("command '{program}' timed out")));
                }
            };
            let stdout_text = String::from_utf8_lossy(&stdout_buf);
            let stderr_text = String::from_utf8_lossy(&stderr_buf);
            if !wait_res.success() {
                return Err(AutomationError::Validation(format!(
                    "command '{program}' exited with {:?}: {}",
                    wait_res.code(),
                    stderr_text.trim()
                )));
            }
            Ok(stdout_text.trim().to_string())
        }
        ActionKind::HttpRequest { method, url, .. } => {
            let host = extract_url_host(url)
                .ok_or_else(|| AutomationError::Validation(format!("invalid URL '{url}'")))?;
            if !grant.is_host_allowed(&host) {
                return Err(AutomationError::PermissionDenied(format!(
                    "network access denied for host '{host}'"
                )));
            }
            Err(AutomationError::PermissionDenied(format!(
                "outbound {method} to '{host}' blocked: P7 offline runner does not emit raw network requests without an authorized transport adapter"
            )))
        }
    }
}

/// Renders `{{key}}` placeholders using `vars` with bounded output length.
pub fn render_template(input: &str, vars: &BTreeMap<String, String>) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let key = after_open[..end].trim();
        if let Some(val) = vars.get(key) {
            out.push_str(val);
        } else {
            out.push_str("{{");
            out.push_str(key);
            out.push_str("}}");
        }
        if out.len() > MAX_RENDERED_LEN {
            return Err(AutomationError::Validation(
                "rendered template exceeds size limit".into(),
            ));
        }
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);
    if out.len() > MAX_RENDERED_LEN {
        return Err(AutomationError::Validation(
            "rendered template exceeds size limit".into(),
        ));
    }
    Ok(out)
}

async fn drain_pipe_capped<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    cap: usize,
) -> Vec<u8> {
    let mut kept = Vec::new();
    let Some(mut reader) = pipe else {
        return kept;
    };
    let mut scratch = [0u8; 8192];
    while let Ok(n) = reader.read(&mut scratch).await {
        if n == 0 {
            break;
        }
        if kept.len() < cap {
            let take = (cap - kept.len()).min(n);
            kept.extend_from_slice(&scratch[..take]);
        }
    }
    kept
}

fn validate_id(id: &str, label: &str) -> Result<()> {
    let valid = !id.is_empty()
        && id != "."
        && id != ".."
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(AutomationError::Validation(format!(
            "invalid {label} '{id}' (use 1..=64 ASCII alphanumeric, '-', '_', '.')"
        )));
    }
    Ok(())
}

fn extract_url_host(url: &str) -> Option<String> {
    let (_, after_scheme) = url.split_once("://")?;
    let authority = after_scheme.split(['/', '?', '#', '\\']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(ipv6) = host_port.strip_prefix('[') {
        ipv6.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_notification_payload_redacts_and_truncates() {
        let long_title = format!("Alert\nwith\rlinebreaks\0 {}", "界".repeat(140));
        let long_body = format!(
            "token=ghp_abcdefghijklmnopqrstuvwxyz123456\0 password=supersecret {}",
            "a".repeat(450)
        );
        let (title, body) = format_notification_payload(&long_title, &long_body);
        assert!(!title.contains('\n'));
        assert!(!title.contains('\r'));
        assert!(!title.contains('\0'));
        assert!(!body.contains('\0'));
        assert!(!body.contains("ghp_abcdefghijklmnopqrstuvwxyz123456"));
        assert!(!body.contains("supersecret"));
        assert!(body.contains("[REDACTED]"));
        assert_eq!(title.chars().count(), MAX_NOTIFICATION_TITLE_CHARS);
        assert_eq!(body.chars().count(), MAX_NOTIFICATION_BODY_CHARS);
        assert!(title.ends_with('…'));
        assert!(body.ends_with('…'));

        let (short_t, short_b) = format_notification_payload("Done", "All tasks succeeded");
        assert_eq!(short_t, "Done");
        assert_eq!(short_b, "All tasks succeeded");
    }
}
