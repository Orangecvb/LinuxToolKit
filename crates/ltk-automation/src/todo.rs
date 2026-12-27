//! Todos, timezone-preserving reminders, recurrence, search, import/export, and offline AI planning.

use crate::error::{AutomationError, Result};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, FixedOffset, Months, NaiveDate, Utc};
use ltk_core::{random_hex_id, write_atomic_private, write_atomic_private_file};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Todo database schema version.
pub const TODO_SCHEMA_VERSION: u32 = 1;
/// Maximum allowed import file size (16 MiB).
pub const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum todo items kept in a single store.
pub const MAX_TODOS: usize = 10_000;

/// Task lifecycle state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TodoStatus {
    /// Active open task.
    #[default]
    Open,
    /// Work in progress.
    InProgress,
    /// Completed task.
    Done,
    /// Cancelled task.
    Cancelled,
}

/// Priority level for todos.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    /// Low priority.
    Low,
    /// Normal priority.
    #[default]
    Medium,
    /// High priority.
    High,
    /// Urgent priority.
    Urgent,
}

/// Recurrence rule preserving the task's original timezone offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecurrenceRule {
    /// Repeat every `interval` days (`>= 1`).
    Daily {
        /// Days between occurrences.
        interval: u32,
    },
    /// Repeat every `interval` weeks (`>= 1`).
    Weekly {
        /// Weeks between occurrences.
        interval: u32,
    },
    /// Repeat every `interval` months (`>= 1`), clamping end-of-month safely.
    Monthly {
        /// Months between occurrences.
        interval: u32,
        /// Optional preferred day-of-month (`1..=31`).
        #[serde(default)]
        day: Option<u32>,
    },
    /// Repeat every `interval` years (`>= 1`).
    Yearly {
        /// Years between occurrences.
        interval: u32,
    },
}

impl RecurrenceRule {
    /// Validates interval bounds.
    pub fn validate(&self) -> Result<()> {
        let interval = match self {
            Self::Daily { interval }
            | Self::Weekly { interval }
            | Self::Monthly { interval, .. }
            | Self::Yearly { interval } => *interval,
        };
        if interval == 0 || interval > 365 {
            return Err(AutomationError::Validation(
                "recurrence interval must be 1..=365".into(),
            ));
        }
        if let Self::Monthly { day: Some(d), .. } = self {
            if !(1..=31).contains(d) {
                return Err(AutomationError::Validation(
                    "monthly recurrence day must be 1..=31".into(),
                ));
            }
        }
        Ok(())
    }

    /// Computes the next occurrence preserving the original [`FixedOffset`].
    pub fn next_occurrence(&self, current: DateTime<FixedOffset>) -> Result<DateTime<FixedOffset>> {
        self.validate()?;
        let offset = *current.offset();
        match *self {
            Self::Daily { interval } => Ok(current + ChronoDuration::days(i64::from(interval))),
            Self::Weekly { interval } => Ok(current + ChronoDuration::weeks(i64::from(interval))),
            Self::Monthly { interval, day } => {
                let naive = current.naive_local();
                let next_date = naive
                    .date()
                    .checked_add_months(Months::new(interval))
                    .ok_or_else(|| AutomationError::Validation("date overflow".into()))?;
                let clamped = if let Some(pref_day) = day {
                    let max_d = days_in_month(next_date.year(), next_date.month());
                    next_date.with_day(pref_day.min(max_d)).unwrap_or(next_date)
                } else {
                    next_date
                };
                let next_naive = clamped.and_time(naive.time());
                next_naive
                    .and_local_timezone(offset)
                    .single()
                    .ok_or_else(|| AutomationError::Validation("invalid timezone offset".into()))
            }
            Self::Yearly { interval } => {
                let naive = current.naive_local();
                let next_date = naive
                    .date()
                    .checked_add_months(Months::new(interval.saturating_mul(12)))
                    .ok_or_else(|| AutomationError::Validation("date overflow".into()))?;
                let next_naive = next_date.and_time(naive.time());
                next_naive
                    .and_local_timezone(offset)
                    .single()
                    .ok_or_else(|| AutomationError::Validation("invalid timezone offset".into()))
            }
        }
    }
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let next = if month == 12 {
        NaiveDate::from_ymd_opt(year + 1, 1, 1)
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)
    };
    next.and_then(|d| d.pred_opt())
        .map(|d| d.day())
        .unwrap_or(28)
}

/// Single persisted todo item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoItem {
    /// Stable unique identifier.
    pub id: String,
    /// Task title.
    pub title: String,
    /// Optional detailed notes.
    #[serde(default)]
    pub notes: String,
    /// Current lifecycle state.
    #[serde(default)]
    pub status: TodoStatus,
    /// Priority level.
    #[serde(default)]
    pub priority: Priority,
    /// User tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Explicit RFC 3339 due timestamp preserving timezone offset.
    #[serde(default)]
    pub due_at: Option<String>,
    /// Explicit RFC 3339 reminder timestamp preserving timezone offset.
    #[serde(default)]
    pub remind_at: Option<String>,
    /// Optional recurrence rule.
    #[serde(default)]
    pub recurrence: Option<RecurrenceRule>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
    /// Last completion timestamp (UTC).
    #[serde(default)]
    pub completed_at: Option<DateTime<Utc>>,
    /// Whether the current reminder occurrence has been acknowledged.
    #[serde(default)]
    pub reminder_acked: bool,
    /// Monotonic update revision used for conflict resolution.
    #[serde(default = "default_revision")]
    pub revision: u64,
    /// Optional linked workflow ID (never executed automatically).
    #[serde(default)]
    pub linked_workflow_id: Option<String>,
}

fn default_revision() -> u64 {
    1
}

impl TodoItem {
    /// Constructs a validated todo item with explicit timezone checks.
    pub fn new(
        title: String,
        notes: String,
        priority: Priority,
        tags: Vec<String>,
        due_at: Option<String>,
        remind_at: Option<String>,
        recurrence: Option<RecurrenceRule>,
    ) -> Result<Self> {
        let title = title.trim().to_string();
        if title.is_empty() || title.len() > 256 {
            return Err(AutomationError::Validation(
                "todo title must be 1..=256 bytes".into(),
            ));
        }
        if let Some(ref d) = due_at {
            DateTime::parse_from_rfc3339(d)
                .map_err(|err| AutomationError::Validation(format!("invalid due_at: {err}")))?;
        }
        if let Some(ref r) = remind_at {
            DateTime::parse_from_rfc3339(r)
                .map_err(|err| AutomationError::Validation(format!("invalid remind_at: {err}")))?;
        }
        if let Some(ref rule) = recurrence {
            rule.validate()?;
        }
        let now = Utc::now();
        let id = random_hex_id().unwrap_or_else(|_| format!("todo-{}", now.timestamp_millis()));
        Ok(Self {
            id,
            title,
            notes,
            status: TodoStatus::Open,
            priority,
            tags,
            due_at,
            remind_at,
            recurrence,
            created_at: now,
            updated_at: now,
            completed_at: None,
            reminder_acked: false,
            revision: 1,
            linked_workflow_id: None,
        })
    }

    /// Parses `remind_at` (or falls back to `due_at`) as a timezone-aware instant.
    pub fn reminder_instant(&self) -> Option<DateTime<FixedOffset>> {
        self.remind_at
            .as_deref()
            .or(self.due_at.as_deref())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
    }
}

/// Filter parameters for searching todos.
#[derive(Debug, Clone, Default)]
pub struct TodoQuery {
    /// Case-insensitive substring match against title/notes.
    pub text: Option<String>,
    /// Optional bounded regex against title/notes.
    pub regex: Option<String>,
    /// Filter by exact tag.
    pub tag: Option<String>,
    /// Filter by status.
    pub status: Option<TodoStatus>,
    /// Filter by minimum priority.
    pub min_priority: Option<Priority>,
    /// Only return items due on or before this instant.
    pub due_before: Option<DateTime<Utc>>,
}

/// Conflict resolution strategy when importing todos.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// Keep existing item and skip incoming duplicate.
    #[default]
    Skip,
    /// Replace existing item with incoming item.
    Overwrite,
    /// Keep both by assigning a fresh ID to the incoming item.
    KeepBoth,
    /// Keep whichever item has a newer `updated_at` (or higher `revision` on tie).
    KeepNewer,
    /// Abort import on the first ID conflict without modifying store.
    Fail,
}

/// Summary returned after importing todos.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Newly added items.
    pub added: usize,
    /// Existing items replaced.
    pub updated: usize,
    /// Conflicting items skipped.
    pub skipped: usize,
    /// Conflicting items duplicated with new IDs.
    pub duplicated: usize,
    /// Total ID conflicts encountered.
    pub conflicts: usize,
}

/// Versioned JSON envelope used for storage and export/import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TodoDocument {
    /// Schema version (`1`).
    pub schema_version: u32,
    /// Export/save timestamp (UTC).
    pub saved_at: DateTime<Utc>,
    /// Stored todos.
    pub items: Vec<TodoItem>,
}

/// Persistent atomic todo store.
#[derive(Debug, Clone)]
pub struct TodoStore {
    items: BTreeMap<String, TodoItem>,
}

impl Default for TodoStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TodoStore {
    /// Creates an empty in-memory todo store.
    pub fn new() -> Self {
        Self {
            items: BTreeMap::new(),
        }
    }

    /// Loads todos from disk; returns empty store if the file does not exist.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let bytes = std::fs::read(path)?;
        if bytes.len() > MAX_IMPORT_BYTES {
            return Err(AutomationError::Validation(
                "todo store exceeds 16 MiB limit".into(),
            ));
        }
        let doc: TodoDocument = serde_json::from_slice(&bytes)
            .map_err(|err| AutomationError::Serialization(err.to_string()))?;
        if doc.schema_version != TODO_SCHEMA_VERSION {
            return Err(AutomationError::Validation(format!(
                "unsupported todo schema_version {}",
                doc.schema_version
            )));
        }
        let mut items = BTreeMap::new();
        for item in doc.items {
            items.insert(item.id.clone(), item);
        }
        Ok(Self { items })
    }

    /// Atomically persists the store with mode `0o600`.
    pub fn save(&self, path: &Path) -> Result<()> {
        let doc = TodoDocument {
            schema_version: TODO_SCHEMA_VERSION,
            saved_at: Utc::now(),
            items: self.items.values().cloned().collect(),
        };
        let encoded = serde_json::to_vec_pretty(&doc)
            .map_err(|err| AutomationError::Serialization(err.to_string()))?;
        write_atomic_private(path, &encoded)?;
        Ok(())
    }

    /// Inserts a new item (rejecting duplicate IDs or exceeding `MAX_TODOS`).
    pub fn add(&mut self, item: TodoItem) -> Result<TodoItem> {
        if self.items.len() >= MAX_TODOS {
            return Err(AutomationError::Validation("todo limit exceeded".into()));
        }
        if self.items.contains_key(&item.id) {
            return Err(AutomationError::Conflict(format!(
                "todo '{}' already exists",
                item.id
            )));
        }
        self.items.insert(item.id.clone(), item.clone());
        Ok(item)
    }

    /// Returns a reference to a todo by ID.
    pub fn get(&self, id: &str) -> Option<&TodoItem> {
        self.items.get(id)
    }

    /// Lists all todos sorted deterministically by `(status, due_at, id)`.
    pub fn list(&self) -> Vec<&TodoItem> {
        let mut list: Vec<&TodoItem> = self.items.values().collect();
        list.sort_by(|a, b| a.due_at.cmp(&b.due_at).then_with(|| a.id.cmp(&b.id)));
        list
    }

    /// Removes a todo by ID.
    pub fn delete(&mut self, id: &str) -> Result<TodoItem> {
        self.items
            .remove(id)
            .ok_or_else(|| AutomationError::NotFound(format!("todo '{id}' not found")))
    }

    /// Marks a todo complete; if recurring, advances `due_at`/`remind_at` to the next
    /// occurrence (preserving timezone offset and reminder delta) and keeps it `Open`.
    pub fn complete(&mut self, id: &str) -> Result<TodoItem> {
        let item = self
            .items
            .get_mut(id)
            .ok_or_else(|| AutomationError::NotFound(format!("todo '{id}' not found")))?;
        let now = Utc::now();
        item.completed_at = Some(now);
        item.updated_at = now;
        item.revision = item.revision.saturating_add(1);

        if let Some(rule) = item.recurrence.clone() {
            let old_due = item
                .due_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok());
            let old_remind = item
                .remind_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok());
            if let Some(due) = old_due {
                let next_due = rule.next_occurrence(due)?;
                let delta = old_remind.map(|r| due - r);
                item.due_at = Some(next_due.to_rfc3339());
                if let Some(d) = delta {
                    item.remind_at = Some((next_due - d).to_rfc3339());
                }
            } else if let Some(rem) = old_remind {
                let next_rem = rule.next_occurrence(rem)?;
                item.remind_at = Some(next_rem.to_rfc3339());
            }
            item.status = TodoStatus::Open;
            item.reminder_acked = false;
        } else {
            item.status = TodoStatus::Done;
            item.reminder_acked = true;
        }
        Ok(item.clone())
    }

    /// Returns unacknowledged open/in-progress todos whose reminder/due instant is `<= now`.
    pub fn due_reminders(&self, now: DateTime<Utc>) -> Vec<&TodoItem> {
        let mut due: Vec<(&TodoItem, DateTime<Utc>)> = self
            .items
            .values()
            .filter(|i| {
                !i.reminder_acked && matches!(i.status, TodoStatus::Open | TodoStatus::InProgress)
            })
            .filter_map(|i| {
                let inst = i.reminder_instant()?.with_timezone(&Utc);
                (inst <= now).then_some((i, inst))
            })
            .collect();
        due.sort_by_key(|(_, t)| *t);
        due.into_iter().map(|(i, _)| i).collect()
    }

    /// Searches todos using substring, bounded regex, tag, status, priority, and due filters.
    pub fn search(&self, query: &TodoQuery) -> Result<Vec<&TodoItem>> {
        let needle = query.text.as_deref().map(str::to_lowercase);
        let regex = match &query.regex {
            Some(pat) => Some(
                RegexBuilder::new(pat)
                    .size_limit(64 * 1024)
                    .build()
                    .map_err(|err| AutomationError::Validation(format!("invalid regex: {err}")))?,
            ),
            None => None,
        };
        let mut matches = Vec::new();
        for item in self.list() {
            if let Some(status) = query.status {
                if item.status != status {
                    continue;
                }
            }
            if let Some(min_p) = query.min_priority {
                if item.priority < min_p {
                    continue;
                }
            }
            if let Some(ref tag) = query.tag {
                if !item.tags.iter().any(|t| t == tag) {
                    continue;
                }
            }
            if let Some(due_before) = query.due_before {
                let Some(inst) = item.reminder_instant() else {
                    continue;
                };
                if inst.with_timezone(&Utc) > due_before {
                    continue;
                }
            }
            if let Some(ref n) = needle {
                let hay_t = item.title.to_lowercase();
                let hay_n = item.notes.to_lowercase();
                if !hay_t.contains(n) && !hay_n.contains(n) {
                    continue;
                }
            }
            if let Some(ref re) = regex {
                if !re.is_match(&item.title) && !re.is_match(&item.notes) {
                    continue;
                }
            }
            matches.push(item);
        }
        Ok(matches)
    }

    /// Exports all todos to a JSON file atomically (refuses overwrite unless `force`).
    pub fn export_json(&self, path: &Path, force: bool) -> Result<usize> {
        if path.exists() && !force {
            return Err(AutomationError::Conflict(format!(
                "export destination '{}' already exists (pass force=true to overwrite)",
                path.display()
            )));
        }
        let doc = TodoDocument {
            schema_version: TODO_SCHEMA_VERSION,
            saved_at: Utc::now(),
            items: self.items.values().cloned().collect(),
        };
        let encoded = serde_json::to_vec_pretty(&doc)
            .map_err(|err| AutomationError::Serialization(err.to_string()))?;
        write_atomic_private_file(path, &encoded)?;
        Ok(doc.items.len())
    }

    /// Imports todos from a bounded JSON file with explicit conflict handling.
    pub fn import_json(&mut self, path: &Path, policy: ConflictPolicy) -> Result<ImportReport> {
        let bytes = std::fs::read(path)?;
        if bytes.len() > MAX_IMPORT_BYTES {
            return Err(AutomationError::Validation(
                "import file exceeds 16 MiB limit".into(),
            ));
        }
        let doc: TodoDocument = serde_json::from_slice(&bytes)
            .map_err(|err| AutomationError::Serialization(err.to_string()))?;
        if doc.schema_version != TODO_SCHEMA_VERSION {
            return Err(AutomationError::Validation(format!(
                "unsupported import schema_version {}",
                doc.schema_version
            )));
        }
        // Pre-validate every item and projected capacity BEFORE mutating `self.items`.
        let mut seen_ids = std::collections::BTreeSet::new();
        let mut projected_count = self.items.len();
        for incoming in &doc.items {
            let trimmed_title = incoming.title.trim();
            if incoming.id.is_empty()
                || incoming.id.len() > 128
                || trimmed_title.is_empty()
                || trimmed_title.len() > 256
            {
                return Err(AutomationError::Validation(
                    "imported todo id or title violates length bounds".into(),
                ));
            }
            if let Some(d) = incoming.due_at.as_deref() {
                DateTime::parse_from_rfc3339(d).map_err(|err| {
                    AutomationError::Validation(format!("invalid imported due_at: {err}"))
                })?;
            }
            if let Some(r) = incoming.remind_at.as_deref() {
                DateTime::parse_from_rfc3339(r).map_err(|err| {
                    AutomationError::Validation(format!("invalid imported remind_at: {err}"))
                })?;
            }
            if let Some(rule) = &incoming.recurrence {
                rule.validate()?;
            }
            let intra_dup = !seen_ids.insert(incoming.id.as_str());
            let store_dup = self.items.contains_key(&incoming.id);
            let is_conflict = intra_dup || store_dup;
            if is_conflict && matches!(policy, ConflictPolicy::Fail) {
                return Err(AutomationError::Conflict(format!(
                    "import conflict on todo id '{}'",
                    incoming.id
                )));
            }
            match (is_conflict, policy) {
                (false, _) | (true, ConflictPolicy::KeepBoth) => {
                    projected_count = projected_count.saturating_add(1);
                }
                _ => {}
            }
        }
        if projected_count > MAX_TODOS {
            return Err(AutomationError::Validation(format!(
                "import would exceed MAX_TODOS ({projected_count} > {MAX_TODOS})"
            )));
        }

        let mut staged = self.items.clone();
        let mut report = ImportReport::default();
        for mut incoming in doc.items {
            if let Some(existing) = staged.get(&incoming.id) {
                report.conflicts += 1;
                match policy {
                    ConflictPolicy::Skip => report.skipped += 1,
                    ConflictPolicy::Overwrite => {
                        staged.insert(incoming.id.clone(), incoming);
                        report.updated += 1;
                    }
                    ConflictPolicy::KeepBoth => {
                        let base = incoming.id.chars().take(110).collect::<String>();
                        let mut new_id = String::new();
                        for _ in 0..8 {
                            let suffix = random_hex_id()
                                .unwrap_or_else(|_| Utc::now().timestamp_millis().to_string());
                            let candidate = format!("{base}-{}", &suffix[..8.min(suffix.len())]);
                            if !staged.contains_key(&candidate) {
                                new_id = candidate;
                                break;
                            }
                        }
                        if new_id.is_empty() {
                            return Err(AutomationError::Conflict(
                                "failed to allocate unique id for keep_both".into(),
                            ));
                        }
                        incoming.id = new_id;
                        staged.insert(incoming.id.clone(), incoming);
                        report.duplicated += 1;
                    }
                    ConflictPolicy::KeepNewer => {
                        if incoming.updated_at > existing.updated_at
                            || (incoming.updated_at == existing.updated_at
                                && incoming.revision > existing.revision)
                        {
                            staged.insert(incoming.id.clone(), incoming);
                            report.updated += 1;
                        } else {
                            report.skipped += 1;
                        }
                    }
                    ConflictPolicy::Fail => {
                        return Err(AutomationError::Conflict(format!(
                            "import conflict on todo id '{}'",
                            incoming.id
                        )));
                    }
                }
            } else {
                staged.insert(incoming.id.clone(), incoming);
                report.added += 1;
            }
        }
        self.items = staged;
        Ok(report)
    }
}

/// Draft todo item proposed by offline or opt-in AI planning.
///
/// Drafts are never persisted, sent, or executed automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoDraft {
    /// Proposed task title.
    pub title: String,
    /// Suggested priority.
    pub priority: Priority,
    /// Suggested tags.
    pub tags: Vec<String>,
    /// Suggested RFC 3339 due timestamp (preserving caller timezone offset).
    #[serde(default)]
    pub due_at: Option<String>,
}

/// Non-executing plan proposal returned by planning providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanProposal {
    /// Original goal summary.
    pub goal: String,
    /// Draft tasks for explicit user review before adding.
    pub drafts: Vec<TodoDraft>,
    /// Always `false` for offline planning.
    pub network_used: bool,
    /// Always `false` — planning never sends or executes external actions.
    pub auto_executed: bool,
    /// Human-readable advisory note.
    pub note: String,
}

/// Deterministic, fully offline heuristic task planner.
///
/// Never makes network calls, never persists tasks automatically, and never
/// triggers external commands or workflows.
pub fn plan_todos_offline(
    goal_text: &str,
    start_at: DateTime<FixedOffset>,
) -> Result<PlanProposal> {
    let trimmed = goal_text.trim();
    if trimmed.is_empty() {
        return Err(AutomationError::Validation("goal text is empty".into()));
    }
    let raw_steps: Vec<&str> = trimmed
        .split(['\n', ';', '；'])
        .map(|line| {
            line.trim()
                .trim_start_matches(['-', '*', '•', '·', ' '])
                .trim()
        })
        .filter(|s| !s.is_empty())
        .take(20)
        .collect();

    let mut drafts = Vec::new();
    for (idx, step) in raw_steps.iter().enumerate() {
        let lower = step.to_lowercase();
        let priority = if lower.contains("urgent") || step.contains("紧急") || step.contains("立即")
        {
            Priority::Urgent
        } else if lower.contains("important")
            || step.contains("重要")
            || step.contains("验收")
            || step.contains("发布")
        {
            Priority::High
        } else {
            Priority::Medium
        };
        let mut tags = vec!["planned".to_string()];
        if lower.contains("test") || step.contains("测试") {
            tags.push("qa".to_string());
        }
        if lower.contains("doc") || step.contains("文档") || step.contains("归档") {
            tags.push("docs".to_string());
        }
        let due = start_at + ChronoDuration::days(idx as i64);
        drafts.push(TodoDraft {
            title: (*step).chars().take(120).collect(),
            priority,
            tags,
            due_at: Some(due.to_rfc3339()),
        });
    }

    Ok(PlanProposal {
        goal: trimmed.chars().take(200).collect(),
        drafts,
        network_used: false,
        auto_executed: false,
        note: "Offline draft plan only. Review and add items explicitly; no external action was sent or executed.".into(),
    })
}
