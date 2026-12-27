//! Comprehensive integration & security tests for P7 (`ltk-automation`).
#![allow(clippy::expect_used)]

use chrono::{DateTime, Duration, Utc};
use ltk_automation::{
    eval_sandbox, plan_todos_offline, resume_workflow, run_workflow, scan_blocked_identifiers,
    ActionKind, ActionNode, AutomationError, Capability, ConditionOp, ConflictPolicy, JournalStore,
    PermissionGrant, Priority, RecurrenceRule, RetryPolicy, RiskLevel, RunStatus, RunWhen,
    SandboxLimits, TodoItem, TodoQuery, TodoStatus, TodoStore, TriggerSpec, WorkflowDefinition,
    WorkflowStore, WORKFLOW_SCHEMA_VERSION,
};
use ltk_core::CancellationSource;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ltk-p7-{label}-{}-{}",
        std::process::id(),
        ltk_core::random_hex_id().unwrap_or_else(|_| "0".into())
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn node(id: &str, deps: &[&str], when: RunWhen, action: ActionKind) -> ActionNode {
    ActionNode {
        id: id.into(),
        label: String::new(),
        depends_on: deps.iter().map(|s| (*s).into()).collect(),
        when,
        retry: None,
        action,
    }
}

fn base_wf(id: &str, nodes: Vec<ActionNode>) -> WorkflowDefinition {
    WorkflowDefinition {
        schema_version: WORKFLOW_SCHEMA_VERSION,
        id: id.into(),
        name: "Test Workflow".into(),
        description: String::new(),
        enabled: true,
        triggers: vec![TriggerSpec::Manual],
        variables: BTreeMap::new(),
        timeout_secs: 10,
        retry_policy: RetryPolicy::default(),
        nodes,
    }
}

#[test]
fn dag_validation_rejects_cycles_missing_deps_and_duplicates() {
    let cyclic = base_wf(
        "cyc",
        vec![
            node(
                "a",
                &["b"],
                RunWhen::OnSuccess,
                ActionKind::Log {
                    message: "a".into(),
                },
            ),
            node(
                "b",
                &["a"],
                RunWhen::OnSuccess,
                ActionKind::Log {
                    message: "b".into(),
                },
            ),
        ],
    );
    assert!(matches!(
        cyclic.validate(),
        Err(AutomationError::Validation(_))
    ));

    let missing = base_wf(
        "miss",
        vec![node(
            "a",
            &["nope"],
            RunWhen::OnSuccess,
            ActionKind::Log {
                message: "a".into(),
            },
        )],
    );
    assert!(matches!(
        missing.validate(),
        Err(AutomationError::Validation(_))
    ));

    let dup = base_wf(
        "dup",
        vec![
            node(
                "a",
                &[],
                RunWhen::OnSuccess,
                ActionKind::Log {
                    message: "1".into(),
                },
            ),
            node(
                "a",
                &[],
                RunWhen::OnSuccess,
                ActionKind::Log {
                    message: "2".into(),
                },
            ),
        ],
    );
    assert!(matches!(
        dup.validate(),
        Err(AutomationError::Validation(_))
    ));
}

#[tokio::test]
async fn real_workflow_runs_dag_lua_condition_notify_and_todo() {
    let wf = base_wf(
        "wf-ok",
        vec![
            node(
                "init",
                &[],
                RunWhen::OnSuccess,
                ActionKind::SetVar {
                    key: "name".into(),
                    value: "LinuxToolKit".into(),
                },
            ),
            node(
                "script",
                &["init"],
                RunWhen::OnSuccess,
                ActionKind::LuaScript {
                    code: r#"
                        local n = ctx.get("name")
                        ctx.set("upper", string.upper(n))
                        ctx.log("Bearer sk-secret1234567890abcdef")
                        return "sum=" .. tostring(10 + 32)
                    "#
                    .into(),
                    requested_caps: vec![],
                },
            ),
            node(
                "check",
                &["script"],
                RunWhen::OnSuccess,
                ActionKind::Condition {
                    var: "upper".into(),
                    op: ConditionOp::Contains,
                    value: "TOOLKIT".into(),
                    output_var: "matched".into(),
                },
            ),
            node(
                "notify",
                &["check"],
                RunWhen::VarEquals {
                    key: "matched".into(),
                    equals: "true".into(),
                },
                ActionKind::Notify {
                    title: "Matched {{upper}}".into(),
                    body: "Ready".into(),
                },
            ),
            node(
                "todo",
                &["notify"],
                RunWhen::OnSuccess,
                ActionKind::CreateTodo {
                    title: "Review {{upper}}".into(),
                    priority: Priority::High,
                    due_at: Some("2026-12-28T09:00:00+08:00".into()),
                    tags: vec!["auto".into()],
                },
            ),
        ],
    );

    let preview = wf.preview_permissions(&PermissionGrant::default());
    assert_eq!(preview.risk, RiskLevel::Medium);
    assert!(preview.authorized);

    let (_src, cancel) = CancellationSource::new();
    let journal = run_workflow(&wf, &BTreeMap::new(), &PermissionGrant::default(), &cancel)
        .await
        .expect("workflow should succeed");
    assert_eq!(journal.status, RunStatus::Succeeded);
    assert_eq!(
        journal.variables.get("upper").map(String::as_str),
        Some("LINUXTOOLKIT")
    );
    assert_eq!(
        journal.nodes.get("script").map(|n| n.output.as_str()),
        Some("sum=42")
    );
    assert_eq!(journal.notifications.len(), 1);
    assert_eq!(journal.created_todos.len(), 1);
    assert!(journal
        .logs
        .iter()
        .any(|l| !l.contains("sk-secret1234567890abcdef")));
}

#[tokio::test]
async fn dangerous_actions_require_explicit_auth_and_safe_paths() {
    let dir = temp_dir("perm");
    let out_file = dir.join("ok.txt");
    let wf_write = base_wf(
        "wf-write",
        vec![node(
            "w",
            &[],
            RunWhen::OnSuccess,
            ActionKind::FileWrite {
                path: out_file.to_string_lossy().into(),
                content: "hello".into(),
                append: false,
            },
        )],
    );

    // Preview detects high risk & missing authorization.
    let preview = wf_write.preview_permissions(&PermissionGrant::default());
    assert_eq!(preview.risk, RiskLevel::High);
    assert!(!preview.authorized);
    assert!(preview.missing.contains(&Capability::FileWrite));

    let (_src, cancel) = CancellationSource::new();
    assert!(matches!(
        run_workflow(
            &wf_write,
            &BTreeMap::new(),
            &PermissionGrant::default(),
            &cancel
        )
        .await,
        Err(AutomationError::PermissionDenied(_))
    ));

    // Missing confirm_dangerous still rejected.
    let no_confirm = PermissionGrant {
        allow_file_write: true,
        allowed_write_dirs: vec![dir.clone()],
        confirm_dangerous: false,
        ..PermissionGrant::default()
    };
    assert!(matches!(
        run_workflow(&wf_write, &BTreeMap::new(), &no_confirm, &cancel).await,
        Err(AutomationError::PermissionDenied(_))
    ));

    // Fully authorized write succeeds atomically with mode 0600.
    let ok_grant = PermissionGrant {
        allow_file_write: true,
        allowed_write_dirs: vec![dir.clone()],
        confirm_dangerous: true,
        ..PermissionGrant::default()
    };
    let j = run_workflow(&wf_write, &BTreeMap::new(), &ok_grant, &cancel)
        .await
        .expect("authorized file write");
    assert_eq!(j.status, RunStatus::Succeeded);
    assert_eq!(
        std::fs::read_to_string(&out_file).ok().as_deref(),
        Some("hello")
    );
    assert_eq!(
        std::fs::metadata(&out_file)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Traversal, symlink, & sensitive ~/.ssh blocked.
    assert!(!ok_grant.is_write_path_allowed(
        std::path::Path::new(&format!("{}/../escape.txt", dir.display())),
        &[]
    ));
    let sym_path = dir.join("sym.txt");
    std::os::unix::fs::symlink(&out_file, &sym_path).expect("create symlink");
    assert!(!ok_grant.is_write_path_allowed(&sym_path, &[]));
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/nobody".into());
    let ssh_target = std::path::PathBuf::from(format!("{home}/.ssh/authorized_keys"));
    assert!(!ok_grant.is_write_path_allowed(&ssh_target, &["~/.ssh".into()]));

    // Regression: CommandExec drains >128 KiB stdout concurrently without pipe deadlock.
    let wf_big = base_wf(
        "wf-big-cmd",
        vec![node(
            "big",
            &[],
            RunWhen::OnSuccess,
            ActionKind::CommandExec {
                program: "python3".into(),
                args: vec!["-c".into(), "print('x'*140000)".into()],
            },
        )],
    );
    let big_grant = PermissionGrant {
        allow_exec: true,
        allowed_commands: vec!["python3".into()],
        confirm_dangerous: true,
        ..PermissionGrant::default()
    };
    let jbig = run_workflow(&wf_big, &BTreeMap::new(), &big_grant, &cancel)
        .await
        .expect("large stdout should not deadlock");
    assert_eq!(jbig.status, RunStatus::Succeeded);
    assert!(jbig.nodes.get("big").map(|n| n.output.len()).unwrap_or(0) >= 60_000);

    // Allowlisted command exec without shell succeeds; non-allowlisted fails.
    let wf_exec = base_wf(
        "wf-exec",
        vec![node(
            "e",
            &[],
            RunWhen::OnSuccess,
            ActionKind::CommandExec {
                program: "printf".into(),
                args: vec!["%s".into(), "ok-arg".into()],
            },
        )],
    );
    let exec_grant = PermissionGrant {
        allow_exec: true,
        allowed_commands: vec!["printf".into()],
        confirm_dangerous: true,
        ..PermissionGrant::default()
    };
    let je = run_workflow(&wf_exec, &BTreeMap::new(), &exec_grant, &cancel)
        .await
        .expect("authorized exec");
    assert_eq!(je.nodes.get("e").map(|n| n.output.as_str()), Some("ok-arg"));

    let bad_exec_grant = PermissionGrant {
        allow_exec: true,
        allowed_commands: vec!["echo".into()],
        confirm_dangerous: true,
        ..PermissionGrant::default()
    };
    let jb = run_workflow(&wf_exec, &BTreeMap::new(), &bad_exec_grant, &cancel)
        .await
        .expect("returns journal with blocked node");
    assert_eq!(
        jb.nodes.get("e").map(|n| n.status),
        Some(RunStatus::Blocked)
    );

    // Offline HTTP request blocked even with host grant.
    let wf_net = base_wf(
        "wf-net",
        vec![node(
            "n",
            &[],
            RunWhen::OnSuccess,
            ActionKind::HttpRequest {
                method: "GET".into(),
                url: "https://example.com/test".into(),
                body: None,
            },
        )],
    );
    let net_grant = PermissionGrant {
        allow_network: true,
        allowed_hosts: vec!["example.com".into()],
        confirm_dangerous: true,
        ..PermissionGrant::default()
    };
    let jn = run_workflow(&wf_net, &BTreeMap::new(), &net_grant, &cancel)
        .await
        .expect("journal");
    assert_eq!(
        jn.nodes.get("n").map(|n| n.status),
        Some(RunStatus::Blocked)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn failure_recovery_resume_and_cancellation() {
    let dir = temp_dir("resume");
    let wf_store = WorkflowStore::new(dir.join("workflows"));
    let j_store = JournalStore::new(dir.join("runs"));

    let wf = base_wf(
        "wf-rec",
        vec![
            node(
                "step1",
                &[],
                RunWhen::OnSuccess,
                ActionKind::SetVar {
                    key: "marker".into(),
                    value: "v1".into(),
                },
            ),
            node(
                "step2",
                &["step1"],
                RunWhen::OnSuccess,
                ActionKind::LuaScript {
                    code: r#"
                        if ctx.get("fix") ~= "yes" then error("transient boom") end
                        return "recovered:" .. ctx.get("marker")
                    "#
                    .into(),
                    requested_caps: vec![],
                },
            ),
            node(
                "fallback",
                &["step2"],
                RunWhen::OnFailure,
                ActionKind::Log {
                    message: "cleanup ran".into(),
                },
            ),
        ],
    );
    wf_store.save(&wf).expect("save wf");

    let (_src, cancel) = CancellationSource::new();
    let j1 = run_workflow(&wf, &BTreeMap::new(), &PermissionGrant::default(), &cancel)
        .await
        .expect("first run");
    assert_eq!(j1.status, RunStatus::Failed);
    assert_eq!(
        j1.nodes.get("step1").map(|n| n.status),
        Some(RunStatus::Succeeded)
    );
    assert_eq!(
        j1.nodes.get("step2").map(|n| n.status),
        Some(RunStatus::Failed)
    );
    assert_eq!(
        j1.nodes.get("fallback").map(|n| n.status),
        Some(RunStatus::Succeeded)
    );
    j_store.save(&j1).expect("save journal");

    // Simulate reload + resume with fix variable.
    let mut loaded = j_store.load(&j1.run_id).expect("load journal");
    loaded.variables.insert("fix".into(), "yes".into());
    let j2 = resume_workflow(&wf, loaded, &PermissionGrant::default(), &cancel)
        .await
        .expect("resume run");
    assert_eq!(j2.status, RunStatus::Succeeded);
    assert_eq!(
        j2.nodes.get("step2").map(|n| n.output.as_str()),
        Some("recovered:v1")
    );
    assert!(j2
        .logs
        .iter()
        .any(|l| l.contains("[step1] already succeeded, skipping on resume")));

    // Pre-cancelled token cancels immediately.
    let (src, tok) = CancellationSource::new();
    src.cancel();
    let jc = run_workflow(&wf, &BTreeMap::new(), &PermissionGrant::default(), &tok)
        .await
        .expect("cancelled journal");
    assert_eq!(jc.status, RunStatus::Cancelled);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lua_sandbox_blocks_escapes_and_enforces_budgets() {
    let vars = BTreeMap::new();
    let (_src, cancel) = CancellationSource::new();
    let limits = SandboxLimits::default();

    for payload in [
        "os.execute('id')",
        "io.open('/etc/passwd')",
        "require('os')",
        "loadstring('return 1')()",
        "dofile('/etc/passwd')",
        "debug.getinfo(1)",
        "getmetatable({})",
        "return _G",
        "ctx.file_write('/tmp/x', 'y')",
        "ctx.exec('sh', {})",
        "ctx.http_get('https://example.com')",
    ] {
        let res = eval_sandbox(payload, &vars, &[], &limits, &cancel);
        assert!(
            matches!(res, Err(AutomationError::PermissionDenied(_))),
            "expected PermissionDenied for {payload}, got {res:?}"
        );
    }

    assert!(scan_blocked_identifiers("os.execute('x'); io.read()").contains(&"os".to_string()));

    // Infinite loop hits step budget.
    let tight = SandboxLimits {
        max_steps: 200,
        ..SandboxLimits::default()
    };
    let loop_res = eval_sandbox("while true do end", &vars, &[], &tight, &cancel);
    assert!(matches!(loop_res, Err(AutomationError::Sandbox(_))));

    // Deep recursion hits call depth cap.
    let rec_res = eval_sandbox(
        "local function f(n) return f(n + 1) end; return f(0)",
        &vars,
        &[],
        &limits,
        &cancel,
    );
    assert!(matches!(rec_res, Err(AutomationError::Sandbox(_))));

    // Memory / string amplification blocked.
    let rep_res = eval_sandbox(
        "return string.rep('a', 100000)",
        &vars,
        &[],
        &limits,
        &cancel,
    );
    assert!(matches!(rep_res, Err(AutomationError::Sandbox(_))));

    // Regression: exponential table nesting stays reference-counted (no OOM).
    let tbl_bomb = eval_sandbox(
        "local t = {1, 2}; for i = 1, 25 do t = {t, t} end; return #t",
        &vars,
        &[],
        &limits,
        &cancel,
    );
    assert_eq!(tbl_bomb.expect("shared table ref").return_value, "2");

    // Regression: string.gsub aborts incrementally before allocating GiBs.
    let gsub_bomb = eval_sandbox(
        "local a = string.rep('a', 60000); return string.gsub(a, 'a', a)",
        &vars,
        &[],
        &limits,
        &cancel,
    );
    assert!(matches!(gsub_bomb, Err(AutomationError::Sandbox(_))));

    // Regression: deep parser nesting returns clean Sandbox error (no stack overflow).
    let deep_parens = format!("return {}1{}", "(".repeat(200), ")".repeat(200));
    let parse_res = eval_sandbox(&deep_parens, &vars, &[], &limits, &cancel);
    assert!(matches!(parse_res, Err(AutomationError::Sandbox(_))));

    // Regression: string.sub(s, 1, 0) and inf return safe results/errors without panic.
    let sub_zero = eval_sandbox(
        "return string.sub('abc', 1, 0)",
        &vars,
        &[],
        &limits,
        &cancel,
    );
    assert_eq!(sub_zero.expect("empty sub").return_value, "");
    let sub_inf = eval_sandbox(
        "return string.sub('abc', 1, math.huge)",
        &vars,
        &[],
        &limits,
        &cancel,
    );
    assert!(matches!(sub_inf, Err(AutomationError::Sandbox(_))));
}

#[test]
fn todo_persistence_timezone_recurrence_search_import_and_offline_plan() {
    let dir = temp_dir("todo");
    let store_path = dir.join("todos.json");
    let mut store = TodoStore::new();

    // Timezone-preserving recurring monthly task (Jan 31 +08:00 -> Feb 28 +08:00).
    let monthly = TodoItem::new(
        "月度报表".into(),
        "核对账目".into(),
        Priority::High,
        vec!["finance".into()],
        Some("2026-01-31T10:00:00+08:00".into()),
        Some("2026-01-31T09:00:00+08:00".into()),
        Some(RecurrenceRule::Monthly {
            interval: 1,
            day: Some(31),
        }),
    )
    .expect("monthly item");
    let monthly_id = monthly.id.clone();
    store.add(monthly).expect("add monthly");

    // Cross-timezone reminder (-05:00) that is earlier in UTC than +08:00 same clock.
    let tz_item = TodoItem::new(
        "跨时区会议".into(),
        "Check sync".into(),
        Priority::Urgent,
        vec!["meeting".into()],
        Some("2026-01-31T00:30:00-05:00".into()), // 05:30 UTC
        None,
        None,
    )
    .expect("tz item");
    store.add(tz_item).expect("add tz");

    // Save -> reload persistence & 0o600 permissions.
    store.save(&store_path).expect("save todos");
    assert_eq!(
        std::fs::metadata(&store_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let mut reloaded = TodoStore::load(&store_path).expect("reload todos");
    assert_eq!(reloaded.list().len(), 2);

    // Due reminders ordering in UTC: 01:00 UTC (monthly 09:00+08:00) before 05:30 UTC.
    let ref_time: DateTime<Utc> = "2026-01-31T06:00:00Z".parse().expect("ts");
    let due = reloaded.due_reminders(ref_time);
    assert_eq!(due.len(), 2);
    assert_eq!(due[0].title, "月度报表");
    assert_eq!(due[1].title, "跨时区会议");

    // Complete recurring task -> advances to 2026-02-28 preserving +08:00 and 1h lead delta.
    let next = reloaded.complete(&monthly_id).expect("complete monthly");
    assert_eq!(next.status, TodoStatus::Open);
    assert_eq!(next.due_at.as_deref(), Some("2026-02-28T10:00:00+08:00"));
    assert_eq!(next.remind_at.as_deref(), Some("2026-02-28T09:00:00+08:00"));

    // Search filters.
    let hits = reloaded
        .search(&TodoQuery {
            text: Some("报表".into()),
            min_priority: Some(Priority::High),
            tag: Some("finance".into()),
            ..TodoQuery::default()
        })
        .expect("search");
    assert_eq!(hits.len(), 1);

    // Export refuses overwrite without force.
    let export_path = dir.join("export.json");
    assert_eq!(
        reloaded.export_json(&export_path, false).expect("export"),
        2
    );
    assert!(matches!(
        reloaded.export_json(&export_path, false),
        Err(AutomationError::Conflict(_))
    ));

    // Import conflict policies.
    assert!(matches!(
        reloaded.import_json(&export_path, ConflictPolicy::Fail),
        Err(AutomationError::Conflict(_))
    ));
    let skipped = reloaded
        .import_json(&export_path, ConflictPolicy::Skip)
        .expect("skip import");
    assert_eq!(skipped.conflicts, 2);
    assert_eq!(skipped.skipped, 2);

    let duped = reloaded
        .import_json(&export_path, ConflictPolicy::KeepBoth)
        .expect("keep_both import");
    assert_eq!(duped.duplicated, 2);
    assert_eq!(reloaded.list().len(), 4);

    // Regression: intra-document duplicate ID under Fail leaves store unmutated.
    let dup_file = dir.join("dup-import.json");
    let before_count = reloaded.list().len();
    let sample = reloaded.list()[0].clone();
    let dup_doc = serde_json::json!({
        "schema_version": 1,
        "saved_at": "2026-12-27T00:00:00Z",
        "items": [
            { "id": "fresh-id-1", "title": "first", "created_at": sample.created_at, "updated_at": sample.updated_at },
            { "id": "fresh-id-1", "title": "dup", "created_at": sample.created_at, "updated_at": sample.updated_at }
        ]
    });
    std::fs::write(&dup_file, dup_doc.to_string()).expect("write dup doc");
    assert!(matches!(
        reloaded.import_json(&dup_file, ConflictPolicy::Fail),
        Err(AutomationError::Conflict(_))
    ));
    assert_eq!(reloaded.list().len(), before_count);

    // Offline AI planning creates non-executing drafts only.
    let start = DateTime::parse_from_rfc3339("2026-12-27T16:00:00+08:00").expect("start");
    let plan = plan_todos_offline("- 紧急修复构建\n- 编写测试并归档文档", start).expect("plan");
    assert!(!plan.network_used);
    assert!(!plan.auto_executed);
    assert_eq!(plan.drafts.len(), 2);
    assert_eq!(plan.drafts[0].priority, Priority::Urgent);
    assert!(plan.drafts[1].tags.contains(&"qa".to_string()));
    assert!(plan.drafts[1].tags.contains(&"docs".to_string()));
    // Store untouched by planning.
    assert_eq!(reloaded.list().len(), 4);

    let _ = DateTime::parse_from_rfc3339(&plan.drafts[1].due_at.clone().expect("draft due"))
        .expect("valid due")
        .checked_add_signed(Duration::days(0));

    let _ = std::fs::remove_dir_all(&dir);
}
