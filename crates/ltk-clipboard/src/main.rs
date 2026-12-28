//! `ltk-clipboard` CLI control tool supporting daemon-IPC authority mode and standalone mode.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use ltk_clipboard::{
    probe_clipboard_backend, watcher, BackendKind, ClipboardKind, ClipboardPolicy,
    ClipboardRpcRequest, ClipboardRpcResponse, ClipboardService, ExpansionContext, HistoryQuery,
    Snippet, TriggerKind,
};
use ltk_core::{
    AppPaths, CancellationSource, ConfigStore, RedactingMakeWriter, SingleInstanceLock,
};
use ltk_ipc::{send_request, Command as IpcCommand, Response};
use ltk_platform::{probe_linux_capabilities, CapabilityState};
use std::path::PathBuf;

#[cfg(feature = "desktop-gui")]
mod client;
#[cfg(feature = "desktop-gui")]
mod panel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PanelAction {
    Toggle,
    Previous,
    Next,
    Private,
}

struct PanelLaunch {
    no_tray: bool,
    action: Option<PanelAction>,
    standalone: bool,
    daemon_socket: Option<PathBuf>,
    state_dir: Option<PathBuf>,
}

#[derive(Debug, Parser)]
#[command(
    name = "ltk-clipboard",
    about = "LinuxToolKit clipboard history, snippet expansion, and privacy CLI"
)]
struct Cli {
    /// Route commands through a running `ltk-daemon` Unix socket.
    #[arg(long, global = true)]
    daemon_socket: Option<PathBuf>,

    /// Force standalone single-writer mode (fails if daemon holds writer lock).
    #[arg(long, global = true)]
    standalone: bool,

    /// Override state directory in standalone mode.
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Probes live Wayland/X11/Portal clipboard capabilities.
    Probe,
    /// Runs passive watching on supported Wayland or native X11 sessions.
    Watch {
        /// Minimum interval between consecutive capture triggers, in milliseconds.
        #[arg(long, default_value_t = 250)]
        min_interval_ms: u64,
        /// Maximum captures permitted per 60-second window.
        #[arg(long, default_value_t = 60)]
        max_events_per_minute: u32,
        /// Deprecated static app label (ignored: cannot prove the live source).
        #[arg(long)]
        source_app: Option<String>,
    },
    /// Prints clipboard health, encryption, backend, and warning telemetry.
    Health,
    /// Prints configured shortcuts and live global-shortcut capability.
    Shortcuts,
    /// Opens the Slint clipboard history panel with optional tray entry.
    Panel {
        /// Do not register the StatusNotifierItem tray icon.
        #[arg(long)]
        no_tray: bool,
        /// Toggle an already running panel instead of opening a new one.
        #[arg(long)]
        toggle: bool,
        /// Ask the running panel to select the previous item.
        #[arg(long)]
        previous: bool,
        /// Ask the running panel to select the next item.
        #[arg(long)]
        next: bool,
        /// Ask the running panel to toggle private mode.
        #[arg(long)]
        private_mode: bool,
    },
    /// Records a UTF-8 text item.
    RecordText {
        /// Text content.
        text: String,
        /// Optional source app ID.
        #[arg(long)]
        source_app: Option<String>,
        /// Optional MIME hint (e.g. `x-kde-passwordManagerHint`).
        #[arg(long)]
        mime_hint: Option<String>,
    },
    /// Records file references.
    RecordFiles {
        /// One or more file paths.
        paths: Vec<String>,
        /// Optional source app ID.
        #[arg(long)]
        source_app: Option<String>,
    },
    /// Records an image file (bounded by policy).
    RecordImage {
        /// Path to image file.
        path: PathBuf,
        /// MIME type.
        #[arg(long, default_value = "image/png")]
        mime: String,
        /// Optional source app ID.
        #[arg(long)]
        source_app: Option<String>,
    },
    /// Searches or lists clipboard history.
    List {
        /// Substring query.
        #[arg(default_value = "")]
        query: String,
        /// Filter by kind (`text`, `image`, `file_refs`).
        #[arg(long)]
        kind: Option<String>,
        /// Only favorited items.
        #[arg(long)]
        favorites: bool,
        /// Show recycle bin items.
        #[arg(long)]
        recycle_bin: bool,
        /// Pagination offset.
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Max results.
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Treat the query as a bounded regular expression.
        #[arg(long)]
        regex: bool,
    },
    /// Marks or unmarks an item as favorite.
    Favorite {
        /// Item ID.
        id: u64,
        /// Remove favorite mark instead of setting it.
        #[arg(long)]
        off: bool,
    },
    /// Sets or clears a custom label on an item.
    Label {
        /// Item ID.
        id: u64,
        /// Label text (omit with `--clear` to clear).
        label: Option<String>,
        /// Clear the label.
        #[arg(long)]
        clear: bool,
    },
    /// Edits the text payload of an active text item.
    EditText {
        /// Item ID.
        id: u64,
        /// Replacement text.
        text: String,
    },
    /// Moves an item to recycle bin.
    Delete {
        /// Item ID.
        id: u64,
    },
    /// Restores an item from recycle bin.
    Restore {
        /// Item ID.
        id: u64,
    },
    /// Permanently wipes an item.
    Purge {
        /// Item ID.
        id: u64,
    },
    /// Empties recycle bin.
    EmptyBin,
    /// Clears history.
    Clear {
        /// Include favorited items.
        #[arg(long)]
        include_favorites: bool,
        /// Rotate encryption key after clearing.
        #[arg(long)]
        rotate_key: bool,
    },
    /// Enables private mode (or disables it with `--off`).
    PrivateMode {
        /// Disable private mode instead of enabling it.
        #[arg(long)]
        off: bool,
    },
    /// Pauses recording and expansion.
    Pause,
    /// Resumes recording and expansion.
    Resume,
    /// Excludes an application ID from capture and expansion.
    ExcludeApp {
        /// Application ID.
        app_id: String,
    },
    /// Revokes an app: excludes it and purges stored items from it.
    RevokeApp {
        /// Application ID.
        app_id: String,
    },
    /// Imports a validated JSON export file.
    Import {
        /// Input JSON path (regular non-symlink file).
        input_path: PathBuf,
        /// Include sensitive entries when explicitly requested.
        #[arg(long)]
        include_sensitive: bool,
    },
    /// Runs retention/capacity cleanup immediately.
    Cleanup,
    /// Exports history & snippets to a private `0o600` JSON file.
    Export {
        /// Destination file path.
        output_path: PathBuf,
        /// Include sensitive entries (disabled by default).
        #[arg(long)]
        include_sensitive: bool,
        /// Include recycle-bin entries.
        #[arg(long)]
        include_deleted: bool,
    },
    /// Attempts to copy an item back via the active desktop backend.
    CopyBack {
        /// Item ID.
        id: u64,
    },
    /// Snippet management and expansion commands.
    Snippet {
        #[command(subcommand)]
        action: SnippetCmd,
    },
}

#[derive(Debug, Subcommand)]
enum SnippetCmd {
    /// Adds or updates a text-expansion snippet.
    Add {
        /// Unique ID.
        id: String,
        /// Display name.
        name: String,
        /// Trigger text (or regex pattern when `--regex` is set).
        trigger: String,
        /// Replacement template.
        template: String,
        /// Treat trigger as a bounded regex pattern.
        #[arg(long)]
        regex: bool,
        /// Require explicit confirmation before expanding.
        #[arg(long)]
        confirm: bool,
    },
    /// Removes a snippet by ID.
    Remove {
        /// Snippet ID.
        id: String,
    },
    /// Lists all configured snippets.
    List,
    /// Evaluates text expansion for an input buffer.
    Expand {
        /// Input buffer.
        input: String,
        /// Active target app ID.
        #[arg(long)]
        target_app: Option<String>,
        /// Mark target field as password input.
        #[arg(long)]
        password_field: bool,
        /// Mark active IME preedit composition.
        #[arg(long)]
        ime_composing: bool,
        /// Mark expansion as confirmed by user.
        #[arg(long)]
        confirmed: bool,
    },
    /// Clears all snippets.
    Clear,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(RedactingMakeWriter)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    if let Err(err) = run(cli).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    if matches!(cli.command, Cmd::Probe) {
        let probe = probe_clipboard_backend();
        let text = serde_json::to_string_pretty(&probe).map_err(|e| e.to_string())?;
        println!("{text}");
        return Ok(());
    }
    if let Cmd::Watch {
        min_interval_ms,
        max_events_per_minute,
        source_app,
    } = cli.command
    {
        return run_watch(
            cli.standalone,
            cli.daemon_socket,
            cli.state_dir,
            watcher::WatcherConfig {
                min_interval_ms,
                max_events_per_minute,
                source_app,
            },
        )
        .await;
    }
    if matches!(cli.command, Cmd::Shortcuts) {
        return print_shortcuts();
    }
    if let Cmd::Panel {
        no_tray,
        toggle,
        previous,
        next,
        private_mode,
    } = &cli.command
    {
        let action = if *toggle {
            Some(PanelAction::Toggle)
        } else if *previous {
            Some(PanelAction::Previous)
        } else if *next {
            Some(PanelAction::Next)
        } else if *private_mode {
            Some(PanelAction::Private)
        } else {
            None
        };
        return run_panel(PanelLaunch {
            no_tray: *no_tray,
            action,
            standalone: cli.standalone,
            daemon_socket: cli.daemon_socket.clone(),
            state_dir: cli.state_dir.clone(),
        })
        .await;
    }

    let max_bytes = match &cli.command {
        Cmd::RecordImage { .. } => AppPaths::resolve()
            .ok()
            .and_then(|paths| load_policy(&paths).ok())
            .map(|policy| policy.max_item_bytes)
            .unwrap_or_else(|| ClipboardPolicy::default().max_item_bytes),
        _ => ClipboardPolicy::default().max_item_bytes,
    };
    let req = build_rpc_request(cli.command, max_bytes)?;

    let sock_opt = if cli.standalone {
        None
    } else if let Some(s) = cli.daemon_socket {
        Some(s)
    } else if cli.state_dir.is_none() {
        AppPaths::resolve()
            .ok()
            .map(|p| p.socket_path())
            .filter(|p| p.exists())
    } else {
        None
    };

    let resp = if let Some(sock) = sock_opt {
        let json = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        let env = send_request(
            &sock,
            IpcCommand::ClipboardCall { request_json: json },
            10_000,
        )
        .await
        .map_err(|e| e.to_string())?;
        match env.response {
            Response::ClipboardData { json } => {
                serde_json::from_str::<ClipboardRpcResponse>(&json).map_err(|e| e.to_string())?
            }
            Response::Error { code, message } => {
                return Err(format!("{code}: {message}"));
            }
            other => return Err(format!("unexpected daemon response: {other:?}")),
        }
    } else {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let state_dir = cli
            .state_dir
            .unwrap_or_else(|| paths.state_dir.join("clipboard"));
        let policy = load_policy(&paths)?;
        let svc = ClipboardService::open(&state_dir, policy).map_err(|e| e.to_string())?;
        svc.handle_request(req)
    };

    let is_err = matches!(resp, ClipboardRpcResponse::Error { .. });
    let out = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
    println!("{out}");
    if is_err {
        return Err("clipboard operation returned error".to_string());
    }
    Ok(())
}

fn load_policy(paths: &AppPaths) -> Result<ClipboardPolicy, String> {
    let report = ConfigStore::new(paths.config_file())
        .load()
        .map_err(|e| e.to_string())?;
    Ok(ClipboardPolicy::from_config(
        &report.config.clipboard,
        &report.config.privacy,
    ))
}

fn print_shortcuts() -> Result<(), String> {
    let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
    let policy = load_policy(&paths)?;
    let caps = probe_linux_capabilities();
    let global = match &caps.portal_global_shortcuts {
        CapabilityState::Available => "portal_global_shortcuts_available",
        CapabilityState::Degraded { .. } => "degraded",
        CapabilityState::Unavailable { .. } => "unavailable",
    };
    let doc = serde_json::json!({
        "configured": {
            "toggle_panel": policy.shortcut_toggle,
            "previous": policy.shortcut_previous,
            "next": policy.shortcut_next,
            "private_mode": policy.shortcut_private
        },
        "global_shortcut_registration": global,
        "panel_toggle_command": "ltk-clipboard panel --toggle",
        "panel_previous_command": "ltk-clipboard panel --previous",
        "panel_next_command": "ltk-clipboard panel --next",
        "panel_private_command": "ltk-clipboard panel --private-mode",
        "direct_paste": "unavailable_on_gnome_wayland_without_consented_portal; copy_plus_manual_paste_fallback",
        "note": "配置全局快捷键时可绑定 ltk-clipboard panel --toggle/--previous/--next/--private-mode；面板内支持方向键/Enter/Delete/F2/P/E/L 等操作。"
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn run_watch(
    standalone: bool,
    daemon_socket: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    config: watcher::WatcherConfig,
) -> Result<(), String> {
    let probe = probe_clipboard_backend();
    if !probe.can_monitor {
        return Err(probe
            .warning
            .unwrap_or_else(|| watcher::watcher_capability_note().to_string()));
    }
    let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let _lock = SingleInstanceLock::acquire(&paths.runtime_dir.join("clipboard-watch.lock"))
        .map_err(|e| e.to_string())?;
    let socket = if standalone || state_dir.is_some() {
        None
    } else {
        daemon_socket.or_else(|| {
            let path = paths.socket_path();
            path.exists().then_some(path)
        })
    };
    let (service, health) = if let Some(socket) = socket.as_ref() {
        // Verify policy before attaching any external clipboard watcher.
        let ClipboardRpcResponse::Health(health) =
            call_clipboard_daemon(socket, &ClipboardRpcRequest::Health).await?
        else {
            return Err("clipboard watcher requires a valid health snapshot".into());
        };
        (None, health)
    } else {
        let state_dir = state_dir.unwrap_or_else(|| paths.state_dir.join("clipboard"));
        let policy = load_policy(&paths)?;
        let service =
            ClipboardService::open_background(&state_dir, policy).map_err(|e| e.to_string())?;
        let health = service.health_snapshot();
        (Some(service), health)
    };
    if config.source_app.is_some() {
        eprintln!("warning: --source-app is a static label and is ignored for passive capture");
    }
    if health.excluded_apps_count != 0 {
        return Err("passive watcher cannot start without live source identity while app exclusions are active; explicit record commands remain available".into());
    }
    if !health.can_monitor {
        return Err(
            "clipboard watcher is unavailable under the active backend or privacy policy".into(),
        );
    }
    let (stop, cancel) = CancellationSource::new();
    let signal_stop = stop.clone();
    let policy_stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let capture_policy_stopped = policy_stopped.clone();
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|err| format!("cannot listen for SIGTERM: {err}"))?;
    let signal_task = tokio::spawn(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
        signal_stop.cancel();
    });
    eprintln!("Passive capture cannot determine live source; app exclusions block unknown-source recording before clipboard reads. Explicit record commands remain available.");
    let capture_request = config.capture_request();
    let capture = move || {
        let socket = socket.clone();
        let service = service.clone();
        let request = capture_request.clone();
        let stop = stop.clone();
        let policy_stopped = capture_policy_stopped.clone();
        async move {
            let result = if let Some(socket) = socket {
                call_clipboard_daemon(&socket, &request).await
            } else if let Some(service) = service {
                tokio::task::spawn_blocking(move || service.handle_request(request))
                    .await
                    .map_err(|err| err.to_string())
            } else {
                return;
            };
            if matches!(
                &result,
                Ok(ClipboardRpcResponse::Skipped {
                    reason: ltk_clipboard::SkipReason::UnknownSourceWithExclusions
                })
            ) {
                eprintln!("passive watcher stopped: app exclusions require live source identity");
                policy_stopped.store(true, std::sync::atomic::Ordering::Release);
                stop.cancel();
                return;
            }
            if !matches!(
                result,
                Ok(ClipboardRpcResponse::Recorded(_) | ClipboardRpcResponse::Skipped { .. })
            ) {
                tracing::debug!("clipboard watcher capture did not complete");
            }
        }
    };
    let result = if probe.backend_kind == BackendKind::X11Selection {
        watcher::run_xfixes_watch(config, cancel, capture).await
    } else {
        watcher::run_wl_paste_watch(config, cancel, capture).await
    };
    signal_task.abort();
    if policy_stopped.load(std::sync::atomic::Ordering::Acquire) {
        return Err(
            "passive watcher stopped: source identity unavailable with app exclusions".into(),
        );
    }
    result.map_err(|err| err.to_string())
}

async fn call_clipboard_daemon(
    socket: &std::path::Path,
    request: &ClipboardRpcRequest,
) -> Result<ClipboardRpcResponse, String> {
    let request_json = serde_json::to_string(request).map_err(|err| err.to_string())?;
    let envelope = send_request(socket, IpcCommand::ClipboardCall { request_json }, 10_000)
        .await
        .map_err(|err| err.to_string())?;
    match envelope.response {
        Response::ClipboardData { json } => serde_json::from_str(&json).map_err(|e| e.to_string()),
        Response::Error { code, .. } => Err(format!("clipboard daemon request failed ({code})")),
        _ => Err("unexpected clipboard daemon response".into()),
    }
}

async fn run_panel(launch: PanelLaunch) -> Result<(), String> {
    #[cfg(feature = "desktop-gui")]
    {
        client::run_panel(launch).await
    }
    #[cfg(not(feature = "desktop-gui"))]
    {
        let PanelLaunch {
            no_tray,
            action,
            standalone,
            daemon_socket,
            state_dir,
        } = launch;
        let _ = (no_tray, action, standalone, daemon_socket, state_dir);
        Err("panel requires building ltk-clipboard with --features desktop-gui".to_string())
    }
}

fn build_rpc_request(cmd: Cmd, max_item_bytes: usize) -> Result<ClipboardRpcRequest, String> {
    Ok(match cmd {
        Cmd::Probe => ClipboardRpcRequest::Probe,
        Cmd::Watch { .. } => return Err("watch is handled directly".to_string()),
        Cmd::Health => ClipboardRpcRequest::Health,
        Cmd::Shortcuts => return Err("shortcuts is handled directly".to_string()),
        Cmd::Panel { .. } => return Err("panel is handled directly".to_string()),
        Cmd::RecordText {
            text,
            source_app,
            mime_hint,
        } => ClipboardRpcRequest::RecordText {
            text,
            mime: None,
            source_app,
            mime_hint,
        },
        Cmd::RecordFiles { paths, source_app } => ClipboardRpcRequest::RecordFileRefs {
            uri_list: None,
            paths,
            source_app,
        },
        Cmd::RecordImage {
            path,
            mime,
            source_app,
        } => {
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing non-regular or symlink image path: {}",
                    path.display()
                ));
            }
            if meta.len() as usize > max_item_bytes {
                return Err(format!(
                    "image file {} bytes exceeds max_item_bytes {}",
                    meta.len(),
                    max_item_bytes
                ));
            }
            let bytes =
                std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            ClipboardRpcRequest::RecordImage {
                mime,
                data_b64: BASE64.encode(bytes),
                width: None,
                height: None,
                source_app,
            }
        }
        Cmd::List {
            query,
            kind,
            favorites,
            recycle_bin,
            offset,
            limit,
            regex,
        } => {
            let parsed_kind = match kind.as_deref() {
                None => None,
                Some("text") => Some(ClipboardKind::Text),
                Some("image") => Some(ClipboardKind::Image),
                Some("file_refs") | Some("files") => Some(ClipboardKind::FileRefs),
                Some(other) => return Err(format!("invalid kind '{other}'")),
            };
            ClipboardRpcRequest::Search {
                query: HistoryQuery {
                    query,
                    kind: parsed_kind,
                    favorites_only: favorites,
                    recycle_bin,
                    offset,
                    limit,
                    regex,
                },
            }
        }
        Cmd::Favorite { id, off } => ClipboardRpcRequest::SetFavorite { id, favorite: !off },
        Cmd::Label { id, label, clear } => ClipboardRpcRequest::SetLabel {
            id,
            label: if clear { None } else { label },
        },
        Cmd::EditText { id, text } => ClipboardRpcRequest::UpdateText { id, text },
        Cmd::Delete { id } => ClipboardRpcRequest::Delete { id },
        Cmd::Restore { id } => ClipboardRpcRequest::Restore { id },
        Cmd::Purge { id } => ClipboardRpcRequest::Purge { id },
        Cmd::EmptyBin => ClipboardRpcRequest::EmptyRecycleBin,
        Cmd::Clear {
            include_favorites,
            rotate_key,
        } => ClipboardRpcRequest::ClearAll {
            include_favorites,
            rotate_key,
        },
        Cmd::PrivateMode { off } => ClipboardRpcRequest::SetPrivateMode { enabled: !off },
        Cmd::Pause => ClipboardRpcRequest::Pause,
        Cmd::Resume => ClipboardRpcRequest::Resume,
        Cmd::ExcludeApp { app_id } => ClipboardRpcRequest::ExcludeApp { app_id },
        Cmd::RevokeApp { app_id } => ClipboardRpcRequest::RevokeApp { app_id },
        Cmd::Import {
            input_path,
            include_sensitive,
        } => ClipboardRpcRequest::Import {
            input_path,
            include_sensitive,
        },
        Cmd::Cleanup => ClipboardRpcRequest::Cleanup,
        Cmd::Export {
            output_path,
            include_sensitive,
            include_deleted,
        } => ClipboardRpcRequest::Export {
            output_path,
            include_sensitive,
            include_deleted,
        },
        Cmd::CopyBack { id } => ClipboardRpcRequest::CopyBack {
            id,
            allow_sensitive: false,
        },
        Cmd::Snippet { action } => match action {
            SnippetCmd::Add {
                id,
                name,
                trigger,
                template,
                regex,
                confirm,
            } => ClipboardRpcRequest::UpsertSnippet {
                snippet: Snippet {
                    id,
                    name,
                    trigger: if regex {
                        TriggerKind::Regex { pattern: trigger }
                    } else {
                        TriggerKind::Prefix { text: trigger }
                    },
                    template,
                    enabled: true,
                    require_confirmation: confirm,
                    word_boundary: true,
                    allowed_apps: vec![],
                    excluded_apps: vec![],
                    tags: vec![],
                },
            },
            SnippetCmd::Remove { id } => ClipboardRpcRequest::RemoveSnippet { id },
            SnippetCmd::List => ClipboardRpcRequest::ListSnippets,
            SnippetCmd::Expand {
                input,
                target_app,
                password_field,
                ime_composing,
                confirmed,
            } => ClipboardRpcRequest::Expand {
                input,
                context: ExpansionContext {
                    target_app,
                    is_password_field: password_field,
                    ime_composing,
                    confirmed,
                    custom_vars: Default::default(),
                },
            },
            SnippetCmd::Clear => ClipboardRpcRequest::ClearSnippets,
        },
    })
}
