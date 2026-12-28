//! Core daemon, real module lifecycle supervisor, hardened IPC server, and CLI control plane.

mod automation;
mod desktop;
mod desktop_nearby;
mod nearby;
mod settings;
mod touchpad;
mod tray;
mod tray_render;
mod tray_watcher;
mod window;

use clap::{Parser, Subcommand};
use ltk_clipboard::{ClipboardPolicy, ClipboardRpcRequest, ClipboardService};
use ltk_core::module::{
    BoxFuture, CancellationToken, Module, ModuleDescriptor, ModuleHealth, ModuleRegistry,
};
use ltk_core::supervisor::{RestartPolicy, WorkerSpec, WorkerState, WorkerSupervisor};
use ltk_core::{AppPaths, ConfigStore, PrivacyConfig, RedactingMakeWriter, SingleInstanceLock};
use ltk_ipc::{
    bind_private_socket, read_frame, send_request, write_frame, Command as IpcCommand,
    RequestEnvelope, Response, ResponseEnvelope, WorkerSnapshot, PROTOCOL_VERSION,
};
use ltk_platform::probe_linux_capabilities;
use ltk_search::{
    execute_query_with_fulltext, is_legacy_search_result_json, IndexHealthState, LiveSearchService,
    SearchMode, SearchPolicy, SearchQuery,
};
use ltk_ui::current_ui_selection;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, Notify, Semaphore};
use tracing::{error, info, warn};

/// Maximum concurrent IPC client connections accepted by the daemon.
const MAX_IPC_CONNECTIONS: usize = 64;

/// Server-side timeout for reading a single IPC request frame.
const IPC_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Server-side timeout for writing a single IPC response frame.
const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Parser)]
#[command(
    name = "ltk-daemon",
    about = "LinuxToolKit core daemon and control CLI"
)]
struct Cli {
    /// Override runtime directory (useful for isolated tests).
    #[arg(long, global = true)]
    runtime_dir: Option<PathBuf>,

    /// Override config file path.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Optional portable root directory (isolates config/data/cache/state/runtime under one path).
    #[arg(long, global = true)]
    portable: Option<PathBuf>,

    #[command(subcommand)]
    command: CliCommand,
}

#[derive(Debug, Subcommand)]
enum CliCommand {
    /// Starts the daemon process.
    Run {
        /// Path to the `ltk-worker` executable (defaults to sibling binary).
        #[arg(long)]
        worker_bin: Option<PathBuf>,
    },
    /// Sends a versioned IPC ping to the running daemon.
    Ping,
    /// Prints daemon status, modules, and workers as JSON.
    Status,
    /// Starts a registered module by ID.
    StartModule {
        /// Module identifier.
        module_id: String,
    },
    /// Stops a registered module by ID.
    StopModule {
        /// Module identifier.
        module_id: String,
    },
    /// Queries the live search index hosted by the daemon.
    Search {
        /// Search query text.
        query: String,
        /// Search mode (`filename`, `path`, `fuzzy`, `content`).
        #[arg(long, default_value = "fuzzy")]
        mode: String,
        /// Pagination offset.
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Max results returned.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Triggers a full rescan of the live search index.
    Rescan,
    /// Prints structured health status of the live search & full-text index.
    SearchHealth,
    /// Prints structured health status of the clipboard & text-expansion module.
    ClipboardHealth,
    /// Spawns an isolated worker process on demand.
    SpawnWorker {
        /// Logical worker name.
        worker_name: String,
        /// Trigger simulated immediate failure for recovery testing.
        #[arg(long)]
        fail_immediately: bool,
    },
    /// Stops a supervised worker process.
    StopWorker {
        /// Logical worker name.
        worker_name: String,
    },
    /// Requests graceful daemon shutdown.
    Shutdown,
    /// Probes live Linux desktop, Wayland, IME, Portal, and UI selection capabilities.
    ProbePlatform,
    /// Controls windows and workspaces through the optional GNOME Shell bridge.
    Window {
        #[command(subcommand)]
        command: window::Command,
    },
    /// Inspects the desktop's existing StatusNotifier watcher.
    Tray {
        #[command(subcommand)]
        command: tray::Command,
    },
    /// Runs the optional GNOME tray and input integration.
    Desktop {
        #[command(subcommand)]
        command: desktop::Command,
    },
    /// Manages DAG workflows, execution journals, and the optional Lua sandbox.
    Automation {
        #[command(subcommand)]
        command: automation::AutomationCommand,
    },
    /// Manages local todos, timezone-aware reminders, recurrence, and offline plans.
    Todo {
        #[command(subcommand)]
        command: automation::TodoCommand,
    },
    /// Unified settings, migration, backup/restore, data removal, and desktop compatibility matrix.
    Settings {
        #[command(subcommand)]
        command: settings::Command,
    },
    /// Cross-vendor MTA nearby sharing (vivo, OPPO, OnePlus, realme, Xiaomi, Honor, etc.).
    Nearby {
        #[command(subcommand)]
        command: nearby::Command,
    },
    /// Read-only touchpad hardware discovery and reversible GNOME touchpad settings.
    Touchpad {
        #[command(subcommand)]
        command: touchpad::Command,
    },
    /// Prints unified diagnostics (platform, compat matrix, touchpad, extension, modules).
    Diagnostics,
}

/// Lightweight, zero-background-thread module descriptor for on-demand/bridge subsystems.
struct StaticDescriptorModule {
    id: &'static str,
    display_name: &'static str,
    dependencies: &'static [&'static str],
    permissions: &'static [&'static str],
    status_message: &'static str,
}

impl Module for StaticDescriptorModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: self.id.to_string(),
            display_name: self.display_name.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            dependencies: self.dependencies.iter().map(|s| (*s).to_string()).collect(),
            permissions: self.permissions.iter().map(|s| (*s).to_string()).collect(),
            timeout_ms: 5_000,
        }
    }

    fn start(&self, _cancel: CancellationToken) -> BoxFuture<'_, ltk_core::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> BoxFuture<'_, ltk_core::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn health(&self) -> BoxFuture<'_, ModuleHealth> {
        let msg = self.status_message.to_string();
        Box::pin(async move {
            ModuleHealth {
                ok: true,
                message: msg,
            }
        })
    }
}

/// Real health telemetry module tracking daemon uptime and served IPC requests.
struct CoreHealthModule {
    started_at: Instant,
    requests_served: Arc<AtomicU64>,
}

impl Module for CoreHealthModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "core.health".to_string(),
            display_name: "Core Health Telemetry".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            dependencies: vec![],
            permissions: vec![],
            timeout_ms: 5_000,
        }
    }

    fn start(&self, _cancel: CancellationToken) -> BoxFuture<'_, ltk_core::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> BoxFuture<'_, ltk_core::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn health(&self) -> BoxFuture<'_, ModuleHealth> {
        let uptime_s = self.started_at.elapsed().as_secs();
        let reqs = self.requests_served.load(Ordering::Relaxed);
        Box::pin(async move {
            ModuleHealth {
                ok: true,
                message: format!("uptime={uptime_s}s ipc_requests={reqs}"),
            }
        })
    }
}

/// Real live file-search module backed by `ltk_search::LiveSearchService` (`inotify` + Tantivy).
struct LiveSearchModule {
    roots: Vec<PathBuf>,
    privacy: PrivacyConfig,
    enable_fulltext: bool,
    index_file: PathBuf,
    fulltext_dir: PathBuf,
    service: Arc<StdMutex<Option<LiveSearchService>>>,
}

impl Module for LiveSearchModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "search.index".to_string(),
            display_name: "Live File Search & Tantivy Index".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            dependencies: vec!["core.health".to_string()],
            permissions: vec!["filesystem:read:user-selected".to_string()],
            timeout_ms: 15_000,
        }
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, ltk_core::Result<()>> {
        let roots = self.roots.clone();
        let privacy = self.privacy.clone();
        let enable_ft = self.enable_fulltext;
        let idx_file = self.index_file.clone();
        let ft_dir = self.fulltext_dir.clone();
        let service_slot = Arc::clone(&self.service);

        Box::pin(async move {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let policy = SearchPolicy::from_roots(roots, &privacy);
            let ft_opt = enable_ft.then_some(ft_dir);
            let svc = tokio::task::spawn_blocking(move || {
                LiveSearchService::start(policy, idx_file, ft_opt)
            })
            .await
            .map_err(|e| ltk_core::CoreError::ModuleFailure {
                id: "search.index".to_string(),
                action: "start".to_string(),
                message: format!("start task failed: {e}"),
            })?
            .map_err(|e| ltk_core::CoreError::ModuleFailure {
                id: "search.index".to_string(),
                action: "start".to_string(),
                message: e.to_string(),
            })?;
            if let Ok(mut guard) = service_slot.lock() {
                *guard = Some(svc);
            }
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, ltk_core::Result<()>> {
        let service_slot = Arc::clone(&self.service);
        Box::pin(async move {
            if let Ok(mut guard) = service_slot.lock() {
                if let Some(mut svc) = guard.take() {
                    svc.stop();
                }
            }
            Ok(())
        })
    }

    fn health(&self) -> BoxFuture<'_, ModuleHealth> {
        let service_slot = Arc::clone(&self.service);
        Box::pin(async move {
            if let Ok(guard) = service_slot.lock() {
                if let Some(ref svc) = *guard {
                    let snap = svc.health_snapshot();
                    let ok = matches!(snap.state, IndexHealthState::Healthy);
                    let ft_str = snap
                        .fulltext_docs
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "disabled".to_string());
                    let err_part = snap
                        .last_error
                        .as_deref()
                        .map(|e| format!(" error={e}"))
                        .unwrap_or_default();
                    let offline_part = if snap.offline_roots.is_empty() {
                        String::new()
                    } else {
                        format!(" offline_roots={}", snap.offline_roots.len())
                    };
                    let msg = format!(
                        "state={:?} indexed={} fulltext_docs={} pending_sync={} lock={}{}{}",
                        snap.state,
                        snap.meta_entries,
                        ft_str,
                        snap.pending_sync,
                        snap.writer_lock_held,
                        offline_part,
                        err_part
                    );
                    ModuleHealth { ok, message: msg }
                } else {
                    ModuleHealth {
                        ok: false,
                        message: "stopped".to_string(),
                    }
                }
            } else {
                ModuleHealth {
                    ok: false,
                    message: "lock_error".to_string(),
                }
            }
        })
    }
}

/// Real clipboard history, text-expansion, and encrypted local storage module.
struct ClipboardModule {
    state_dir: PathBuf,
    policy: ClipboardPolicy,
    service: Arc<StdMutex<Option<Arc<ClipboardService>>>>,
}

impl Module for ClipboardModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: "clipboard.manager".to_string(),
            display_name: "Clipboard History & Text Expansion".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            dependencies: vec!["core.health".to_string()],
            permissions: vec!["clipboard:capability-gated".to_string()],
            timeout_ms: 10_000,
        }
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, ltk_core::Result<()>> {
        let state_dir = self.state_dir.clone();
        let policy = self.policy.clone();
        let slot = Arc::clone(&self.service);
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let open_policy = policy.clone();
            let svc = tokio::task::spawn_blocking(move || {
                ClipboardService::open_background(&state_dir, open_policy)
            })
            .await
            .map_err(|e| ltk_core::CoreError::ModuleFailure {
                id: "clipboard.manager".to_string(),
                action: "start".to_string(),
                message: format!("start task failed: {e}"),
            })?
            .map_err(|e| ltk_core::CoreError::ModuleFailure {
                id: "clipboard.manager".to_string(),
                action: "start".to_string(),
                message: e.to_string(),
            })?;
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(svc);
            }
            if policy.cleanup_interval_secs > 0 {
                let cleanup_slot = Arc::clone(&self.service);
                let mut cancel_wait = cancel.clone();
                let interval = std::time::Duration::from_secs(policy.cleanup_interval_secs.max(1));
                tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(interval);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    ticker.tick().await;
                    loop {
                        tokio::select! {
                            _ = cancel_wait.cancelled() => break,
                            _ = ticker.tick() => {
                                let slot = Arc::clone(&cleanup_slot);
                                let _ = tokio::task::spawn_blocking(move || {
                                    if let Ok(guard) = slot.lock() {
                                        if let Some(service) = guard.as_ref() {
                                            let _ = service.handle_request(ltk_clipboard::ClipboardRpcRequest::Cleanup);
                                        }
                                    }
                                }).await;
                            }
                        }
                    }
                });
            }
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, ltk_core::Result<()>> {
        let slot = Arc::clone(&self.service);
        Box::pin(async move {
            if let Ok(mut guard) = slot.lock() {
                let _ = guard.take();
            }
            Ok(())
        })
    }

    fn health(&self) -> BoxFuture<'_, ModuleHealth> {
        let slot = Arc::clone(&self.service);
        Box::pin(async move {
            if let Ok(guard) = slot.lock() {
                if let Some(ref svc) = *guard {
                    let h = svc.health_snapshot();
                    let ok = h.last_error.is_none();
                    let warn_part = if h.can_monitor {
                        String::new()
                    } else {
                        " monitor=unavailable".to_string()
                    };
                    let err_part = h
                        .last_error
                        .as_deref()
                        .map(|e| format!(" error={e}"))
                        .unwrap_or_default();
                    let msg = format!(
                        "backend={} active={} recycle={} snippets={} paused={} private={} foreground_apps={} enc={} lock={}{}{}",
                        h.backend,
                        h.active_items,
                        h.recycle_items,
                        h.snippet_count,
                        h.paused,
                        h.private_mode,
                        h.foreground_app_detection,
                        h.encrypted_at_rest,
                        h.writer_lock_held,
                        warn_part,
                        err_part
                    );
                    ModuleHealth { ok, message: msg }
                } else {
                    ModuleHealth {
                        ok: false,
                        message: "stopped".to_string(),
                    }
                }
            } else {
                ModuleHealth {
                    ok: false,
                    message: "lock_error".to_string(),
                }
            }
        })
    }
}

struct DaemonState {
    registry: ModuleRegistry,
    workers: BTreeMap<String, WorkerSupervisor>,
    worker_bin: PathBuf,
    search_service: Arc<StdMutex<Option<LiveSearchService>>>,
    state_dir: PathBuf,
    clipboard_service: Arc<StdMutex<Option<Arc<ClipboardService>>>>,
    shutdown: Arc<Notify>,
}

fn resolve_paths(cli: &Cli) -> Result<(AppPaths, PathBuf, PathBuf, PathBuf, PathBuf), String> {
    if let Some(ref rt) = cli.runtime_dir {
        if cli.portable.is_some() {
            return Err("--runtime-dir and --portable cannot be used together".to_string());
        }
        let paths = AppPaths::from_root(rt);
        let cfg = cli.config.clone().unwrap_or_else(|| rt.join("config.toml"));
        let sock = rt.join("daemon.sock");
        let lock = rt.join("daemon.lock");
        let state_dir = rt.join("state");
        return Ok((paths, cfg, sock, lock, state_dir));
    }

    let paths =
        AppPaths::resolve_with_portable(cli.portable.as_deref()).map_err(|e| e.to_string())?;
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let cfg = cli.config.clone().unwrap_or_else(|| paths.config_file());
    let sock = paths.socket_path();
    let lock = paths.lock_path();
    let state_dir = paths.state_dir.clone();
    Ok((paths, cfg, sock, lock, state_dir))
}

fn default_worker_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let candidate = parent.join("ltk-worker");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from("ltk-worker")
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(RedactingMakeWriter)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    if let Err(err) = dispatch(cli).await {
        error!(error = %err, "command failed");
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn dispatch(cli: Cli) -> Result<(), String> {
    let mut cfg_path = cli.config.clone();
    let mut portable_opt = cli.portable.clone();
    if (cli.config.is_some() || cli.portable.is_some())
        && matches!(
            cli.command,
            CliCommand::Window { .. } | CliCommand::Tray { .. } | CliCommand::ProbePlatform
        )
    {
        return Err(
            "--config/--portable are not supported for window, tray, or probe-platform subcommands"
                .to_string(),
        );
    }
    if cli.runtime_dir.is_some()
        && matches!(
            cli.command,
            CliCommand::Window { .. }
                | CliCommand::Tray { .. }
                | CliCommand::Desktop { .. }
                | CliCommand::Automation { .. }
                | CliCommand::Todo { .. }
                | CliCommand::Settings { .. }
                | CliCommand::Nearby { .. }
                | CliCommand::Touchpad { .. }
                | CliCommand::Diagnostics
                | CliCommand::ProbePlatform
        )
    {
        return Err(
            "--runtime-dir is only supported for daemon IPC commands (use --portable/--config for subcommands)"
                .to_string(),
        );
    }
    match cli.command {
        CliCommand::Window { command } => return window::dispatch(command).await,
        CliCommand::Tray { command } => return tray::dispatch(command).await,
        CliCommand::Desktop { command } => {
            return desktop::dispatch(command, cfg_path.as_ref(), portable_opt.as_ref()).await;
        }
        CliCommand::Automation { command } => {
            return automation::dispatch_automation(
                command,
                cfg_path.as_deref(),
                portable_opt.as_deref(),
            )
            .await;
        }
        CliCommand::Todo { command } => {
            return automation::dispatch_todo(
                command,
                cfg_path.as_deref(),
                portable_opt.as_deref(),
            )
            .await;
        }
        CliCommand::Settings { command } => {
            return settings::dispatch(command, cfg_path.as_ref(), portable_opt.as_ref());
        }
        CliCommand::Nearby { command } => {
            return nearby::dispatch(command, cfg_path.as_ref(), portable_opt.as_ref()).await;
        }
        CliCommand::Touchpad { command } => {
            return touchpad::dispatch(command, cfg_path.as_ref(), portable_opt.as_ref());
        }
        CliCommand::Diagnostics => {
            let paths = AppPaths::resolve_with_portable(portable_opt.as_deref())
                .map_err(|e| e.to_string())?;
            let config_path = cfg_path.unwrap_or_else(|| paths.config_file());
            let loaded = ConfigStore::new(&config_path)
                .load()
                .map_err(|e| e.to_string())?;
            let caps = probe_linux_capabilities();
            let bundled = {
                let candidate = PathBuf::from(
                    "/usr/share/linuxtoolkit/gnome-extension/linuxtoolkit@linuxtoolkit.local",
                );
                candidate.is_dir().then_some(candidate)
            };
            let compat = ltk_platform::build_compatibility_report(&caps, bundled.as_deref());
            let touchpad = ltk_platform::probe_touchpad_report();
            let kde_fonts = ltk_fonts::probe_kde_fonts(None);
            let cfg = &loaded.config;
            let mod_enabled = |id: &str, legacy: bool| -> bool {
                cfg.modules.get(id).map(|m| m.enabled).unwrap_or(legacy)
            };
            let payload = serde_json::json!({
                "app_version": env!("CARGO_PKG_VERSION"),
                "schema_version": cfg.schema_version,
                "portable": paths.portable,
                "general": cfg.general,
                "modules_config": {
                    "search.index": mod_enabled("search.index", false),
                    "clipboard.manager": mod_enabled("clipboard.manager", false),
                    "image.tools": mod_enabled("image.tools", false),
                    "fonts.manager": mod_enabled("fonts.manager", cfg.fonts.enabled),
                    "tray.enhanced": mod_enabled("tray.enhanced", cfg.tray.enabled),
                    "desktop.windows": mod_enabled("desktop.windows", false),
                    "input.gestures": mod_enabled("input.gestures", cfg.touchpad.enabled),
                    "automation.engine": mod_enabled("automation.engine", cfg.automation.enabled),
                    "nearby.mta": mod_enabled("nearby.mta", cfg.nearby.enabled),
                },
                "nearby_maintenance": {
                    "status": "maintenance",
                    "note": "C004/C008/C008-R02 completed; moved to maintenance mode; does not block toolkit development"
                },
                "platform": caps,
                "compatibility": compat,
                "touchpad": touchpad,
                "kde_fonts": kde_fonts,
                "ui_selection": current_ui_selection(),
            });
            let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
            println!("{text}");
            return Ok(());
        }
        _ => {}
    }
    let _ = (&mut cfg_path, &mut portable_opt);

    if matches!(cli.command, CliCommand::ProbePlatform) {
        let caps = probe_linux_capabilities();
        let bundled = {
            let candidate = PathBuf::from("desktop/gnome/linuxtoolkit@linuxtoolkit.local");
            candidate.is_dir().then_some(candidate)
        };
        let payload = serde_json::json!({
            "platform": &caps,
            "compatibility": ltk_platform::build_compatibility_report(&caps, bundled.as_deref()),
            "ui_selection": current_ui_selection(),
        });
        let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{text}");
        return Ok(());
    }

    let (app_paths, config_path, socket_path, lock_path, state_dir) = resolve_paths(&cli)?;

    match cli.command {
        CliCommand::Run { worker_bin } => {
            run_daemon(
                app_paths,
                config_path,
                socket_path,
                lock_path,
                state_dir,
                worker_bin.unwrap_or_else(default_worker_bin),
            )
            .await
        }
        CliCommand::Ping => {
            print_response(send_request(&socket_path, IpcCommand::Ping, 3_000).await)
        }
        CliCommand::Status => {
            print_response(send_request(&socket_path, IpcCommand::GetStatus, 3_000).await)
        }
        CliCommand::StartModule { module_id } => print_response(
            send_request(&socket_path, IpcCommand::StartModule { module_id }, 16_000).await,
        ),
        CliCommand::StopModule { module_id } => print_response(
            send_request(&socket_path, IpcCommand::StopModule { module_id }, 16_000).await,
        ),
        CliCommand::Search {
            query,
            mode,
            offset,
            limit,
        } => print_search_response(
            send_request(
                &socket_path,
                IpcCommand::SearchFiles {
                    query,
                    mode,
                    offset,
                    limit,
                },
                5_000,
            )
            .await,
        ),
        CliCommand::Rescan => {
            print_response(send_request(&socket_path, IpcCommand::TriggerRescan, 15_000).await)
        }
        CliCommand::SearchHealth => {
            print_response(send_request(&socket_path, IpcCommand::GetSearchHealth, 5_000).await)
        }
        CliCommand::ClipboardHealth => {
            print_response(send_request(&socket_path, IpcCommand::GetClipboardHealth, 5_000).await)
        }
        CliCommand::SpawnWorker {
            worker_name,
            fail_immediately,
        } => print_response(
            send_request(
                &socket_path,
                IpcCommand::SpawnWorker {
                    worker_name,
                    fail_immediately,
                },
                5_000,
            )
            .await,
        ),
        CliCommand::StopWorker { worker_name } => print_response(
            send_request(&socket_path, IpcCommand::StopWorker { worker_name }, 5_000).await,
        ),
        CliCommand::Shutdown => {
            print_response(send_request(&socket_path, IpcCommand::Shutdown, 3_000).await)
        }
        CliCommand::ProbePlatform
        | CliCommand::Window { .. }
        | CliCommand::Tray { .. }
        | CliCommand::Desktop { .. }
        | CliCommand::Automation { .. }
        | CliCommand::Todo { .. }
        | CliCommand::Settings { .. }
        | CliCommand::Nearby { .. }
        | CliCommand::Touchpad { .. }
        | CliCommand::Diagnostics => Ok(()),
    }
}

fn print_search_response(res: ltk_ipc::Result<ResponseEnvelope>) -> Result<(), String> {
    let env = res.map_err(|e| e.to_string())?;
    match &env.response {
        Response::SearchData { json } if is_legacy_search_result_json(json) => {
            print_response(Ok(env))
        }
        Response::SearchData { .. } => Err("invalid daemon search result JSON".to_string()),
        Response::Error { code, .. } if code == "search_serialization_failed" => Err(
            "daemon search result cannot be serialized as JSON (search_serialization_failed)"
                .to_string(),
        ),
        Response::Error { message, .. } => Err(message.clone()),
        _ => Err("unexpected daemon response to SearchFiles".to_string()),
    }
}

fn print_response(res: ltk_ipc::Result<ResponseEnvelope>) -> Result<(), String> {
    let env = res.map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

async fn run_daemon(
    app_paths: AppPaths,
    config_path: PathBuf,
    socket_path: PathBuf,
    lock_path: PathBuf,
    state_dir: PathBuf,
    worker_bin: PathBuf,
) -> Result<(), String> {
    let _lock = SingleInstanceLock::acquire(&lock_path).map_err(|e| e.to_string())?;

    let store = ConfigStore::new(&config_path);
    let report = store.load().map_err(|e| e.to_string())?;
    if let Some(prev) = report.migrated_from {
        info!(from = prev, backup = ?report.backup_path, "migrated configuration schema");
    }

    let requests_served = Arc::new(AtomicU64::new(0));
    let search_service = Arc::new(StdMutex::new(None));
    let clipboard_service = Arc::new(StdMutex::new(None));
    let clipboard_policy =
        ClipboardPolicy::from_config(&report.config.clipboard, &report.config.privacy);
    let roots: Vec<PathBuf> = report
        .config
        .search
        .authorized_roots
        .iter()
        .map(PathBuf::from)
        .collect();

    let mut registry = ModuleRegistry::new();
    registry
        .register(Arc::new(CoreHealthModule {
            started_at: Instant::now(),
            requests_served: Arc::clone(&requests_served),
        }))
        .map_err(|e| e.to_string())?;
    registry
        .register(Arc::new(LiveSearchModule {
            roots,
            privacy: report.config.privacy.clone(),
            enable_fulltext: report.config.search.enable_fulltext,
            index_file: state_dir.join("search-index.json"),
            fulltext_dir: state_dir.join("tantivy"),
            service: Arc::clone(&search_service),
        }))
        .map_err(|e| e.to_string())?;
    registry
        .register(Arc::new(ClipboardModule {
            state_dir: state_dir.join("clipboard"),
            policy: clipboard_policy,
            service: Arc::clone(&clipboard_service),
        }))
        .map_err(|e| e.to_string())?;
    let nearby_service = Arc::new(ltk_nearby::NearbyService::new(
        app_paths,
        report.config.nearby.clone(),
    ));
    registry
        .register(Arc::new(ltk_nearby::NearbyModule::new(nearby_service)))
        .map_err(|e| e.to_string())?;
    registry
        .register(Arc::new(ltk_fonts::FontsModule))
        .map_err(|e| e.to_string())?;
    for module in [
        StaticDescriptorModule {
            id: "image.tools",
            display_name: "Screenshot, Preview, OCR & Translation (on-demand)",
            dependencies: &["core.health"],
            permissions: &["portal:screenshot", "portal:screencast"],
            status_message: "on-demand utility (ltk-image)",
        },
        StaticDescriptorModule {
            id: "tray.enhanced",
            display_name: "System Tray Enhancement (SNI/AppIndicator)",
            dependencies: &["core.health"],
            permissions: &["dbus:session:StatusNotifier"],
            status_message: "managed by ltk-daemon desktop/tray",
        },
        StaticDescriptorModule {
            id: "desktop.windows",
            display_name: "Window Tiling & Shortcuts (GNOME bridge)",
            dependencies: &["core.health"],
            permissions: &["dbus:session:org.gnome.Shell"],
            status_message: "optional GNOME 46 bridge extension",
        },
        StaticDescriptorModule {
            id: "input.gestures",
            display_name: "Touchpad & Gesture Enhancement",
            dependencies: &["core.health"],
            permissions: &["gsettings:touchpad", "sysfs:read-only"],
            status_message: "opt-in reversible settings & gesture rules",
        },
        StaticDescriptorModule {
            id: "automation.engine",
            display_name: "Workflow Automation & Todos (on-demand)",
            dependencies: &["core.health"],
            permissions: &["filesystem:explicit-grant", "lua:sandbox"],
            status_message: "on-demand DAG runner & local todos",
        },
    ] {
        registry
            .register(Arc::new(module))
            .map_err(|e| e.to_string())?;
    }
    registry
        .validate_dependencies()
        .map_err(|e| e.to_string())?;

    // Auto-start only explicitly enabled modules from config (reconciling top-level flags).
    let mut startup_enabled = std::collections::BTreeSet::new();
    for (module_id, cfg) in &report.config.modules {
        if cfg.enabled {
            startup_enabled.insert(module_id.as_str());
        }
    }
    if report.config.nearby.enabled
        && report
            .config
            .modules
            .get("nearby.mta")
            .map(|m| m.enabled)
            .unwrap_or(true)
    {
        startup_enabled.insert("nearby.mta");
    }
    if report.config.fonts.enabled
        && report
            .config
            .modules
            .get("fonts.manager")
            .map(|m| m.enabled)
            .unwrap_or(true)
    {
        startup_enabled.insert("fonts.manager");
    }
    for module_id in startup_enabled {
        if let Err(err) = registry.start_module(module_id).await {
            warn!(module = %module_id, error = %err, "auto-start module failed; continuing isolated");
        }
    }

    let listener = bind_private_socket(&socket_path).map_err(|e| e.to_string())?;
    let shutdown = Arc::new(Notify::new());
    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));
    let state = Arc::new(Mutex::new(DaemonState {
        registry,
        workers: BTreeMap::new(),
        worker_bin,
        search_service,
        state_dir,
        clipboard_service,
        shutdown: Arc::clone(&shutdown),
    }));

    info!(
        pid = std::process::id(),
        socket = %socket_path.display(),
        protocol_version = PROTOCOL_VERSION,
        max_connections = MAX_IPC_CONNECTIONS,
        "ltk-daemon ready"
    );

    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, _)) => {
                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            warn!("IPC connection limit reached; dropping incoming connection");
                            drop(stream);
                            continue;
                        };
                        let st = Arc::clone(&state);
                        let req_ctr = Arc::clone(&requests_served);
                        tokio::spawn(async move {
                            let _permit = permit;
                            req_ctr.fetch_add(1, Ordering::Relaxed);
                            if let Err(err) = handle_client(stream, st).await {
                                warn!(error = %err, "IPC client session rejected or timed out");
                            }
                        });
                    }
                    Err(err) => {
                        error!(error = %err, "IPC accept failed");
                    }
                }
            }
            _ = shutdown.notified() => {
                info!("graceful shutdown requested via IPC");
                break;
            }
            _ = tokio::signal::ctrl_c() => {
                info!("SIGINT received, shutting down");
                break;
            }
            _ = wait_sigterm() => {
                info!("SIGTERM received, shutting down");
                break;
            }
        }
    }

    let mut guard = state.lock().await;
    for err in guard.registry.stop_all().await {
        warn!(error = %err, "module stop error during shutdown");
    }
    let worker_names: Vec<String> = guard.workers.keys().cloned().collect();
    for name in worker_names {
        if let Some(sup) = guard.workers.get_mut(&name) {
            let _ = sup.stop().await;
        }
    }
    if let Ok(mut slot) = guard.search_service.lock() {
        if let Some(mut svc) = slot.take() {
            svc.stop();
        }
    }
    if let Ok(mut slot) = guard.clipboard_service.lock() {
        let _ = slot.take();
    }
    drop(guard);

    let _ = std::fs::remove_file(&socket_path);
    info!("ltk-daemon stopped cleanly");
    Ok(())
}

async fn wait_sigterm() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sig) = signal(SignalKind::terminate()) {
            let _ = sig.recv().await;
            return;
        }
    }
    std::future::pending::<()>().await;
}

async fn handle_client(
    mut stream: UnixStream,
    state: Arc<Mutex<DaemonState>>,
) -> ltk_ipc::Result<()> {
    let req: RequestEnvelope =
        tokio::time::timeout(IPC_READ_TIMEOUT, read_frame(&mut stream, PROTOCOL_VERSION))
            .await
            .map_err(|_| ltk_ipc::IpcError::Timeout {
                timeout_ms: IPC_READ_TIMEOUT.as_millis() as u64,
            })??;

    let response = if req.protocol_version != PROTOCOL_VERSION {
        Response::Error {
            code: "version_mismatch".to_string(),
            message: format!(
                "expected protocol_version {PROTOCOL_VERSION}, got {}",
                req.protocol_version
            ),
        }
    } else {
        execute_command(req.command, state).await
    };

    let env = ResponseEnvelope {
        id: req.id,
        protocol_version: PROTOCOL_VERSION,
        response,
    };
    tokio::time::timeout(
        IPC_WRITE_TIMEOUT,
        write_frame(&mut stream, PROTOCOL_VERSION, &env),
    )
    .await
    .map_err(|_| ltk_ipc::IpcError::Timeout {
        timeout_ms: IPC_WRITE_TIMEOUT.as_millis() as u64,
    })??;
    Ok(())
}

async fn launcher_response(
    operation: impl FnOnce() -> Result<Response, String> + Send + 'static,
) -> Response {
    let result = tokio::task::spawn_blocking(operation)
        .await
        .map_err(|err| err.to_string())
        .and_then(|result| result);
    match result {
        Ok(response)
            if serde_json::to_vec(&response)
                .is_ok_and(|bytes| bytes.len() < ltk_ipc::MAX_FRAME_BYTES / 2) =>
        {
            response
        }
        Ok(_) => Response::Error {
            code: "launcher_response_too_large".into(),
            message: "Search results exceed the IPC limit. Use a more specific query.".into(),
        },
        Err(message) => Response::Error {
            code: "launcher_request_failed".into(),
            message,
        },
    }
}

fn launcher_items<T: serde::Serialize>(
    items: impl IntoIterator<Item = T>,
) -> Result<Vec<serde_json::Value>, String> {
    items
        .into_iter()
        .take(ltk_search::MAX_SEARCH_LIMIT)
        .map(|item| serde_json::to_value(item).map_err(|err| err.to_string()))
        .collect()
}

async fn execute_command(cmd: IpcCommand, state: Arc<Mutex<DaemonState>>) -> Response {
    match cmd {
        IpcCommand::Ping => Response::Pong {
            pid: std::process::id(),
            protocol_version: PROTOCOL_VERSION,
        },
        IpcCommand::GetStatus => {
            let mut guard = state.lock().await;
            let modules = guard.registry.snapshots();
            let workers = guard
                .workers
                .values_mut()
                .map(|sup| {
                    let st = sup.state();
                    let (label, pid) = match st {
                        WorkerState::Stopped => ("stopped".to_string(), None),
                        WorkerState::Running { pid } => ("running".to_string(), Some(pid)),
                        WorkerState::CircuitOpen => ("circuit_open".to_string(), None),
                    };
                    WorkerSnapshot {
                        name: sup.name().to_string(),
                        state: label,
                        pid,
                        restarts: sup.restart_count(),
                    }
                })
                .collect();
            Response::Status {
                pid: std::process::id(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                protocol_version: PROTOCOL_VERSION,
                modules,
                workers,
            }
        }
        IpcCommand::StartModule { module_id } => {
            let mut guard = state.lock().await;
            match guard.registry.start_module(&module_id).await {
                Ok(()) => Response::Ok {
                    message: format!("module '{module_id}' started"),
                },
                Err(err) => Response::Error {
                    code: "module_start_failed".to_string(),
                    message: err.to_string(),
                },
            }
        }
        IpcCommand::StopModule { module_id } => {
            let mut guard = state.lock().await;
            match guard.registry.stop_module(&module_id).await {
                Ok(()) => Response::Ok {
                    message: format!("module '{module_id}' stopped"),
                },
                Err(err) => Response::Error {
                    code: "module_stop_failed".to_string(),
                    message: err.to_string(),
                },
            }
        }
        IpcCommand::SearchFiles {
            query,
            mode,
            offset,
            limit,
        } => {
            let parsed_mode = match mode.as_str() {
                "filename" => SearchMode::Filename,
                "path" => SearchMode::Path,
                "fuzzy" => SearchMode::Fuzzy,
                "content" => SearchMode::Content,
                other => {
                    return Response::Error {
                        code: "invalid_mode".to_string(),
                        message: format!("invalid search mode: {other}"),
                    };
                }
            };
            let guard = state.lock().await;
            let svc_slot = Arc::clone(&guard.search_service);
            drop(guard);

            let res = tokio::task::spawn_blocking(move || {
                if let Ok(slot) = svc_slot.lock() {
                    if let Some(ref svc) = *slot {
                        if let Ok(idx) = svc.index.read() {
                            execute_query_with_fulltext(
                                &idx,
                                svc.fulltext.as_deref(),
                                &svc.policy,
                                &SearchQuery {
                                    text: query,
                                    mode: parsed_mode,
                                    offset,
                                    limit: Some(limit),
                                    timeout_ms: 2_000,
                                },
                                None,
                            )
                            .map_err(|e| e.to_string())
                        } else {
                            Err("search index lock poisoned".to_string())
                        }
                    } else {
                        Err("module 'search.index' is not running".to_string())
                    }
                } else {
                    Err("search service lock poisoned".to_string())
                }
            })
            .await
            .unwrap_or_else(|e| Err(format!("search worker task failed: {e}")));

            match res {
                Ok(data) => match serde_json::to_string(&data) {
                    Ok(json) => Response::SearchData { json },
                    Err(_) => Response::Error {
                        code: "search_serialization_failed".to_string(),
                        message: "search result cannot be serialized as JSON".to_string(),
                    },
                },
                Err(message) => Response::Error {
                    code: "search_failed".to_string(),
                    message,
                },
            }
        }
        IpcCommand::TriggerRescan => {
            let guard = state.lock().await;
            let svc_slot = Arc::clone(&guard.search_service);
            drop(guard);
            let res = tokio::task::spawn_blocking(move || {
                if let Ok(slot) = svc_slot.lock() {
                    if let Some(ref svc) = *slot {
                        svc.trigger_rescan().map_err(|e| e.to_string())
                    } else {
                        Err("module 'search.index' is not running".to_string())
                    }
                } else {
                    Err("search service lock poisoned".to_string())
                }
            })
            .await
            .unwrap_or_else(|e| Err(format!("rescan worker task failed: {e}")));
            match res {
                Ok(stats) => Response::SearchData {
                    json: serde_json::to_string(&stats).unwrap_or_else(|_| "{}".to_string()),
                },
                Err(message) => Response::Error {
                    code: "rescan_failed".to_string(),
                    message,
                },
            }
        }
        IpcCommand::GetSearchHealth => {
            let guard = state.lock().await;
            let svc_slot = Arc::clone(&guard.search_service);
            drop(guard);
            let res = if let Ok(slot) = svc_slot.lock() {
                if let Some(ref svc) = *slot {
                    Ok(svc.health_snapshot())
                } else {
                    Err("module 'search.index' is not running".to_string())
                }
            } else {
                Err("search service lock poisoned".to_string())
            };
            match res {
                Ok(snap) => Response::SearchData {
                    json: serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string()),
                },
                Err(message) => Response::Error {
                    code: "health_unavailable".to_string(),
                    message,
                },
            }
        }
        IpcCommand::ListApps { query, limit } => {
            launcher_response(move || {
                let apps = ltk_search::scan_desktop_entries(&ltk_search::xdg_application_dirs());
                let items =
                    launcher_items(ltk_search::search_desktop_entries(&apps, &query, limit))?;
                Ok(Response::AppEntries { items })
            })
            .await
        }
        IpcCommand::ListCommands { query } => {
            let path = state.lock().await.state_dir.join("commands.json");
            launcher_response(move || {
                let commands =
                    ltk_search::CommandStore::load(&path).map_err(|err| err.to_string())?;
                let query = query.to_lowercase();
                let items = launcher_items(commands.commands.values().filter(|item| {
                    item.title.to_lowercase().contains(&query)
                        || item.id.to_lowercase().contains(&query)
                }))?;
                Ok(Response::CommandEntries { items })
            })
            .await
        }
        IpcCommand::ListBookmarks { query } => {
            let path = state.lock().await.state_dir.join("bookmarks.json");
            launcher_response(move || {
                let bookmarks =
                    ltk_search::BookmarkStore::load(&path).map_err(|err| err.to_string())?;
                let query = query.to_lowercase();
                let items = launcher_items(bookmarks.bookmarks.values().filter(|item| {
                    item.title.to_lowercase().contains(&query)
                        || item.id.to_lowercase().contains(&query)
                }))?;
                Ok(Response::BookmarkEntries { items })
            })
            .await
        }
        IpcCommand::PreviewFile { path } => {
            let slot = Arc::clone(&state.lock().await.search_service);
            launcher_response(move || {
                let policy = slot
                    .lock()
                    .map_err(|_| "search service lock poisoned")?
                    .as_ref()
                    .ok_or("module 'search.index' is not running")?
                    .policy
                    .clone();
                let preview =
                    ltk_search::preview_file(&policy, std::path::Path::new(&path), 32 * 1024)
                        .map_err(|err| err.to_string())?;
                Ok(Response::FilePreview {
                    path: preview.path.to_string_lossy().into_owned(),
                    content: preview.content,
                    truncated: preview.truncated,
                })
            })
            .await
        }
        IpcCommand::ClipboardCall { request_json } => {
            let req: ClipboardRpcRequest = match serde_json::from_str(&request_json) {
                Ok(r) => r,
                Err(e) => {
                    return Response::Error {
                        code: "invalid_request".to_string(),
                        message: format!("invalid clipboard request JSON: {e}"),
                    };
                }
            };
            let guard = state.lock().await;
            let svc_slot = Arc::clone(&guard.clipboard_service);
            drop(guard);
            let res = tokio::task::spawn_blocking(move || {
                if let Ok(slot) = svc_slot.lock() {
                    if let Some(ref svc) = *slot {
                        Ok(svc.handle_request(req))
                    } else {
                        Err("module 'clipboard.manager' is not running".to_string())
                    }
                } else {
                    Err("clipboard service lock poisoned".to_string())
                }
            })
            .await
            .unwrap_or_else(|e| Err(format!("clipboard worker task failed: {e}")));
            match res {
                Ok(reply) => {
                    let json = serde_json::to_string(&reply).unwrap_or_else(|_| "{}".to_string());
                    if json.len() > ltk_ipc::MAX_FRAME_BYTES / 2 {
                        Response::Error {
                            code: "clipboard_frame_too_large".to_string(),
                            message: "clipboard response exceeds IPC frame limit; use --standalone or CLI export".to_string(),
                        }
                    } else {
                        Response::ClipboardData { json }
                    }
                }
                Err(message) => Response::Error {
                    code: "clipboard_unavailable".to_string(),
                    message,
                },
            }
        }
        IpcCommand::GetClipboardHealth => {
            let guard = state.lock().await;
            let svc_slot = Arc::clone(&guard.clipboard_service);
            drop(guard);
            let res = tokio::task::spawn_blocking(move || {
                if let Ok(slot) = svc_slot.lock() {
                    if let Some(ref svc) = *slot {
                        Ok(svc.health_snapshot())
                    } else {
                        Err("module 'clipboard.manager' is not running".to_string())
                    }
                } else {
                    Err("clipboard service lock poisoned".to_string())
                }
            })
            .await
            .unwrap_or_else(|e| Err(format!("clipboard health task failed: {e}")));
            match res {
                Ok(snap) => Response::ClipboardData {
                    json: serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string()),
                },
                Err(message) => Response::Error {
                    code: "clipboard_health_unavailable".to_string(),
                    message,
                },
            }
        }
        IpcCommand::SpawnWorker {
            worker_name,
            fail_immediately,
        } => {
            let mut guard = state.lock().await;
            let worker_bin = guard.worker_bin.clone();
            let mut args = vec!["--name".to_string(), worker_name.clone()];
            if fail_immediately {
                args.push("--fail-immediately".to_string());
            }
            let sup = guard.workers.entry(worker_name.clone()).or_insert_with(|| {
                WorkerSupervisor::new(WorkerSpec {
                    name: worker_name.clone(),
                    program: worker_bin,
                    args,
                    policy: RestartPolicy::default(),
                })
            });
            match sup.spawn() {
                Ok(pid) => Response::Ok {
                    message: format!("worker '{worker_name}' running (pid={pid})"),
                },
                Err(err) => Response::Error {
                    code: "worker_spawn_failed".to_string(),
                    message: err.to_string(),
                },
            }
        }
        IpcCommand::StopWorker { worker_name } => {
            let mut guard = state.lock().await;
            if let Some(sup) = guard.workers.get_mut(&worker_name) {
                if let Err(err) = sup.stop().await {
                    return Response::Error {
                        code: "worker_stop_failed".to_string(),
                        message: err.to_string(),
                    };
                }
                guard.workers.remove(&worker_name);
            }
            Response::Ok {
                message: format!("worker '{worker_name}' stopped"),
            }
        }
        IpcCommand::Shutdown => {
            let guard = state.lock().await;
            guard.shutdown.notify_one();
            Response::Ok {
                message: "shutdown scheduled".to_string(),
            }
        }
    }
}
