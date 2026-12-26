//! Core daemon, module lifecycle coordinator, worker supervisor, and CLI control plane.

use clap::{Parser, Subcommand};
use ltk_core::module::{BoxFuture, CancellationToken, Module, ModuleDescriptor, ModuleRegistry};
use ltk_core::supervisor::{RestartPolicy, WorkerSpec, WorkerState, WorkerSupervisor};
use ltk_core::{AppPaths, ConfigStore, RedactingMakeWriter, SingleInstanceLock};
use ltk_ipc::{
    bind_private_socket, read_frame, send_request, write_frame, Command as IpcCommand,
    RequestEnvelope, Response, ResponseEnvelope, WorkerSnapshot, PROTOCOL_VERSION,
};
use ltk_platform::probe_linux_capabilities;
use ltk_ui::current_ui_selection;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::UnixStream;
use tokio::sync::{Mutex, Notify};
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(name = "ltk-daemon", about = "LinuxToolKit core daemon and control CLI")]
struct Cli {
    /// Override runtime directory (useful for isolated tests).
    #[arg(long, global = true)]
    runtime_dir: Option<PathBuf>,

    /// Override config file path.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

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
}

struct StubModule {
    descriptor: ModuleDescriptor,
}

impl StubModule {
    fn new(id: &str, display_name: &str, deps: &[&str], perms: &[&str]) -> Self {
        Self {
            descriptor: ModuleDescriptor {
                id: id.to_string(),
                display_name: display_name.to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                dependencies: deps.iter().map(|s| (*s).to_string()).collect(),
                permissions: perms.iter().map(|s| (*s).to_string()).collect(),
                timeout_ms: 5_000,
            },
        }
    }
}

impl Module for StubModule {
    fn descriptor(&self) -> ModuleDescriptor {
        self.descriptor.clone()
    }

    fn start(&self, mut cancel: CancellationToken) -> BoxFuture<'_, ltk_core::Result<()>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let _ = &mut cancel;
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, ltk_core::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

struct DaemonState {
    registry: ModuleRegistry,
    workers: BTreeMap<String, WorkerSupervisor>,
    worker_bin: PathBuf,
    shutdown: Arc<Notify>,
}

fn resolve_paths(cli: &Cli) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    if let Some(ref rt) = cli.runtime_dir {
        let cfg = cli
            .config
            .clone()
            .unwrap_or_else(|| rt.join("config.toml"));
        let sock = rt.join("daemon.sock");
        let lock = rt.join("daemon.lock");
        return Ok((cfg, sock, lock));
    }

    let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let cfg = cli.config.clone().unwrap_or_else(|| paths.config_file());
    Ok((cfg, paths.socket_path(), paths.lock_path()))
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
    if matches!(cli.command, CliCommand::ProbePlatform) {
        let payload = serde_json::json!({
            "platform": probe_linux_capabilities(),
            "ui_selection": current_ui_selection(),
        });
        let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{text}");
        return Ok(());
    }

    let (config_path, socket_path, lock_path) = resolve_paths(&cli)?;

    match cli.command {
        CliCommand::Run { worker_bin } => {
            run_daemon(
                config_path,
                socket_path,
                lock_path,
                worker_bin.unwrap_or_else(default_worker_bin),
            )
            .await
        }
        CliCommand::Ping => print_response(send_request(&socket_path, IpcCommand::Ping, 3_000).await),
        CliCommand::Status => {
            print_response(send_request(&socket_path, IpcCommand::GetStatus, 3_000).await)
        }
        CliCommand::StartModule { module_id } => print_response(
            send_request(&socket_path, IpcCommand::StartModule { module_id }, 6_000).await,
        ),
        CliCommand::StopModule { module_id } => print_response(
            send_request(&socket_path, IpcCommand::StopModule { module_id }, 6_000).await,
        ),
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
        CliCommand::ProbePlatform => Ok(()),
    }
}

fn print_response(res: ltk_ipc::Result<ResponseEnvelope>) -> Result<(), String> {
    let env = res.map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

async fn run_daemon(
    config_path: PathBuf,
    socket_path: PathBuf,
    lock_path: PathBuf,
    worker_bin: PathBuf,
) -> Result<(), String> {
    let _lock = SingleInstanceLock::acquire(&lock_path).map_err(|e| e.to_string())?;

    let store = ConfigStore::new(&config_path);
    let report = store.load().map_err(|e| e.to_string())?;
    if let Some(prev) = report.migrated_from {
        info!(from = prev, backup = ?report.backup_path, "migrated configuration schema");
    }

    let mut registry = ModuleRegistry::new();
    registry
        .register(Arc::new(StubModule::new(
            "core.health",
            "Core Health Monitor",
            &[],
            &[],
        )))
        .map_err(|e| e.to_string())?;
    registry
        .register(Arc::new(StubModule::new(
            "search.index",
            "File Search & Index (placeholder)",
            &["core.health"],
            &["filesystem:read:user-selected"],
        )))
        .map_err(|e| e.to_string())?;
    registry
        .register(Arc::new(StubModule::new(
            "clipboard.history",
            "Clipboard History (placeholder)",
            &["core.health"],
            &["portal:clipboard"],
        )))
        .map_err(|e| e.to_string())?;
    registry
        .validate_dependencies()
        .map_err(|e| e.to_string())?;

    // Auto-start only explicitly enabled modules from config.
    for (module_id, cfg) in &report.config.modules {
        if cfg.enabled {
            if let Err(err) = registry.start_module(module_id).await {
                warn!(module = %module_id, error = %err, "auto-start module failed; continuing isolated");
            }
        }
    }

    let listener = bind_private_socket(&socket_path).map_err(|e| e.to_string())?;
    let shutdown = Arc::new(Notify::new());
    let state = Arc::new(Mutex::new(DaemonState {
        registry,
        workers: BTreeMap::new(),
        worker_bin,
        shutdown: Arc::clone(&shutdown),
    }));

    info!(
        pid = std::process::id(),
        socket = %socket_path.display(),
        protocol_version = PROTOCOL_VERSION,
        "ltk-daemon ready"
    );

    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            if let Err(err) = handle_client(stream, st).await {
                                warn!(error = %err, "IPC client session rejected or failed");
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

    // Ensure zero lingering modules or worker processes on shutdown.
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

async fn handle_client(mut stream: UnixStream, state: Arc<Mutex<DaemonState>>) -> ltk_ipc::Result<()> {
    let req: RequestEnvelope = read_frame(&mut stream, PROTOCOL_VERSION).await?;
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
    write_frame(&mut stream, PROTOCOL_VERSION, &env).await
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
