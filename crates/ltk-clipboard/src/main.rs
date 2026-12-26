//! `ltk-clipboard` CLI control tool supporting daemon-IPC authority mode and standalone mode.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use ltk_clipboard::{
    probe_clipboard_backend, ClipboardKind, ClipboardPolicy, ClipboardRpcRequest,
    ClipboardRpcResponse, ClipboardService, ExpansionContext, HistoryQuery, Snippet, TriggerKind,
};
use ltk_core::{AppPaths, RedactingMakeWriter};
use ltk_ipc::{send_request, Command as IpcCommand, Response};
use std::path::PathBuf;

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
    /// Prints clipboard health, encryption, backend, and warning telemetry.
    Health,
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
    },
    /// Marks or unmarks an item as favorite.
    Favorite {
        /// Item ID.
        id: u64,
        /// Remove favorite mark instead of setting it.
        #[arg(long)]
        off: bool,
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

    let req = build_rpc_request(cli.command)?;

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
        let env = send_request(&sock, IpcCommand::ClipboardCall { request_json: json }, 10_000)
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
        let state_dir = match cli.state_dir {
            Some(dir) => dir,
            None => AppPaths::resolve().map_err(|e| e.to_string())?.state_dir,
        };
        let svc =
            ClipboardService::open(&state_dir, ClipboardPolicy::default()).map_err(|e| e.to_string())?;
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

fn build_rpc_request(cmd: Cmd) -> Result<ClipboardRpcRequest, String> {
    Ok(match cmd {
        Cmd::Probe => ClipboardRpcRequest::Probe,
        Cmd::Health => ClipboardRpcRequest::Health,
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
                return Err(format!("refusing non-regular or symlink image path: {}", path.display()));
            }
            let max_bytes = ClipboardPolicy::default().max_item_bytes;
            if meta.len() as usize > max_bytes {
                return Err(format!(
                    "image file {} bytes exceeds max_item_bytes {}",
                    meta.len(),
                    max_bytes
                ));
            }
            let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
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
                },
            }
        }
        Cmd::Favorite { id, off } => ClipboardRpcRequest::SetFavorite { id, favorite: !off },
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
        Cmd::Pause => ClipboardRpcRequest::Pause,
        Cmd::Resume => ClipboardRpcRequest::Resume,
        Cmd::ExcludeApp { app_id } => ClipboardRpcRequest::ExcludeApp { app_id },
        Cmd::RevokeApp { app_id } => ClipboardRpcRequest::RevokeApp { app_id },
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
