//! CLI and local stdio MCP entry point for LinuxToolKit file search and app launcher.

use clap::{Parser, Subcommand};
use ltk_core::{PrivacyConfig, RedactingMakeWriter};
use ltk_search::{
    execute_query, preview_file, run_stdio_server, scan_desktop_entries, search_desktop_entries,
    FileIndex, SearchMode, SearchPolicy, SearchQuery,
};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "ltk-search", about = "Local file search, launcher, and stdio MCP server")]
struct Cli {
    /// Authorized root directory (repeatable).
    #[arg(long = "root", global = true)]
    roots: Vec<PathBuf>,

    /// Optional persisted index file path.
    #[arg(long, global = true)]
    index_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Scans authorized roots and optionally persists the index atomically.
    Index,
    /// Executes a query across the indexed roots.
    Query {
        /// Search text.
        text: String,
        /// Matching mode (`filename`, `path`, `fuzzy`, `content`).
        #[arg(long, default_value = "fuzzy")]
        mode: String,
        /// Pagination offset.
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Max results returned.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Lists matching desktop applications (never executes automatically).
    Apps {
        /// Optional search filter.
        #[arg(default_value = "")]
        query: String,
        /// Max entries returned.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Safely previews a file inside authorized roots.
    Preview {
        /// Target file path.
        path: PathBuf,
        /// Max bytes read.
        #[arg(long, default_value_t = 4096)]
        max_bytes: usize,
    },
    /// Runs local stdio JSON-RPC 2.0 MCP server (no network ports).
    McpStdio,
}

fn default_app_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/usr/share/applications")];
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/applications"));
    }
    dirs
}

fn load_index(index_file: Option<&PathBuf>, policy: &SearchPolicy) -> Result<FileIndex, String> {
    if let Some(path) = index_file {
        let (idx, _) = FileIndex::load_or_recover(path, policy).map_err(|e| e.to_string())?;
        Ok(idx)
    } else {
        let mut idx = FileIndex::new();
        idx.scan_roots(policy, None).map_err(|e| e.to_string())?;
        Ok(idx)
    }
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
    let policy = SearchPolicy::from_roots(cli.roots.clone(), &PrivacyConfig::default());

    match cli.command {
        Cmd::Index => {
            let mut idx = FileIndex::new();
            let stats = idx.scan_roots(&policy, None).map_err(|e| e.to_string())?;
            if let Some(ref path) = cli.index_file {
                idx.save_atomic(path).map_err(|e| e.to_string())?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&stats).map_err(|e| e.to_string())?
            );
        }
        Cmd::Query {
            text,
            mode,
            offset,
            limit,
        } => {
            let idx = load_index(cli.index_file.as_ref(), &policy)?;
            let parsed_mode = match mode.as_str() {
                "filename" => SearchMode::Filename,
                "path" => SearchMode::Path,
                "content" => SearchMode::Content,
                _ => SearchMode::Fuzzy,
            };
            let res = execute_query(
                &idx,
                &policy,
                &SearchQuery {
                    text,
                    mode: parsed_mode,
                    offset,
                    limit: Some(limit),
                    timeout_ms: 2_000,
                },
                None,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
        }
        Cmd::Apps { query, limit } => {
            let apps = scan_desktop_entries(&default_app_dirs());
            let matched = search_desktop_entries(&apps, &query, limit);
            println!(
                "{}",
                serde_json::to_string_pretty(&matched).map_err(|e| e.to_string())?
            );
        }
        Cmd::Preview { path, max_bytes } => {
            let prev = preview_file(&policy, &path, max_bytes).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&prev).map_err(|e| e.to_string())?
            );
        }
        Cmd::McpStdio => {
            let idx = load_index(cli.index_file.as_ref(), &policy)?;
            let apps = scan_desktop_entries(&default_app_dirs());
            run_stdio_server(idx, apps, policy)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
