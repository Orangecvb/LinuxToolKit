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
    /// Benchmarks in-memory index footprint and query P50/P95 latency on synthetic entries.
    BenchIndex {
        /// Number of synthetic entries to populate (e.g. 1000000).
        #[arg(long, default_value_t = 1_000_000)]
        count: usize,
    },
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
                "fuzzy" => SearchMode::Fuzzy,
                "content" => SearchMode::Content,
                other => return Err(format!("invalid search mode: {other}")),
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
        Cmd::BenchIndex { count } => {
            run_bench_index(count)?;
        }
    }
    Ok(())
}

fn read_self_mem_kb(field: &str) -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/self/smaps_rollup").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn percentile_ms(samples: &mut [u64], pct: usize) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    let idx = ((samples.len() - 1) * pct) / 100;
    samples[idx]
}

fn run_bench_index(count: usize) -> Result<(), String> {
    use ltk_search::IndexedEntry;
    use std::time::Instant;

    let bench_root = PathBuf::from("/bench-virtual");
    let policy = SearchPolicy::from_roots(vec![bench_root.clone()], &PrivacyConfig::default());
    let mut idx = FileIndex::new();
    let t_build = Instant::now();
    let exts = ["rs", "md", "txt", "toml", "json", "log"];
    for i in 0..count {
        let dir_id = i / 1000;
        let name = format!("item_{i:07}.{}", exts[i % exts.len()]);
        let path = bench_root.join(format!("d_{dir_id:04}")).join(&name);
        let name_lower = name.to_lowercase();
        let path_lower = path.to_string_lossy().to_lowercase();
        idx.insert_entry(IndexedEntry {
            path,
            name,
            name_lower,
            path_lower,
            size: (i % 65536) as u64,
            mtime_secs: 1_700_000_000,
            is_dir: false,
            dev: 1,
            ino: i as u64,
        });
    }
    let build_ms = t_build.elapsed().as_millis() as u64;
    let rss_kb = read_self_mem_kb("Rss:");
    let pss_kb = read_self_mem_kb("Pss:");

    let mut fn_samples = Vec::with_capacity(10);
    let mut path_samples = Vec::with_capacity(10);
    let mut fuzzy_samples = Vec::with_capacity(10);
    for k in 0..10 {
        let needle = format!("item_00{k}5");
        let t0 = Instant::now();
        let _ = execute_query(
            &idx,
            &policy,
            &SearchQuery {
                text: needle.clone(),
                mode: SearchMode::Filename,
                offset: 0,
                limit: Some(20),
                timeout_ms: 10_000,
            },
            None,
        )
        .map_err(|e| e.to_string())?;
        fn_samples.push(t0.elapsed().as_millis() as u64);

        let t1 = Instant::now();
        let _ = execute_query(
            &idx,
            &policy,
            &SearchQuery {
                text: format!("d_00{k}"),
                mode: SearchMode::Path,
                offset: 0,
                limit: Some(20),
                timeout_ms: 10_000,
            },
            None,
        )
        .map_err(|e| e.to_string())?;
        path_samples.push(t1.elapsed().as_millis() as u64);

        let t2 = Instant::now();
        let _ = execute_query(
            &idx,
            &policy,
            &SearchQuery {
                text: format!("it{k}5"),
                mode: SearchMode::Fuzzy,
                offset: 0,
                limit: Some(20),
                timeout_ms: 10_000,
            },
            None,
        )
        .map_err(|e| e.to_string())?;
        fuzzy_samples.push(t2.elapsed().as_millis() as u64);
    }

    let report = serde_json::json!({
        "entries": idx.len(),
        "build_ms": build_ms,
        "rss_kb": rss_kb,
        "pss_kb": pss_kb,
        "filename_p50_ms": percentile_ms(&mut fn_samples, 50),
        "filename_p95_ms": percentile_ms(&mut fn_samples, 95),
        "path_p50_ms": percentile_ms(&mut path_samples, 50),
        "path_p95_ms": percentile_ms(&mut path_samples, 95),
        "fuzzy_p50_ms": percentile_ms(&mut fuzzy_samples, 50),
        "fuzzy_p95_ms": percentile_ms(&mut fuzzy_samples, 95),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}
