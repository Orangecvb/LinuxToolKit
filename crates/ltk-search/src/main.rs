//! CLI, XDG launcher, live Tantivy/inotify search, daemon IPC client, and local stdio MCP entry point.

use clap::{Parser, Subcommand};
use ltk_core::{AppPaths, ConfigStore, PrivacyConfig, RedactingMakeWriter};
use ltk_ipc::{send_request, Command as IpcCommand, Response as IpcResponse};
use ltk_search::{
    execute_query_with_fulltext, is_legacy_search_result_json, launch_desktop_entry, open_bookmark,
    preview_file, run_command_item, run_stdio_server, run_stdio_server_ipc, scan_desktop_entries,
    search_desktop_entries, xdg_application_dirs, BookmarkItem, BookmarkStore, CommandItem,
    CommandStore, FileIndex, FullTextIndex, IndexWriterLock, LiveSearchService, SearchMode,
    SearchPolicy, SearchQuery, SearchResult,
};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Parser)]
#[command(
    name = "ltk-search",
    about = "Local file search, Tantivy full-text index, launcher, and stdio MCP server"
)]
struct Cli {
    /// Authorized root directory (repeatable).
    #[arg(long = "root", global = true)]
    roots: Vec<PathBuf>,

    /// Optional persisted compact index file path (standalone mode).
    #[arg(long, global = true)]
    index_file: Option<PathBuf>,

    /// Optional persistent Tantivy full-text index directory (standalone mode).
    #[arg(long, global = true)]
    fulltext_dir: Option<PathBuf>,

    /// Optional daemon Unix socket path; when provided, routes queries/rescans through daemon IPC.
    #[arg(long, global = true)]
    daemon_socket: Option<PathBuf>,

    /// Force standalone mode even if a daemon socket exists.
    #[arg(long, global = true)]
    standalone: bool,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Scans authorized roots and persists compact + optional Tantivy indices atomically.
    Index,
    /// Executes a query across the daemon IPC authority or standalone index.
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
        /// Non-UTF-8 paths require explicit standalone mode; encoded paths are display-only.
        /// The encoded object is an identity, not a string path accepted by preview; name is display text.
        #[arg(long, value_enum, default_value = "utf8")]
        path_format: QueryPathFormat,
    },
    /// Lists matching XDG desktop applications (deduplicated by desktop ID).
    Apps {
        /// Optional search filter.
        #[arg(default_value = "")]
        query: String,
        /// Max entries returned.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Launches an XDG desktop entry by ID (requires `--confirm`).
    LaunchApp {
        /// Desktop entry ID.
        id: String,
        /// Explicit user authorization flag.
        #[arg(long)]
        confirm: bool,
    },
    /// Manages registered commands (`list`, `add`, `remove`, `run`).
    Commands {
        /// Action name.
        action: String,
        /// Command ID (for add/remove/run).
        #[arg(long)]
        id: Option<String>,
        /// Command title (for add).
        #[arg(long)]
        title: Option<String>,
        /// Executable program (for add).
        #[arg(long)]
        program: Option<String>,
        /// Explicit user authorization flag (for run).
        #[arg(long)]
        confirm: bool,
        /// Store file path override.
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Manages quick-launch bookmarks (`list`, `add`, `remove`, `open`).
    Bookmarks {
        /// Action name.
        action: String,
        /// Bookmark ID (for add/remove/open).
        #[arg(long)]
        id: Option<String>,
        /// Bookmark title (for add).
        #[arg(long)]
        title: Option<String>,
        /// Bookmark URI or path (for add).
        #[arg(long)]
        target: Option<String>,
        /// Explicit user authorization flag (for open).
        #[arg(long)]
        confirm: bool,
        /// Store file path override.
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Safely previews a regular file via kernel `openat2`.
    Preview {
        /// Target file path.
        path: PathBuf,
        /// Max bytes read.
        #[arg(long, default_value_t = 4096)]
        max_bytes: usize,
    },
    /// Runs hardened local stdio JSON-RPC 2.0 MCP server (daemon IPC or locked standalone).
    McpStdio {
        /// Disable background `inotify` watching (snapshot mode).
        #[arg(long)]
        no_watch: bool,
    },
    /// Benchmarks compact in-memory arena index memory & P50/P95 latency.
    BenchIndex {
        /// Number of synthetic entries to populate (e.g. 1000000).
        #[arg(long, default_value_t = 1_000_000)]
        count: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum QueryPathFormat {
    Utf8,
    UnixBytes,
}

fn query_json(result: &SearchResult, format: QueryPathFormat) -> Result<String, String> {
    if format == QueryPathFormat::Utf8 {
        return serde_json::to_string_pretty(result).map_err(|_| {
            "search result cannot be encoded as UTF-8 JSON; use --standalone query --path-format unix-bytes to inspect raw paths".to_string()
        });
    }

    let hits: Vec<_> = result
        .hits
        .iter()
        .map(|hit| {
            let path = match hit.path.to_str() {
                Some(path) => serde_json::json!(path),
                None => {
                    let hex = hit
                        .path
                        .as_os_str()
                        .as_bytes()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>();
                    serde_json::json!({"encoding": "unix_bytes_hex", "hex": hex})
                }
            };
            serde_json::json!({
                "path": path,
                "name": hit.name,
                "is_dir": hit.is_dir,
                "size": hit.size,
                "score": hit.score,
                "snippet": hit.snippet,
            })
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({
        "hits": hits,
        "total_matched": result.total_matched,
        "total_is_exact": result.total_is_exact,
        "truncated": result.truncated,
        "elapsed_ms": result.elapsed_ms,
    }))
    .map_err(|_| "search result cannot be serialized as JSON".to_string())
}

fn default_state_file(name: &str) -> Result<PathBuf, String> {
    let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    Ok(paths.state_dir.join(name))
}

fn resolve_daemon_socket(cli: &Cli) -> Option<PathBuf> {
    if cli.standalone {
        return None;
    }
    if let Some(ref explicit) = cli.daemon_socket {
        return Some(explicit.clone());
    }
    // Auto-prefer live daemon socket when user didn't pass standalone index overrides.
    if cli.index_file.is_none() && cli.fulltext_dir.is_none() && cli.roots.is_empty() {
        if let Ok(paths) = AppPaths::resolve() {
            let sock = paths.socket_path();
            if sock.exists() {
                return Some(sock);
            }
        }
    }
    None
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

fn load_privacy_config() -> Result<PrivacyConfig, String> {
    let Ok(paths) = AppPaths::resolve() else {
        tracing::warn!("unable to resolve AppPaths; falling back to default privacy exclusions");
        return Ok(PrivacyConfig::default());
    };
    let config_path = paths.config_file();
    let report = ConfigStore::new(&config_path).load().map_err(|e| {
        format!(
            "failed to load privacy config from {}: {e}",
            config_path.display()
        )
    })?;
    Ok(report.config.privacy)
}

async fn run(cli: Cli) -> Result<(), String> {
    if matches!(
        &cli.command,
        Cmd::Query {
            path_format: QueryPathFormat::UnixBytes,
            ..
        }
    ) && (!cli.standalone || cli.daemon_socket.is_some())
    {
        return Err(
            "--path-format unix-bytes requires explicit --standalone without --daemon-socket"
                .to_string(),
        );
    }
    let daemon_sock = resolve_daemon_socket(&cli);
    let privacy = match cli.command {
        Cmd::Index | Cmd::Query { .. } | Cmd::Preview { .. } | Cmd::McpStdio { .. } => {
            load_privacy_config()?
        }
        _ => PrivacyConfig::default(),
    };
    let policy = SearchPolicy::from_roots(cli.roots.clone(), &privacy);

    match cli.command {
        Cmd::Index => {
            if let Some(sock) = daemon_sock {
                let env = send_request(&sock, IpcCommand::TriggerRescan, 60_000)
                    .await
                    .map_err(|e| e.to_string())?;
                return match env.response {
                    IpcResponse::SearchData { json } => {
                        println!("{json}");
                        Ok(())
                    }
                    IpcResponse::Error { message, .. } => Err(message),
                    _ => Err("unexpected daemon response to TriggerRescan".to_string()),
                };
            }

            // Acquire exclusive writer lock so standalone indexing cannot race daemon or another writer.
            let _lock = if let Some(ref path) = cli.index_file {
                Some(
                    IndexWriterLock::acquire(IndexWriterLock::lock_path_for(path))
                        .map_err(|e| e.to_string())?,
                )
            } else if let Some(ref ft_dir) = cli.fulltext_dir {
                Some(
                    IndexWriterLock::acquire(IndexWriterLock::lock_path_for(ft_dir))
                        .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };

            let mut idx = FileIndex::new();
            let stats = idx.scan_roots(&policy, None).map_err(|e| e.to_string())?;
            if let Some(ref path) = cli.index_file {
                idx.save_atomic(path).map_err(|e| e.to_string())?;
            }
            if let Some(ref ft_dir) = cli.fulltext_dir {
                let (ft, _) = FullTextIndex::open_or_recover(ft_dir).map_err(|e| e.to_string())?;
                let files = idx.regular_file_paths();
                ft.rebuild_from_paths(&policy, &files, None)
                    .map_err(|e| e.to_string())?;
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
            path_format,
        } => {
            if !matches!(mode.as_str(), "filename" | "path" | "fuzzy" | "content") {
                return Err(format!("invalid search mode: {mode}"));
            }
            if let Some(sock) = daemon_sock {
                let env = send_request(
                    &sock,
                    IpcCommand::SearchFiles {
                        query: text,
                        mode,
                        offset,
                        limit,
                    },
                    10_000,
                )
                .await
                .map_err(|e| e.to_string())?;
                return match env.response {
                    IpcResponse::SearchData { json } => {
                        if !is_legacy_search_result_json(&json) {
                            return Err("invalid daemon search result JSON".to_string());
                        }
                        println!("{json}");
                        Ok(())
                    }
                    IpcResponse::Error { code, .. } if code == "search_serialization_failed" => {
                        Err("daemon search result cannot be serialized as JSON".to_string())
                    }
                    IpcResponse::Error { message, .. } => Err(message),
                    _ => Err("unexpected daemon response to SearchFiles".to_string()),
                };
            }

            let parsed_mode = match mode.as_str() {
                "filename" => SearchMode::Filename,
                "path" => SearchMode::Path,
                "fuzzy" => SearchMode::Fuzzy,
                "content" => SearchMode::Content,
                other => return Err(format!("invalid search mode: {other}")),
            };
            let idx = load_index(cli.index_file.as_ref(), &policy)?;
            let ft = if parsed_mode == SearchMode::Content {
                if let Some(ref dir) = cli.fulltext_dir {
                    let ft_idx = FullTextIndex::open_or_create(dir).map_err(|e| e.to_string())?;
                    Some(ft_idx)
                } else {
                    None
                }
            } else {
                None
            };
            let res = execute_query_with_fulltext(
                &idx,
                ft.as_ref(),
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
            println!("{}", query_json(&res, path_format)?);
        }
        Cmd::Apps { query, limit } => {
            let apps = scan_desktop_entries(&xdg_application_dirs());
            let matched = search_desktop_entries(&apps, &query, limit);
            println!(
                "{}",
                serde_json::to_string_pretty(&matched).map_err(|e| e.to_string())?
            );
        }
        Cmd::LaunchApp { id, confirm } => {
            let apps = scan_desktop_entries(&xdg_application_dirs());
            let entry = apps
                .iter()
                .find(|a| a.id == id)
                .ok_or_else(|| format!("unknown desktop entry: {id}"))?;
            let pid = launch_desktop_entry(entry, confirm).map_err(|e| e.to_string())?;
            println!("{{\"launched_pid\":{pid}}}");
        }
        Cmd::Commands {
            action,
            id,
            title,
            program,
            confirm,
            store,
        } => {
            let path = match store {
                Some(p) => p,
                None => default_state_file("commands.json")?,
            };
            let mut st = CommandStore::load(&path).map_err(|e| e.to_string())?;
            match action.as_str() {
                "list" => println!(
                    "{}",
                    serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
                ),
                "add" => {
                    let cid = id.ok_or("missing --id")?;
                    let ctitle = title.ok_or("missing --title")?;
                    let cprog = program.ok_or("missing --program")?;
                    st.upsert(CommandItem {
                        id: cid,
                        title: ctitle,
                        program: cprog,
                        args: vec![],
                        requires_confirmation: true,
                    });
                    st.save(&path).map_err(|e| e.to_string())?;
                    println!("{{\"saved\":true}}");
                }
                "remove" => {
                    let cid = id.ok_or("missing --id")?;
                    st.remove(&cid);
                    st.save(&path).map_err(|e| e.to_string())?;
                    println!("{{\"removed\":true}}");
                }
                "run" => {
                    let cid = id.ok_or("missing --id")?;
                    let item = st
                        .commands
                        .get(&cid)
                        .ok_or_else(|| format!("unknown command: {cid}"))?;
                    let pid = run_command_item(item, confirm).map_err(|e| e.to_string())?;
                    println!("{{\"pid\":{pid}}}");
                }
                other => return Err(format!("unknown commands action: {other}")),
            }
        }
        Cmd::Bookmarks {
            action,
            id,
            title,
            target,
            confirm,
            store,
        } => {
            let path = match store {
                Some(p) => p,
                None => default_state_file("bookmarks.json")?,
            };
            let mut st = BookmarkStore::load(&path).map_err(|e| e.to_string())?;
            match action.as_str() {
                "list" => println!(
                    "{}",
                    serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
                ),
                "add" => {
                    let bid = id.ok_or("missing --id")?;
                    let btitle = title.ok_or("missing --title")?;
                    let btarget = target.ok_or("missing --target")?;
                    st.upsert(BookmarkItem {
                        id: bid,
                        title: btitle,
                        target: btarget,
                        tags: vec![],
                    });
                    st.save(&path).map_err(|e| e.to_string())?;
                    println!("{{\"saved\":true}}");
                }
                "remove" => {
                    let bid = id.ok_or("missing --id")?;
                    st.remove(&bid);
                    st.save(&path).map_err(|e| e.to_string())?;
                    println!("{{\"removed\":true}}");
                }
                "open" => {
                    let bid = id.ok_or("missing --id")?;
                    let item = st
                        .bookmarks
                        .get(&bid)
                        .ok_or_else(|| format!("unknown bookmark: {bid}"))?;
                    let pid = open_bookmark(item, confirm).map_err(|e| e.to_string())?;
                    println!("{{\"pid\":{pid}}}");
                }
                other => return Err(format!("unknown bookmarks action: {other}")),
            }
        }
        Cmd::Preview { path, max_bytes } => {
            let prev = preview_file(&policy, &path, max_bytes).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&prev).map_err(|e| e.to_string())?
            );
        }
        Cmd::McpStdio { no_watch } => {
            let apps = Arc::new(scan_desktop_entries(&xdg_application_dirs()));
            if let Some(sock) = daemon_sock {
                run_stdio_server_ipc(sock, apps, Arc::new(policy))
                    .await
                    .map_err(|e| e.to_string())?;
            } else if let (false, Some(idx_file)) = (no_watch, cli.index_file.clone()) {
                let mut live =
                    LiveSearchService::start(policy.clone(), idx_file, cli.fulltext_dir.clone())
                        .map_err(|e| e.to_string())?;
                let res = run_stdio_server(
                    Arc::clone(&live.index),
                    live.fulltext.clone(),
                    apps,
                    Arc::new(policy),
                )
                .await;
                live.stop();
                res.map_err(|e| e.to_string())?;
            } else {
                let idx = load_index(cli.index_file.as_ref(), &policy)?;
                let ft = if let Some(ref dir) = cli.fulltext_dir {
                    let f = FullTextIndex::open_or_create(dir).map_err(|e| e.to_string())?;
                    Some(Arc::new(f))
                } else {
                    None
                };
                run_stdio_server(
                    Arc::new(std::sync::RwLock::new(idx)),
                    ft,
                    apps,
                    Arc::new(policy),
                )
                .await
                .map_err(|e| e.to_string())?;
            }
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
    let bench_root = PathBuf::from("/bench-virtual");
    let policy = SearchPolicy::from_roots(vec![bench_root.clone()], &PrivacyConfig::default());
    let mut idx = FileIndex::new();
    let t_build = Instant::now();
    let exts = ["rs", "md", "txt", "toml", "json", "log"];
    let mut scratch = String::with_capacity(64);
    for i in 0..count {
        scratch.clear();
        use std::fmt::Write as _;
        let _ = write!(
            &mut scratch,
            "/bench-virtual/d_{:04}/item_{i:07}.{}",
            i / 1000,
            exts[i % exts.len()]
        );
        idx.push_unchecked_raw(
            &scratch,
            false,
            (i % 65536) as u64,
            1_700_000_000,
            1,
            i as u64,
        );
    }
    let build_ms = t_build.elapsed().as_millis() as u64;
    let rss_kb = read_self_mem_kb("Rss:");
    let pss_kb = read_self_mem_kb("Pss:");

    let mut fn_samples = Vec::with_capacity(10);
    let mut path_samples = Vec::with_capacity(10);
    let mut fuzzy_samples = Vec::with_capacity(10);
    for k in 0..10 {
        let t0 = Instant::now();
        let _ = execute_query_with_fulltext(
            &idx,
            None,
            &policy,
            &SearchQuery {
                text: format!("item_00{k}5"),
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
        let _ = execute_query_with_fulltext(
            &idx,
            None,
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
        let _ = execute_query_with_fulltext(
            &idx,
            None,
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
        "entries": idx.record_count(),
        "arena_bytes": idx.arena_bytes(),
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod query_json_tests {
    use super::*;
    use ltk_search::SearchHit;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn explicit_raw_path_json_distinguishes_same_display_name_without_changing_utf8() {
        let hit = |path: PathBuf| SearchHit {
            path,
            name: "mixed-\u{fffd}".into(),
            is_dir: false,
            size: 12,
            score: 120,
            snippet: None,
        };
        let valid = hit(PathBuf::from("/synthetic/mixed-\u{fffd}"));
        let mut result = SearchResult {
            hits: vec![valid],
            total_matched: 1,
            total_is_exact: true,
            truncated: false,
            elapsed_ms: 4,
        };
        let decode = |format| -> serde_json::Value {
            serde_json::from_str(&query_json(&result, format).expect("valid JSON"))
                .expect("JSON result")
        };
        assert_eq!(
            decode(QueryPathFormat::Utf8),
            decode(QueryPathFormat::UnixBytes)
        );
        let invalid = |byte| {
            let mut bytes = b"/synthetic/mixed-".to_vec();
            bytes.push(byte);
            hit(PathBuf::from(OsString::from_vec(bytes)))
        };
        result.hits.push(invalid(0xfe));
        result.hits.push(invalid(0xff));
        result.total_matched = 3;
        let err = query_json(&result, QueryPathFormat::Utf8).expect_err("must reject mixed page");
        assert!(!err.contains("/synthetic"));
        let value: serde_json::Value = serde_json::from_str(
            &query_json(&result, QueryPathFormat::UnixBytes).expect("raw byte JSON"),
        )
        .expect("valid JSON");
        assert_eq!(value["total_matched"], 3);
        assert_eq!(value["hits"][0]["path"], "/synthetic/mixed-\u{fffd}");
        for (i, tail) in [(1, "fe"), (2, "ff")] {
            assert_eq!(value["hits"][i]["name"], value["hits"][0]["name"]);
            assert_eq!(value["hits"][i]["path"]["encoding"], "unix_bytes_hex");
            assert_eq!(
                value["hits"][i]["path"]["hex"],
                format!("2f73796e7468657469632f6d697865642d{tail}")
            );
        }
    }
}
