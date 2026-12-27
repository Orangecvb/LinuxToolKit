//! Unified settings, migration, backup/restore, data removal, tray config export/import, and desktop compatibility CLI.

use clap::Subcommand;
use ltk_core::{
    create_backup, execute_data_removal, plan_data_removal, read_file_bounded_nofollow,
    restore_backup, validate_accelerator, write_atomic_private, write_atomic_private_file,
    AppPaths, ConfigStore, DataRemovalMode, ModuleConfig, RestoreConflictPolicy,
};
use ltk_platform::{build_compatibility_report, probe_linux_capabilities};
use std::path::PathBuf;

const MAX_TRAY_LAYOUT_BYTES: u64 = 256 * 1024;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Prints the current unified configuration (migrating v1/v2 to v3 safely with backup).
    Show {
        /// Optional portable root directory.
        #[arg(long)]
        portable: Option<PathBuf>,
    },
    /// Probes live desktop capabilities and prints the honest compatibility matrix.
    Compat {
        /// Optional path to the repo's bundled GNOME extension directory for version parity check.
        #[arg(long)]
        bundled_extension: Option<PathBuf>,
    },
    /// Enables or disables a module in config.toml.
    Module {
        /// Module identifier (e.g. `search.index`, `clipboard.manager`, `nearby.mta`, `tray`).
        id: String,
        /// Whether the module should be enabled.
        #[arg(long, action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Sets or updates a unified global shortcut binding with conflict checking.
    Shortcut {
        /// Logical action identifier (e.g. `launcher.toggle`).
        action: String,
        /// GTK/GNOME accelerator string (e.g. `<Super><Shift>k`).
        accelerator: String,
    },
    /// Sets general language, theme, or log_level.
    SetGeneral {
        /// UI language (`auto`, `zh-CN`, `en-US`).
        #[arg(long)]
        language: Option<String>,
        /// Theme (`system`, `light`, `dark`).
        #[arg(long)]
        theme: Option<String>,
        /// Log level (`error`, `warn`, `info`, `debug`).
        #[arg(long)]
        log_level: Option<String>,
    },
    /// Exports a SHA-256-verified backup bundle.
    Backup {
        /// Output backup JSON path.
        dest: PathBuf,
        /// Include user data files (`todos.json`, `nearby/history.json`).
        #[arg(long)]
        include_data: bool,
    },
    /// Verifies and restores a backup bundle with explicit conflict policy.
    Restore {
        /// Backup JSON path.
        src: PathBuf,
        /// Conflict resolution policy (`skip`, `overwrite`, `keep_both`, `fail`).
        #[arg(long, default_value = "fail")]
        conflict: String,
    },
    /// Previews or executes selective data deletion (uninstall helper).
    DeleteData {
        /// Mode: `keep_all`, `delete_cache`, `delete_data_keep_config`, `delete_all`.
        #[arg(long, default_value = "keep_all")]
        mode: String,
        /// Actually remove directories (otherwise dry-run preview only).
        #[arg(long)]
        confirm: bool,
    },
    /// Exports the tray layout (`desktop.json`) atomically to a JSON file.
    TrayExport {
        /// Destination JSON path.
        dest: PathBuf,
    },
    /// Validates and imports a tray layout JSON file atomically (with backup of previous file).
    TrayImport {
        /// Source JSON path.
        src: PathBuf,
    },
}

fn resolve_paths(
    override_config: Option<&PathBuf>,
    portable: Option<&PathBuf>,
) -> Result<(AppPaths, PathBuf), String> {
    let paths = AppPaths::resolve_with_portable(portable.map(|p| p.as_path()))
        .map_err(|e| e.to_string())?;
    let cfg_path = override_config
        .cloned()
        .unwrap_or_else(|| paths.config_file());
    Ok((paths, cfg_path))
}

fn parse_conflict(raw: &str) -> Result<RestoreConflictPolicy, String> {
    match raw {
        "skip" => Ok(RestoreConflictPolicy::Skip),
        "overwrite" => Ok(RestoreConflictPolicy::Overwrite),
        "keep_both" => Ok(RestoreConflictPolicy::KeepBoth),
        "fail" => Ok(RestoreConflictPolicy::Fail),
        other => Err(format!(
            "invalid conflict policy '{other}' (expected skip|overwrite|keep_both|fail)"
        )),
    }
}

fn parse_removal_mode(raw: &str) -> Result<DataRemovalMode, String> {
    match raw {
        "keep_all" => Ok(DataRemovalMode::KeepAll),
        "delete_cache" => Ok(DataRemovalMode::DeleteCache),
        "delete_data_keep_config" => Ok(DataRemovalMode::DeleteDataKeepConfig),
        "delete_all" => Ok(DataRemovalMode::DeleteAll),
        other => Err(format!(
            "invalid data removal mode '{other}' (expected keep_all|delete_cache|delete_data_keep_config|delete_all)"
        )),
    }
}

pub(crate) fn dispatch(
    command: Command,
    override_config: Option<&PathBuf>,
    global_portable: Option<&PathBuf>,
) -> Result<(), String> {
    match command {
        Command::Show { portable } => {
            let (paths, cfg_path) =
                resolve_paths(override_config, portable.as_ref().or(global_portable))?;
            let report = ConfigStore::new(&cfg_path)
                .load()
                .map_err(|e| e.to_string())?;
            let out = serde_json::json!({
                "portable": paths.portable,
                "config_path": cfg_path,
                "data_dir": paths.data_dir,
                "cache_dir": paths.cache_dir,
                "state_dir": paths.state_dir,
                "runtime_dir": paths.runtime_dir,
                "migrated_from": report.migrated_from,
                "backup_path": report.backup_path,
                "config": report.config,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Compat { bundled_extension } => {
            let caps = probe_linux_capabilities();
            let bundled = bundled_extension.or_else(|| {
                let candidate = PathBuf::from("desktop/gnome/linuxtoolkit@linuxtoolkit.local");
                candidate.is_dir().then_some(candidate)
            });
            let report = build_compatibility_report(&caps, bundled.as_deref());
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Module { id, enabled } => {
            let (_paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let store = ConfigStore::new(&cfg_path);
            let mut cfg = store.load().map_err(|e| e.to_string())?.config;
            match id.as_str() {
                "tray" => cfg.tray.enabled = enabled,
                "nearby.mta" => {
                    cfg.nearby.enabled = enabled;
                    if !enabled {
                        cfg.nearby.visible = false;
                    }
                }
                _ => {}
            }
            let entry = cfg
                .modules
                .entry(id.clone())
                .or_insert_with(ModuleConfig::default);
            entry.enabled = enabled;
            store.save(&cfg).map_err(|e| e.to_string())?;
            println!("{}", serde_json::json!({"module": id, "enabled": enabled}));
            Ok(())
        }
        Command::Shortcut {
            action,
            accelerator,
        } => {
            if !validate_accelerator(&accelerator) {
                return Err(format!("invalid accelerator syntax: {accelerator}"));
            }
            let (_paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let store = ConfigStore::new(&cfg_path);
            let mut cfg = store.load().map_err(|e| e.to_string())?.config;
            cfg.shortcuts.insert(action.clone(), accelerator.clone());
            store.save(&cfg).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({"action": action, "accelerator": accelerator})
            );
            Ok(())
        }
        Command::SetGeneral {
            language,
            theme,
            log_level,
        } => {
            let (_paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let store = ConfigStore::new(&cfg_path);
            let mut cfg = store.load().map_err(|e| e.to_string())?.config;
            if let Some(l) = language {
                cfg.general.language = l;
            }
            if let Some(t) = theme {
                if !matches!(t.as_str(), "system" | "light" | "dark") {
                    return Err(format!("invalid theme '{t}' (expected system|light|dark)"));
                }
                cfg.general.theme = t;
            }
            if let Some(ll) = log_level {
                if !matches!(ll.as_str(), "error" | "warn" | "info" | "debug" | "trace") {
                    return Err(format!("invalid log_level '{ll}'"));
                }
                cfg.general.log_level = ll;
            }
            store.save(&cfg).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&cfg.general).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Backup { dest, include_data } => {
            let (paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let cfg = ConfigStore::new(&cfg_path)
                .load()
                .map_err(|e| e.to_string())?
                .config;
            let manifest = create_backup(&paths, &cfg, include_data, Some(&dest))
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "dest": dest,
                    "format_version": manifest.format_version,
                    "files": manifest.files.len(),
                    "manifest_sha256": manifest.manifest_sha256,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Restore { src, conflict } => {
            let (paths, _cfg_path) = resolve_paths(override_config, global_portable)?;
            let policy = parse_conflict(&conflict)?;
            let report = restore_backup(&paths, &src, policy).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::DeleteData { mode, confirm } => {
            let (paths, _cfg_path) = resolve_paths(override_config, global_portable)?;
            let removal_mode = parse_removal_mode(&mode)?;
            let plan = if confirm {
                execute_data_removal(&paths, removal_mode, true).map_err(|e| e.to_string())?
            } else {
                plan_data_removal(&paths, removal_mode)
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "executed": confirm,
                    "plan": plan,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::TrayExport { dest } => {
            let (paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let cfg = ConfigStore::new(&cfg_path)
                .load()
                .map_err(|e| e.to_string())?
                .config;
            let layout_path = paths.config_dir.join(&cfg.tray.layout_file);
            let bytes = read_file_bounded_nofollow(&layout_path, MAX_TRAY_LAYOUT_BYTES)
                .map_err(|e| e.to_string())?
                .unwrap_or_else(|| br#"{"schema_version":1,"items":[],"rules":[]}"#.to_vec());
            let parsed: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|e| format!("current tray layout JSON is invalid: {e}"))?;
            let pretty = serde_json::to_vec_pretty(&parsed).map_err(|e| e.to_string())?;
            write_atomic_private_file(&dest, &pretty).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({"exported": dest, "bytes": pretty.len()})
            );
            Ok(())
        }
        Command::TrayImport { src } => {
            let (paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let cfg = ConfigStore::new(&cfg_path)
                .load()
                .map_err(|e| e.to_string())?
                .config;
            let raw = read_file_bounded_nofollow(&src, MAX_TRAY_LAYOUT_BYTES)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("tray import file not found: {}", src.display()))?;
            let parsed = crate::desktop::validate_settings_bytes(&raw)
                .map_err(|e| format!("invalid tray layout JSON: {e}"))?;
            let layout_path = paths.config_dir.join(&cfg.tray.layout_file);
            if let Some(prev) = read_file_bounded_nofollow(&layout_path, MAX_TRAY_LAYOUT_BYTES)
                .map_err(|e| e.to_string())?
            {
                let hash: String = ltk_core::sha256_hex(&prev).chars().take(8).collect();
                let stem = cfg
                    .tray
                    .layout_file
                    .strip_suffix(".json")
                    .unwrap_or(&cfg.tray.layout_file);
                let bak = layout_path.with_file_name(format!("{stem}.v1.{hash}.bak.json"));
                write_atomic_private(&bak, &prev).map_err(|e| e.to_string())?;
            }
            let pretty = serde_json::to_vec_pretty(&parsed).map_err(|e| e.to_string())?;
            write_atomic_private(&layout_path, &pretty).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({"imported": layout_path, "bytes": pretty.len()})
            );
            Ok(())
        }
    }
}
