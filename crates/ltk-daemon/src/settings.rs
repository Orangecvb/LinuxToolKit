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
    /// System font selection, GNOME GSettings sync, import and advanced font settings (C006).
    Fonts {
        /// Font management subcommand.
        #[command(subcommand)]
        command: FontsCommand,
    },
}

/// System font management CLI (`ltk-daemon settings fonts ...`).
#[derive(Debug, Subcommand)]
pub(crate) enum FontsCommand {
    /// Probes Fontconfig/GSettings/GTK capabilities and prints the honest backend matrix.
    Capabilities,
    /// Scans installed fonts (including TTC multi-face collections), optionally filtered.
    List {
        /// Case-insensitive search in English/localized family names, styles, or file paths.
        #[arg(long)]
        query: Option<String>,
        /// Maximum faces (or families) to print.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Group results by family instead of individual faces.
        #[arg(long)]
        families: bool,
    },
    /// Prints the current GNOME interface/document/monospace/titlebar font settings.
    Show,
    /// Applies explicit GNOME settings (the only command that writes GSettings).
    Apply {
        /// Target slot: interface, document, monospace, or titlebar.
        #[arg(long)]
        slot: Option<String>,
        /// Family name for the selected slot.
        #[arg(long)]
        family: Option<String>,
        /// Font size in points (4..=72).
        #[arg(long)]
        size: Option<f64>,
        /// Optional Pango weight keyword (Bold, Medium, SemiBold, ...).
        #[arg(long)]
        weight: Option<String>,
        /// Optional slant keyword (Italic/Oblique).
        #[arg(long)]
        slant: Option<String>,
        /// Text scaling percentage (50..=300; 105 = default GNOME factor 1.05).
        #[arg(long)]
        text_scale_percent: Option<u16>,
        /// Antialiasing: none, grayscale, rgba.
        #[arg(long)]
        antialiasing: Option<String>,
        /// Hinting: none, slight, medium, full.
        #[arg(long)]
        hinting: Option<String>,
        /// Subpixel order: rgb, bgr, vrgb, vbgr, rgba.
        #[arg(long)]
        rgba_order: Option<String>,
    },
    /// Produces a read-only Chinese/English preview description for a family and size.
    Preview {
        /// Family name (defaults to the current GNOME interface font family).
        #[arg(long)]
        family: Option<String>,
        /// Font size in points.
        #[arg(long, default_value_t = 12.0)]
        size: f64,
        /// Optional custom sample text (max 200 characters).
        #[arg(long)]
        text: Option<String>,
    },
    /// Polls GNOME font settings (read-only) and reports external changes (e.g. GNOME Tweaks).
    Watch {
        /// Poll interval in milliseconds (minimum 100).
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Stop after this many change events (`0` = run until interrupted).
        #[arg(long, default_value_t = 0)]
        max_events: u64,
    },
    /// Imports a user font (TTF/OTF/TTC/OTC) into $XDG_DATA_HOME/fonts/linuxtoolkit.
    Import {
        /// Source font file (regular file, not a symlink).
        path: PathBuf,
    },
    /// Lists fonts imported by LinuxToolKit.
    Imported,
    /// Removes a LinuxToolKit-imported font by exact file name or SHA-256 prefix.
    Remove {
        /// Exact file name or SHA-256 prefix (>= 8 hex chars).
        selector: String,
    },
    /// Sets or clears managed GTK CSS letter spacing (GtkTextView-based apps).
    LetterSpacing {
        /// Letter spacing in pixels (0..=4.0; 0 clears the managed block).
        #[arg(long)]
        px: Option<f64>,
        /// Remove the managed block (same as --px 0).
        #[arg(long)]
        clear: bool,
    },
    /// Sets or clears the managed Fontconfig horizontal glyph scale (50..=100; 100 clears).
    Width {
        /// Horizontal glyph scale percentage.
        #[arg(long)]
        percent: u8,
    },
    /// Prints managed GTK CSS and Fontconfig width status plus recorded config values.
    AdvancedStatus,
    /// Removes both managed advanced font configurations without touching user content.
    ResetAdvanced,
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
                "fonts.manager" => cfg.fonts.enabled = enabled,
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
        Command::Fonts { command } => dispatch_fonts(command, override_config, global_portable),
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

fn fonts_store_for(paths: &ltk_core::AppPaths) -> Result<ltk_fonts::FontStore, String> {
    if paths.portable {
        Ok(ltk_fonts::FontStore::new(
            paths.data_dir.join("fonts").join("linuxtoolkit"),
        ))
    } else {
        ltk_fonts::FontStore::system().map_err(|e| e.to_string())
    }
}

fn fonts_config_home_for(paths: &ltk_core::AppPaths) -> Result<PathBuf, String> {
    if paths.portable {
        Ok(paths.data_dir.join("font-xdg-config"))
    } else {
        ltk_fonts::xdg_config_home().map_err(|e| e.to_string())
    }
}

fn fonts_require_enabled(cfg: &ltk_core::AppConfig) -> Result<(), String> {
    if cfg.fonts.enabled {
        Ok(())
    } else {
        Err("font module is disabled; enable it with `ltk-daemon settings module fonts.manager --enabled true`".into())
    }
}

fn parse_font_slot(slot: &str) -> Result<&'static str, String> {
    match slot.to_ascii_lowercase().as_str() {
        "interface" => Ok("interface"),
        "document" => Ok("document"),
        "monospace" => Ok("monospace"),
        "titlebar" => Ok("titlebar"),
        other => Err(format!(
            "invalid font slot {other:?} (expected interface|document|monospace|titlebar)"
        )),
    }
}

fn dispatch_fonts(
    command: FontsCommand,
    override_config: Option<&PathBuf>,
    global_portable: Option<&PathBuf>,
) -> Result<(), String> {
    match command {
        FontsCommand::Capabilities => {
            let caps = ltk_fonts::probe_capabilities();
            println!(
                "{}",
                serde_json::to_string_pretty(&caps).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::List {
            query,
            limit,
            families,
        } => {
            let catalog = ltk_fonts::FontCatalog::scan().map_err(|e| e.to_string())?;
            let q = query.unwrap_or_default();
            if families {
                let needle = q.trim().to_lowercase();
                let list: Vec<_> = catalog
                    .families()
                    .into_iter()
                    .filter(|family| {
                        needle.is_empty()
                            || family.family.to_lowercase().contains(&needle)
                            || family
                                .aliases
                                .iter()
                                .any(|alias| alias.to_lowercase().contains(&needle))
                    })
                    .take(limit.clamp(1, 500))
                    .map(|family| {
                        serde_json::json!({
                            "family": family.family,
                            "aliases": family.aliases,
                            "face_count": family.faces.len(),
                            "collection_faces": family.collection_faces,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "query": q,
                        "total_faces": catalog.faces.len(),
                        "returned_families": list.len(),
                        "families": list,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                let faces = catalog.search(&q, limit);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "query": q,
                        "total_faces": catalog.faces.len(),
                        "returned_faces": faces.len(),
                        "faces": faces,
                    }))
                    .map_err(|e| e.to_string())?
                );
            }
            Ok(())
        }
        FontsCommand::Show => {
            let settings = ltk_fonts::read_settings().map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::Apply {
            slot,
            family,
            size,
            weight,
            slant,
            text_scale_percent,
            antialiasing,
            hinting,
            rgba_order,
        } => {
            let (_paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let store = ConfigStore::new(&cfg_path);
            let cfg = store.load().map_err(|e| e.to_string())?.config;
            fonts_require_enabled(&cfg)?;
            let mut patch = ltk_fonts::GnomeSettingsPatch {
                text_scaling_percent: text_scale_percent,
                antialiasing,
                hinting,
                rgba_order,
                ..ltk_fonts::GnomeSettingsPatch::default()
            };
            if let Some(raw_slot) = slot {
                let slot_name = parse_font_slot(&raw_slot)?;
                let family =
                    family.ok_or_else(|| "--family is required with --slot".to_string())?;
                let size = size.ok_or_else(|| "--size is required with --slot".to_string())?;
                // Reject unknown families so typos do not silently fall back to a default font.
                let catalog = ltk_fonts::FontCatalog::scan().map_err(|e| {
                    format!("cannot validate font family because Fontconfig scan failed: {e}")
                })?;
                let exists = catalog.faces.iter().any(|face| {
                    face.family.eq_ignore_ascii_case(family.trim())
                        || face
                            .families
                            .iter()
                            .any(|alias| alias.eq_ignore_ascii_case(family.trim()))
                });
                if !exists {
                    return Err(format!(
                        "font family {family:?} is not installed; run `settings fonts list --query` first"
                    ));
                }
                let selection = ltk_fonts::FontSelection {
                    family,
                    size_pt: size,
                    weight,
                    slant,
                };
                match slot_name {
                    "interface" => patch.interface = Some(selection),
                    "document" => patch.document = Some(selection),
                    "monospace" => patch.monospace = Some(selection),
                    "titlebar" => patch.titlebar = Some(selection),
                    _ => unreachable!(),
                }
            } else if family.is_some() || size.is_some() || weight.is_some() || slant.is_some() {
                return Err("--family/--size/--weight/--slant require --slot".into());
            }
            let updated = ltk_fonts::apply_settings(&patch).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "applied": true,
                    "settings": updated,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::Preview { family, size, text } => {
            let family = match family {
                Some(family) => family,
                None => ltk_fonts::read_settings()
                    .map(|settings| settings.interface.family)
                    .unwrap_or_else(|_| "Sans".to_string()),
            };
            let rendered = ltk_fonts::preview(&family, size).map_err(|e| e.to_string())?;
            let custom: Option<String> = text.map(|value| {
                value
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(ltk_fonts::MAX_PREVIEW_CHARS)
                    .collect()
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "description": rendered.description,
                    "english": rendered.english,
                    "chinese": rendered.chinese,
                    "custom": custom,
                    "supports_chinese_hint": rendered.supports_chinese_hint,
                    "note": "Read-only preview metadata; no settings were modified.",
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::Watch {
            interval_ms,
            max_events,
        } => {
            let interval = std::time::Duration::from_millis(interval_ms.max(100));
            let mut previous = ltk_fonts::read_settings().map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "event": "initial",
                    "settings": previous,
                }))
                .map_err(|e| e.to_string())?
            );
            let mut events = 0u64;
            loop {
                std::thread::sleep(interval);
                let current = match ltk_fonts::read_settings() {
                    Ok(current) => current,
                    Err(err) => {
                        println!(
                            "{}",
                            serde_json::json!({"event": "error", "message": err.to_string()})
                        );
                        continue;
                    }
                };
                if current != previous {
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                    println!(
                        "{}",
                        serde_json::to_string(&serde_json::json!({
                            "event": "changed",
                            "settings": current,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                    previous = current;
                    events = events.saturating_add(1);
                    if max_events > 0 && events >= max_events {
                        break;
                    }
                }
            }
            Ok(())
        }
        FontsCommand::Import { path } => {
            let (paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let store = ConfigStore::new(&cfg_path);
            let cfg = store.load().map_err(|e| e.to_string())?.config;
            fonts_require_enabled(&cfg)?;
            let fonts = fonts_store_for(&paths)?;
            let result = fonts.import(&path).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::Imported => {
            let (paths, _cfg_path) = resolve_paths(override_config, global_portable)?;
            let fonts = fonts_store_for(&paths)?;
            let list = fonts.list().map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "root": fonts.root(),
                    "count": list.len(),
                    "fonts": list,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::Remove { selector } => {
            let (paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let store = ConfigStore::new(&cfg_path);
            let cfg = store.load().map_err(|e| e.to_string())?.config;
            fonts_require_enabled(&cfg)?;
            let fonts = fonts_store_for(&paths)?;
            let result = fonts.remove(&selector).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "removed": result.removed,
                    "cache_refreshed": result.cache_refreshed,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::LetterSpacing { px, clear } => {
            let (paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let store = ConfigStore::new(&cfg_path);
            let mut cfg = store.load().map_err(|e| e.to_string())?.config;
            fonts_require_enabled(&cfg)?;
            let tenths = if clear {
                0u16
            } else {
                let px = px.ok_or_else(|| "provide --px <0..=4.0> or --clear".to_string())?;
                if !px.is_finite() || !(0.0..=4.0).contains(&px) {
                    return Err("letter spacing must be within 0..=4.0 px".into());
                }
                (px * 10.0).round() as u16
            };
            let manager = ltk_fonts::GtkCssManager::new(fonts_config_home_for(&paths)?);
            let previous = cfg.fonts.letter_spacing_tenths_px;
            let status = manager
                .apply_letter_spacing(tenths)
                .map_err(|e| e.to_string())?;
            cfg.fonts.letter_spacing_tenths_px = tenths;
            if let Err(err) = store.save(&cfg) {
                let _ = manager.apply_letter_spacing(previous);
                return Err(format!("failed to save font config: {err}"));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "applied": true,
                    "gtk": status,
                    "note": "GTK text views honour this; GtkLabel and non-GTK apps do not. Restart apps after changing.",
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::Width { percent } => {
            let (paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let store = ConfigStore::new(&cfg_path);
            let mut cfg = store.load().map_err(|e| e.to_string())?.config;
            fonts_require_enabled(&cfg)?;
            let manager = ltk_fonts::FontconfigWidthManager::new(fonts_config_home_for(&paths)?);
            let previous = cfg.fonts.width_percent;
            let status = manager.apply(percent).map_err(|e| e.to_string())?;
            let cache_refreshed = ltk_fonts::refresh_fontconfig_cache().is_ok();
            cfg.fonts.width_percent = percent;
            if let Err(err) = store.save(&cfg) {
                let _ = manager.apply(previous);
                return Err(format!("failed to save font config: {err}"));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "applied": true,
                    "fontconfig": status,
                    "cache_refreshed": cache_refreshed,
                    "restart_required": true,
                    "note": "Fontconfig matrix X scaling verified on GTK3/Pango; restart running apps to apply. Applies to all Fontconfig fonts including monospace.",
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::AdvancedStatus => {
            let (paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let cfg = ConfigStore::new(&cfg_path)
                .load()
                .map_err(|e| e.to_string())?
                .config;
            let home = fonts_config_home_for(&paths)?;
            let status = ltk_fonts::combined_status(&home).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "enabled": cfg.fonts.enabled,
                    "config_width_percent": cfg.fonts.width_percent,
                    "config_letter_spacing_tenths_px": cfg.fonts.letter_spacing_tenths_px,
                    "managed": status,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        FontsCommand::ResetAdvanced => {
            let (paths, cfg_path) = resolve_paths(override_config, global_portable)?;
            let store = ConfigStore::new(&cfg_path);
            let mut cfg = store.load().map_err(|e| e.to_string())?.config;
            fonts_require_enabled(&cfg)?;
            let home = fonts_config_home_for(&paths)?;
            let previous_spacing = cfg.fonts.letter_spacing_tenths_px;
            let previous_width = cfg.fonts.width_percent;
            let status = ltk_fonts::reset_advanced(&home).map_err(|e| e.to_string())?;
            cfg.fonts.letter_spacing_tenths_px = 0;
            cfg.fonts.width_percent = 100;
            if let Err(err) = store.save(&cfg) {
                let _ = ltk_fonts::GtkCssManager::new(home.clone())
                    .apply_letter_spacing(previous_spacing);
                let _ = ltk_fonts::FontconfigWidthManager::new(home).apply(previous_width);
                return Err(format!("failed to save font config: {err}"));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "reset": true,
                    "managed": status,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
    }
}
