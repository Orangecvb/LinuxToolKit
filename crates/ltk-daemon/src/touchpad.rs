//! Touchpad hardware discovery and reversible GNOME Wayland settings CLI.

use clap::Subcommand;
use ltk_core::{read_file_bounded_nofollow, write_atomic_private_file, AppPaths, ConfigStore};
use ltk_platform::{
    apply_gnome_touchpad_patch, probe_touchpad_report, read_gnome_touchpad_settings,
    GnomeTouchpadSettings, TouchpadSettingsPatch,
};
use std::path::PathBuf;

const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Probes touchpad hardware metadata (read-only sysfs) and desktop settings.
    Probe,
    /// Prints current GNOME touchpad settings alongside `[touchpad]` config.
    Show,
    /// Applies validated reversible changes to `org.gnome.desktop.peripherals.touchpad`.
    Apply {
        /// Toggle natural scrolling.
        #[arg(long, action = clap::ArgAction::Set)]
        natural_scroll: Option<bool>,
        /// Toggle tap-to-click.
        #[arg(long, action = clap::ArgAction::Set)]
        tap_to_click: Option<bool>,
        /// Toggle tap-and-drag.
        #[arg(long, action = clap::ArgAction::Set)]
        tap_and_drag: Option<bool>,
        /// Toggle disable-while-typing (palm rejection).
        #[arg(long, action = clap::ArgAction::Set)]
        disable_while_typing: Option<bool>,
        /// Toggle two-finger scrolling.
        #[arg(long, action = clap::ArgAction::Set)]
        two_finger_scrolling: Option<bool>,
        /// Toggle edge scrolling.
        #[arg(long, action = clap::ArgAction::Set)]
        edge_scrolling: Option<bool>,
        /// Toggle middle-click emulation.
        #[arg(long, action = clap::ArgAction::Set)]
        middle_click_emulation: Option<bool>,
        /// Pointer speed in `-1.0..=1.0`.
        #[arg(long, allow_hyphen_values = true)]
        speed: Option<f64>,
        /// Acceleration profile (`default`, `flat`, `adaptive`).
        #[arg(long)]
        accel_profile: Option<String>,
        /// Click method (`default`, `fingers`, `areas`).
        #[arg(long)]
        click_method: Option<String>,
        /// Send-events mode (`enabled`, `disabled`, `disabled-on-external-mouse`).
        #[arg(long)]
        send_events: Option<String>,
    },
    /// Saves a private JSON snapshot of current GNOME touchpad settings for rollback.
    Snapshot {
        /// Output snapshot path (`0o600` atomic write).
        dest: PathBuf,
    },
    /// Restores GNOME touchpad settings from a previously saved snapshot JSON.
    Restore {
        /// Input snapshot path (regular non-symlink file).
        src: PathBuf,
    },
}

pub(crate) fn dispatch(
    command: Command,
    config_override: Option<&PathBuf>,
    portable: Option<&PathBuf>,
) -> Result<(), String> {
    match command {
        Command::Probe => {
            let report = probe_touchpad_report();
            let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        Command::Show => {
            let paths = AppPaths::resolve_with_portable(portable.map(PathBuf::as_path))
                .map_err(|e| e.to_string())?;
            let cfg_path = config_override
                .cloned()
                .unwrap_or_else(|| paths.config_file());
            let loaded = ConfigStore::new(&cfg_path)
                .load()
                .map_err(|e| e.to_string())?;
            let gnome = read_gnome_touchpad_settings().ok();
            let payload = serde_json::json!({
                "config": loaded.config.touchpad,
                "gnome_touchpad": gnome,
            });
            let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        Command::Apply {
            natural_scroll,
            tap_to_click,
            tap_and_drag,
            disable_while_typing,
            two_finger_scrolling,
            edge_scrolling,
            middle_click_emulation,
            speed,
            accel_profile,
            click_method,
            send_events,
        } => {
            let patch = TouchpadSettingsPatch {
                natural_scroll,
                tap_to_click,
                tap_and_drag,
                disable_while_typing,
                two_finger_scrolling_enabled: two_finger_scrolling,
                edge_scrolling_enabled: edge_scrolling,
                middle_click_emulation,
                speed,
                accel_profile,
                click_method,
                send_events,
            };
            if patch.is_empty() {
                return Err("no touchpad setting specified; use --help to list flags".into());
            }
            let updated = apply_gnome_touchpad_patch(&patch).map_err(|e| e.to_string())?;
            let text = serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        Command::Snapshot { dest } => {
            let current = read_gnome_touchpad_settings().map_err(|e| e.to_string())?;
            let raw = serde_json::to_vec_pretty(&current).map_err(|e| e.to_string())?;
            write_atomic_private_file(&dest, &raw).map_err(|e| e.to_string())?;
            let payload = serde_json::json!({
                "saved": true,
                "path": dest,
            });
            println!("{}", payload);
            Ok(())
        }
        Command::Restore { src } => {
            let Some(raw) =
                read_file_bounded_nofollow(&src, MAX_SNAPSHOT_BYTES).map_err(|e| e.to_string())?
            else {
                return Err(format!("snapshot file not found: {}", src.display()));
            };
            let snap: GnomeTouchpadSettings =
                serde_json::from_slice(&raw).map_err(|e| format!("invalid snapshot JSON: {e}"))?;
            let patch = TouchpadSettingsPatch {
                natural_scroll: Some(snap.natural_scroll),
                tap_to_click: Some(snap.tap_to_click),
                tap_and_drag: Some(snap.tap_and_drag),
                disable_while_typing: Some(snap.disable_while_typing),
                two_finger_scrolling_enabled: Some(snap.two_finger_scrolling_enabled),
                edge_scrolling_enabled: Some(snap.edge_scrolling_enabled),
                middle_click_emulation: Some(snap.middle_click_emulation),
                speed: Some(snap.speed),
                accel_profile: Some(snap.accel_profile),
                click_method: Some(snap.click_method),
                send_events: Some(snap.send_events),
            };
            let updated = apply_gnome_touchpad_patch(&patch).map_err(|e| e.to_string())?;
            let text = serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
    }
}
