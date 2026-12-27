//! Multi-vendor MTA nearby sharing CLI control plane (`ltk-daemon nearby ...`).

use clap::{Subcommand, ValueEnum};
use ltk_core::{AppPaths, ConfigStore};
use ltk_nearby::{
    enabled_vendor_set, scan_mta_peers, AdvMode, JournalStore, NearbyService, NetworkBaseline,
    NetworkRollbackExecutor, OwnedResource,
};
use std::path::PathBuf;
use std::process::Command as SysCommand;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliAdvMode {
    Auto,
    Extended,
    Legacy,
    GattOnly,
}

impl From<CliAdvMode> for AdvMode {
    fn from(v: CliAdvMode) -> Self {
        match v {
            CliAdvMode::Auto => Self::Auto,
            CliAdvMode::Extended => Self::Extended,
            CliAdvMode::Legacy => Self::Legacy,
            CliAdvMode::GattOnly => Self::GattOnly,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Prints current nearby sharing module status (defaults to disabled/invisible).
    Status,
    /// Runs a strictly read-only probe of BlueZ, NetworkManager, Wi-Fi P2P, rfkill, and Secret Service.
    Probe,
    /// Lists all supported MTA vendor ecosystems (vivo, OPPO, OnePlus, realme, Xiaomi, Honor, etc.).
    Vendors,
    /// Advertises this host via BLE + GATT (`0x3331`/`0x9955`) so vivo/OPPO/Xiaomi phones see it.
    Advertise {
        /// Broadcast display name (defaults to config `nearby.device_name`, e.g. `LinuxToolKit`).
        #[arg(long)]
        name: Option<String>,
        /// How long to remain discoverable in seconds (5..=600).
        #[arg(long, default_value_t = 60)]
        duration_secs: u64,
        /// Advertising mode (`gatt-only` prints exact legacy `ADV_IND`+`SCAN_RSP` `btmgmt` command
        /// for BlueZ 5.72; `auto` prefers single-PDU BLE 5 extended, which OriginOS 7 may drop).
        #[arg(long, value_enum, default_value_t = CliAdvMode::Auto)]
        mode: CliAdvMode,
    },
    /// Scans nearby BLE devices for multi-vendor MTA v1/v2 advertisements (redacted IDs).
    Scan {
        /// Discovery duration in seconds (1..=30).
        #[arg(long, default_value_t = 6)]
        timeout_secs: u64,
        /// Enumerate BlueZ cache only without starting active LE discovery.
        #[arg(long)]
        cached_only: bool,
    },
    /// Explicitly enables the nearby sharing module (stays invisible until `visible --on`).
    Enable,
    /// Disables the nearby sharing module and turns off visibility.
    Disable,
    /// Sets device visibility explicitly (requires module enabled).
    Visible {
        /// Turn visibility on.
        #[arg(long)]
        on: bool,
    },
    /// Lists trusted devices (only cryptographically verified entries may auto-accept).
    TrustList,
    /// Revokes a trusted device by opaque device_id.
    TrustRevoke {
        /// Trusted device identifier.
        device_id: String,
    },
    /// Prints redacted transfer history (no MAC, PSK, or full directory paths).
    History,
    /// Clears all stored nearby transfer history.
    ClearHistory,
    /// Runs idempotent rollback recovery for any unfinished network transaction journal.
    Recover,
    /// Installs the opt-in Nautilus right-click script (`~/.local/share/nautilus/scripts/`).
    InstallNautilusScript {
        /// Explicit absolute path to `ltk-daemon` binary (defaults to current executable).
        #[arg(long)]
        daemon_bin: Option<PathBuf>,
    },
    /// Removes the opt-in Nautilus right-click script.
    UninstallNautilusScript,
    /// Entrypoint invoked by the optional Nautilus script to stage selected files.
    QueueSend,
}

struct NmRollbackExec;

fn is_valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

impl NetworkRollbackExecutor for NmRollbackExec {
    fn remove_owned(&mut self, resource: &OwnedResource) -> ltk_nearby::Result<()> {
        let Some(uuid) = resource.uuid.as_deref() else {
            return Err(ltk_nearby::NearbyError::Network(
                "missing exact UUID for NetworkManager resource cleanup".into(),
            ));
        };
        if !is_valid_uuid(uuid) {
            return Err(ltk_nearby::NearbyError::Network(format!(
                "refusing invalid connection UUID format: {uuid}"
            )));
        }
        let output = SysCommand::new("nmcli")
            .env("LC_ALL", "C")
            .args(["connection", "delete", "uuid", uuid])
            .output()
            .map_err(|e| ltk_nearby::NearbyError::Network(e.to_string()))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        // Idempotent cleanup: already deleted connections count as cleanly removed.
        if stderr.contains("unknown connection")
            || stderr.contains("not found")
            || stderr.contains("未知连接")
            || stderr.contains("不存在")
        {
            return Ok(());
        }
        Err(ltk_nearby::NearbyError::Network(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ))
    }

    fn verify_baseline(&mut self, baseline: &NetworkBaseline) -> ltk_nearby::Result<bool> {
        let Some(ref expected_uuid) = baseline.active_connection_uuid else {
            return Ok(true);
        };
        let out = SysCommand::new("nmcli")
            .args(["-t", "-f", "UUID", "connection", "show", "--active"])
            .output()
            .map_err(|e| ltk_nearby::NearbyError::Network(e.to_string()))?;
        if !out.status.success() {
            return Ok(false);
        }
        let active = String::from_utf8_lossy(&out.stdout);
        Ok(active.lines().any(|line| line.trim() == expected_uuid))
    }
}

pub(crate) async fn dispatch(
    command: Command,
    override_config: Option<&PathBuf>,
    global_portable: Option<&PathBuf>,
) -> Result<(), String> {
    let paths = AppPaths::resolve_with_portable(global_portable.map(|p| p.as_path()))
        .map_err(|e| e.to_string())?;
    let cfg_path = override_config
        .cloned()
        .unwrap_or_else(|| paths.config_file());
    let store = ConfigStore::new(&cfg_path);
    let mut cfg = store.load().map_err(|e| e.to_string())?.config;
    let service = Arc::new(NearbyService::new(paths.clone(), cfg.nearby.clone()));

    match command {
        Command::Status => {
            println!(
                "{}",
                serde_json::to_string_pretty(&service.status()).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Probe => {
            let report = tokio::task::spawn_blocking(move || service.probe())
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Vendors => {
            println!(
                "{}",
                serde_json::to_string_pretty(&service.vendor_profiles())
                    .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Advertise {
            name,
            duration_secs,
            mode,
        } => {
            let secs = duration_secs.clamp(5, 600);
            let display_name = name.unwrap_or_else(|| cfg.nearby.device_name.clone());
            let (tx, mut rx) = tokio::sync::mpsc::channel(8);
            let (mut handle, sender_id) = ltk_nearby::start_mta_advertiser_with_mode(
                &display_name,
                secs as u16,
                mode.into(),
                tx,
            )
            .await
            .map_err(|e| e.to_string())?;
            let mut info = serde_json::json!({
                "advertising": handle.active_mode() != "gatt_only",
                "gatt_server": true,
                "adapter_path": handle.adapter_path(),
                "display_name": display_name,
                "adv_mode": handle.active_mode(),
                "name_frame_active": handle.name_frame_active(),
                "sender_id": format!("{:02x}{:02x}", sender_id[0], sender_id[1]),
                "duration_secs": secs,
                "service_uuid": ltk_nearby::UUID_MTA_V1_ADV,
                "gatt_service": ltk_nearby::UUID_MTA_V1_GATT_SERVICE,
            });
            if handle.active_mode() == "gatt_only" {
                let legacy_adv_hex =
                    ltk_nearby::encode_hex(&ltk_nearby::encode_legacy_adv_data(sender_id));
                let legacy_scan_rsp_hex = ltk_nearby::encode_hex(
                    &ltk_nearby::encode_legacy_scan_rsp(sender_id, &display_name),
                );
                let idx = handle.adapter_index().unwrap_or(0);
                info["legacy_adv_hex"] = serde_json::Value::String(legacy_adv_hex.clone());
                info["legacy_scan_rsp_hex"] =
                    serde_json::Value::String(legacy_scan_rsp_hex.clone());
                info["btmgmt_cmd"] = serde_json::Value::String(format!(
                    "sudo btmgmt --index {idx} add-adv -c -d {legacy_adv_hex} -s {legacy_scan_rsp_hex} -D {secs} 1"
                ));
            }
            println!("{info}");
            let deadline = tokio::time::sleep(Duration::from_secs(secs));
            tokio::pin!(deadline);
            tokio::select! {
                _ = &mut deadline => {}
                _ = tokio::signal::ctrl_c() => {}
                Some(hs) = rx.recv() => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "incoming_p2p_handshake",
                            "sender_id": hs.id,
                            "port": hs.port,
                            "has_key": hs.key.is_some(),
                            "note": "credentials redacted & zeroized; WSS/TLS transfer awaits audited TLS crates"
                        })
                    );
                }
            }
            handle.stop().await;
            println!("{}", serde_json::json!({"advertising": false}));
            Ok(())
        }
        Command::Scan {
            timeout_secs,
            cached_only,
        } => {
            let vendors = enabled_vendor_set(&cfg.nearby.supported_vendors);
            let secs = timeout_secs.clamp(1, 30);
            let peers = scan_mta_peers(Duration::from_secs(secs), &vendors, !cached_only)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "timeout_secs": secs,
                    "active_discovery": !cached_only,
                    "enabled_vendors": cfg.nearby.supported_vendors,
                    "mta_peers": peers,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Enable => {
            cfg.nearby.enabled = true;
            store.save(&cfg).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({"enabled": true, "visible": cfg.nearby.visible})
            );
            Ok(())
        }
        Command::Disable => {
            cfg.nearby.enabled = false;
            cfg.nearby.visible = false;
            store.save(&cfg).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({"enabled": false, "visible": false})
            );
            Ok(())
        }
        Command::Visible { on } => {
            if on && !cfg.nearby.enabled {
                return Err(
                    "nearby sharing is disabled; run `ltk-daemon nearby enable` first".into(),
                );
            }
            cfg.nearby.visible = on;
            store.save(&cfg).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({"enabled": cfg.nearby.enabled, "visible": on})
            );
            Ok(())
        }
        Command::TrustList => {
            println!(
                "{}",
                serde_json::to_string_pretty(&cfg.nearby.trusted_devices)
                    .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::TrustRevoke { device_id } => {
            let before = cfg.nearby.trusted_devices.len();
            cfg.nearby
                .trusted_devices
                .retain(|d| d.device_id != device_id);
            let removed = cfg.nearby.trusted_devices.len() != before;
            store.save(&cfg).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({"device_id": device_id, "revoked": removed})
            );
            Ok(())
        }
        Command::History => {
            let entries = service.history().list().map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::ClearHistory => {
            service.history().clear().map_err(|e| e.to_string())?;
            println!("{}", serde_json::json!({"cleared": true}));
            Ok(())
        }
        Command::Recover => {
            let journal_store = JournalStore::new(&paths.state_dir);
            let mut exec = NmRollbackExec;
            let result = journal_store
                .rollback_idempotent(&mut exec)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::InstallNautilusScript { daemon_bin } => {
            let bin = match daemon_bin {
                Some(p) => p,
                None => std::env::current_exe().map_err(|e| e.to_string())?,
            };
            let path = NearbyService::install_nautilus_script(&bin).map_err(|e| e.to_string())?;
            println!("{}", serde_json::json!({"installed": path}));
            Ok(())
        }
        Command::UninstallNautilusScript => {
            let removed = NearbyService::uninstall_nautilus_script().map_err(|e| e.to_string())?;
            println!("{}", serde_json::json!({"removed": removed}));
            Ok(())
        }
        Command::QueueSend => {
            let raw = std::env::var("NAUTILUS_SCRIPT_SELECTED_FILE_PATHS").unwrap_or_default();
            let count = raw.lines().filter(|l| !l.trim().is_empty()).count();
            if !cfg.nearby.enabled {
                return Err("nearby sharing is disabled; enable explicitly before sending".into());
            }
            println!(
                "{}",
                serde_json::json!({
                    "queued_files": count,
                    "status": "awaiting_peer_selection_and_tls_transport",
                })
            );
            Ok(())
        }
    }
}
