//! `NearbyService`, `ltk_core::Module` integration (`nearby.mta`), and opt-in Nautilus script helper.

use crate::error::{NearbyError, Result};
use crate::history::HistoryStore;
use crate::network::JournalStore;
use crate::probe::{probe_hardware, NearbyHardwareProbe};
use crate::vendor::{
    builtin_vendor_profiles, enabled_vendor_set, MtaVendor, ProtocolAdapter, ProtocolFamily,
    ReservedProtocolAdapter, VendorProfile,
};
use ltk_core::module::{BoxFuture, CancellationToken, Module, ModuleDescriptor, ModuleHealth};
use ltk_core::{AppPaths, NearbyConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Canonical module identifier registered in `ModuleRegistry`.
pub const NEARBY_MODULE_ID: &str = "nearby.mta";

/// Nautilus script filename placed in `~/.local/share/nautilus/scripts/` only upon explicit user opt-in.
pub const NAUTILUS_SCRIPT_NAME: &str = "Send via LinuxToolKit Nearby";

/// Runtime snapshot exposed to tray (`Nearby sharing`) and CLI status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NearbyStatusSnapshot {
    /// Module ID (`nearby.mta`).
    pub module_id: String,
    /// Whether the module is enabled in config (`false` by default).
    pub configured_enabled: bool,
    /// Whether the module is actively running inside the current daemon process.
    pub running: bool,
    /// Effective enabled state (`configured_enabled && running`).
    pub enabled: bool,
    /// Whether the device is currently discoverable (`false` by default).
    pub visible: bool,
    /// Auto-accept master toggle (always restricted to verified trusted peers).
    pub auto_accept: bool,
    /// Enabled vendor IDs (all MTA brands by default, not vivo-only).
    pub enabled_vendors: Vec<String>,
    /// Active reserved adapter stubs (never substituting for MTA).
    pub reserved_protocols: Vec<String>,
    /// Whether an unfinished network recovery journal exists.
    pub pending_network_recovery: bool,
    /// Latest hardware readiness summary if probed.
    pub note: String,
}

/// Active multi-vendor MTA protocol adapter descriptor.
#[derive(Debug, Clone)]
pub struct MtaProtocolAdapter {
    vendors: Vec<MtaVendor>,
}

impl MtaProtocolAdapter {
    /// Builds an MTA adapter covering all configured vendors.
    pub fn from_config(config: &NearbyConfig) -> Self {
        let set: BTreeSet<MtaVendor> = enabled_vendor_set(&config.supported_vendors);
        Self {
            vendors: set.into_iter().collect(),
        }
    }
}

impl ProtocolAdapter for MtaProtocolAdapter {
    fn family(&self) -> ProtocolFamily {
        ProtocolFamily::Mta
    }

    fn name(&self) -> &'static str {
        "mta (vivo/OPPO/OnePlus/realme/Xiaomi/Honor/Meizu/Lenovo)"
    }

    fn is_implemented(&self) -> bool {
        true
    }

    fn supported_vendors(&self) -> Vec<MtaVendor> {
        self.vendors.clone()
    }
}

/// Stateful coordinator for the `nearby.mta` optional module.
pub struct NearbyService {
    config: Mutex<NearbyConfig>,
    paths: AppPaths,
    active: Mutex<bool>,
}

impl NearbyService {
    /// Creates a new service bound to `paths` and `config`.
    pub fn new(paths: AppPaths, config: NearbyConfig) -> Self {
        Self {
            config: Mutex::new(config),
            paths,
            active: Mutex::new(false),
        }
    }

    /// Returns the built-in multi-vendor MTA profile table.
    pub fn vendor_profiles(&self) -> Vec<VendorProfile> {
        builtin_vendor_profiles()
    }

    /// Returns the live status snapshot without mutating host network or Bluetooth state.
    pub fn status(&self) -> NearbyStatusSnapshot {
        let cfg = self.config.lock().map(|g| g.clone()).unwrap_or_default();
        let active = self.active.lock().is_ok_and(|g| *g);
        let journal_store = JournalStore::new(&self.paths.state_dir);
        let pending_network_recovery = journal_store
            .load()
            .ok()
            .flatten()
            .is_some_and(|j| j.state != crate::network::TxState::Restored);

        let reserved = [
            ReservedProtocolAdapter::localsend(),
            ReservedProtocolAdapter::quick_share(),
            ReservedProtocolAdapter::airdrop(),
        ]
        .iter()
        .map(|a| a.name().to_string())
        .collect();

        let adapter = MtaProtocolAdapter::from_config(&cfg);
        let note = if !cfg.enabled {
            "disabled by default; enable explicitly in config or CLI".to_string()
        } else if !active {
            "enabled in config; module not currently running".to_string()
        } else {
            "running (MTA multi-vendor state machine active; full phone TLS/WSS wire transport awaits live device acceptance)".to_string()
        };

        NearbyStatusSnapshot {
            module_id: NEARBY_MODULE_ID.to_string(),
            configured_enabled: cfg.enabled,
            running: active,
            enabled: cfg.enabled && active,
            visible: cfg.enabled && active && cfg.visible,
            auto_accept: cfg.auto_accept,
            enabled_vendors: adapter
                .supported_vendors()
                .into_iter()
                .map(|v| v.id().to_string())
                .collect(),
            reserved_protocols: reserved,
            pending_network_recovery,
            note,
        }
    }

    /// Runs a live read-only hardware capability probe.
    pub fn probe(&self) -> NearbyHardwareProbe {
        probe_hardware()
    }

    /// Returns the redacted history store.
    pub fn history(&self) -> HistoryStore {
        let limit = self
            .config
            .lock()
            .map(|g| g.history_max_entries)
            .unwrap_or(200);
        HistoryStore::new(&self.paths.data_dir, limit)
    }

    /// Returns the transactional network recovery journal store.
    pub fn journal(&self) -> JournalStore {
        JournalStore::new(&self.paths.state_dir)
    }

    /// Installs the opt-in Nautilus right-click script pointing explicitly to `daemon_bin`.
    pub fn install_nautilus_script(daemon_bin: &Path) -> Result<PathBuf> {
        if !daemon_bin.is_absolute() {
            return Err(NearbyError::FileSafety(
                "daemon binary path must be absolute".into(),
            ));
        }
        let scripts_dir = nautilus_scripts_dir()?;
        fs::create_dir_all(&scripts_dir)
            .map_err(|err| NearbyError::Io(format!("create nautilus scripts dir failed: {err}")))?;
        let target = scripts_dir.join(NAUTILUS_SCRIPT_NAME);
        let escaped_bin = shell_single_quote(&daemon_bin.to_string_lossy());
        let body = format!(
            "#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-only\n# Opt-in LinuxToolKit Nearby Sharing Nautilus script.\nif [ -z \"$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS\" ]; then\n  exit 0\nfi\nexec {escaped_bin} nearby queue-send\n"
        );
        ltk_core::write_atomic_private_file(&target, body.as_bytes())?;
        let mut perms = fs::metadata(&target)
            .map_err(|err| NearbyError::Io(err.to_string()))?
            .permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&target, perms).map_err(|err| NearbyError::Io(err.to_string()))?;
        Ok(target)
    }

    /// Removes the opt-in Nautilus script if present (refusing symlinks).
    pub fn uninstall_nautilus_script() -> Result<bool> {
        let target = nautilus_scripts_dir()?.join(NAUTILUS_SCRIPT_NAME);
        match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(NearbyError::FileSafety(
                        "refusing to delete symlinked Nautilus script".into(),
                    ));
                }
                fs::remove_file(&target).map_err(|err| NearbyError::Io(err.to_string()))?;
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(NearbyError::Io(err.to_string())),
        }
    }
}

fn nautilus_scripts_dir() -> Result<PathBuf> {
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/share"))
        })
        .ok_or_else(|| NearbyError::Unavailable("cannot resolve XDG_DATA_HOME".into()))?;
    Ok(data_home.join("nautilus/scripts"))
}

fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// `ltk_core::Module` wrapper exposing `nearby.mta` inside `ModuleRegistry`.
pub struct NearbyModule {
    service: Arc<NearbyService>,
}

impl NearbyModule {
    /// Wraps a [`NearbyService`] instance.
    pub fn new(service: Arc<NearbyService>) -> Self {
        Self { service }
    }
}

impl Module for NearbyModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: NEARBY_MODULE_ID.to_string(),
            display_name: "MTA Native Nearby Sharing (Multi-Vendor)".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            dependencies: vec!["core.health".to_string()],
            permissions: vec![
                "bluetooth:ble:opt-in".to_string(),
                "network:wifi-p2p:opt-in".to_string(),
            ],
            timeout_ms: 5_000,
        }
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, ltk_core::Result<()>> {
        let svc = Arc::clone(&self.service);
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Ok(());
            }
            if let Ok(mut active) = svc.active.lock() {
                *active = true;
            }
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, ltk_core::Result<()>> {
        let svc = Arc::clone(&self.service);
        Box::pin(async move {
            if let Ok(mut active) = svc.active.lock() {
                *active = false;
            }
            Ok(())
        })
    }

    fn health(&self) -> BoxFuture<'_, ModuleHealth> {
        let snap = self.service.status();
        Box::pin(async move {
            ModuleHealth {
                ok: !snap.pending_network_recovery,
                message: format!(
                    "enabled={} visible={} vendors={} pending_recovery={}",
                    snap.enabled,
                    snap.visible,
                    snap.enabled_vendors.len(),
                    snap.pending_network_recovery
                ),
            }
        })
    }
}
