//! Multi-vendor MTA nearby sharing CLI control plane (`ltk-daemon nearby ...`).

use clap::{Subcommand, ValueEnum};
use ltk_core::{
    write_atomic_private, AppPaths, CancellationSource, CancellationToken, ConfigStore,
    KeepNetworkAuthorization, SingleInstanceLock,
};
use ltk_nearby::{
    enabled_vendor_set, scan_mta_peers, AdvMode, HotspotBand, JournalStore, NearbyService,
    NetworkBaseline, NetworkRollbackExecutor, NetworkSessionOptions, OwnedResource,
};
use std::io::{BufRead, IsTerminal, Read};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command as SysCommand, Stdio};
use std::sync::{atomic::AtomicU64, Arc};
use std::time::Duration;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliAdvMode {
    Auto,
    Extended,
    Legacy,
    Receive,
    GattOnly,
}

impl From<CliAdvMode> for AdvMode {
    fn from(v: CliAdvMode) -> Self {
        match v {
            CliAdvMode::Auto => Self::Auto,
            CliAdvMode::Extended => Self::Extended,
            CliAdvMode::Legacy => Self::Legacy,
            CliAdvMode::Receive => Self::Receive,
            CliAdvMode::GattOnly => Self::GattOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub(crate) enum CliHotspotBand {
    Auto,
    #[value(name = "2.4")]
    Ghz2_4,
    #[value(name = "5")]
    Ghz5,
}

impl CliHotspotBand {
    fn forced_band(self) -> Option<ltk_nearby::WifiBand> {
        match self {
            Self::Auto => None,
            Self::Ghz2_4 => Some(ltk_nearby::WifiBand::Ghz2_4),
            Self::Ghz5 => Some(ltk_nearby::WifiBand::Ghz5),
        }
    }
}

impl From<CliHotspotBand> for HotspotBand {
    fn from(band: CliHotspotBand) -> Self {
        match band {
            CliHotspotBand::Auto | CliHotspotBand::Ghz2_4 => Self::Ghz2_4,
            CliHotspotBand::Ghz5 => Self::Ghz5,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliTransferPolicy {
    Smart,
    KeepNetworkFirst,
    HighSpeedFirst,
    #[value(name = "2.4-only")]
    Band24Only,
    #[value(name = "5-only")]
    Band5Only,
}

impl From<CliTransferPolicy> for ltk_core::TransferPolicyMode {
    fn from(p: CliTransferPolicy) -> Self {
        match p {
            CliTransferPolicy::Smart => Self::Smart,
            CliTransferPolicy::KeepNetworkFirst => Self::KeepNetworkFirst,
            CliTransferPolicy::HighSpeedFirst => Self::HighSpeedFirst,
            CliTransferPolicy::Band24Only => Self::Band24Only,
            CliTransferPolicy::Band5Only => Self::Band5Only,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliNicPref {
    Auto,
    Prefer,
    Off,
}

impl From<CliNicPref> for ltk_core::IndependentNicPreference {
    fn from(p: CliNicPref) -> Self {
        match p {
            CliNicPref::Auto => Self::Auto,
            CliNicPref::Prefer => Self::Prefer,
            CliNicPref::Off => Self::Off,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliKeepNetworkAuth {
    /// Ask for the administrator password (polkit prompt) for every keep-network session.
    Prompt,
    /// Install a polkit rule once so later keep-network sessions need no password prompt.
    Remember,
}

impl From<CliKeepNetworkAuth> for KeepNetworkAuthorization {
    fn from(mode: CliKeepNetworkAuth) -> Self {
        match mode {
            CliKeepNetworkAuth::Prompt => Self::Prompt,
            CliKeepNetworkAuth::Remember => Self::Remember,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Prints current nearby sharing module status (defaults to disabled/invisible).
    Status,
    /// Runs a strictly read-only probe of BlueZ, NetworkManager, Wi-Fi P2P, rfkill, and Secret Service.
    Probe,
    /// Queries pure-Rust nl80211 wireless capabilities, regulatory rules, and band plans.
    Caps,
    /// Views or updates the unified transfer band and network-continuity policy.
    Policy {
        /// Transfer policy mode (`smart`, `keep-network-first`, `high-speed-first`, `2.4-only`, `5-only`).
        #[arg(long, value_enum)]
        mode: Option<CliTransferPolicy>,
        /// Allow temporary Wi-Fi disconnect fallback when explicitly consented.
        #[arg(long)]
        allow_temp_disconnect: Option<bool>,
        /// Allow automatic fallback from 5 GHz to 2.4 GHz.
        #[arg(long)]
        allow_band_fallback: Option<bool>,
        /// Remember per-peer band success/failure with TTL expiry.
        #[arg(long)]
        remember_peer_band: Option<bool>,
        /// Independent secondary wireless NIC preference.
        #[arg(long, value_enum)]
        prefer_independent_nic: Option<CliNicPref>,
        /// Show advanced wireless diagnostics in the desktop UI.
        #[arg(long)]
        diagnostics: Option<bool>,
    },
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
        /// Advertising mode. `receive` prefers separate advertising and scan-response frames.
        /// `gatt-only` prints the frames for diagnostics without registering a broadcast.
        #[arg(long, value_enum, default_value_t = CliAdvMode::Auto)]
        mode: CliAdvMode,
    },
    /// Receives files from a phone: hosts the `0x9955` GATT server, joins the phone's temporary
    /// Wi-Fi Direct group, and downloads over WSS/HTTPS (explicit consent flags required).
    Receive {
        /// Broadcast display name.
        #[arg(long)]
        name: Option<String>,
        /// Seconds to wait for a phone to connect (5..=600).
        #[arg(long, default_value_t = 120)]
        wait_secs: u64,
        /// Advertising mode. The default uses BlueZ split advertising when supported.
        #[arg(long, value_enum, default_value_t = CliAdvMode::Receive)]
        advertise_mode: CliAdvMode,
        /// Explicitly allow temporarily leaving the current Wi-Fi network (single-NIC hosts).
        #[arg(long)]
        approve_network_disconnect: bool,
        /// Explicitly allow this session to accept the phone's per-session self-signed TLS certificate.
        #[arg(long)]
        approve_self_signed_tls: bool,
        /// Accept the transfer offer without an interactive prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Sends files to a phone: hosts an ephemeral AP + TLS server, writes `CHAR_P2P` over GATT.
    Send {
        /// Redacted peer ID from `nearby scan` (e.g. `peer-65028e85`).
        #[arg(long)]
        peer: String,
        /// Optional 4-hex MTA sender ID from `nearby scan` (e.g. `7d2b`); used as fallback when
        /// the phone rotates its random BLE address between scan and send.
        #[arg(long)]
        sender_id: Option<String>,
        /// Explicitly allow temporarily leaving the current Wi-Fi network (single-NIC hosts).
        #[arg(long)]
        approve_network_disconnect: bool,
        /// Wi-Fi hotspot band (`auto` follows policy: 5 GHz preferred with 2.4 GHz fallback).
        #[arg(long, value_enum, default_value = "auto")]
        hotspot_band: CliHotspotBand,
        /// Optional channel width hint for keep-network GO (`auto`, `20`, `40`, `80`).
        #[arg(long, default_value = "auto")]
        channel_width: String,
        /// Keep the current Wi-Fi connection: start an independent Wi-Fi Direct GO on the
        /// dedicated P2P device through the privileged helper (`pkexec ltk-nearby-helper`)
        /// instead of switching networks. Mutually exclusive with --approve-network-disconnect.
        #[arg(long)]
        keep_network: bool,
        /// Files to send (regular files only).
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Sends over an already provisioned independent Wi-Fi Direct group.
    #[command(hide = true)]
    SendPreparedP2p {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        sender_id: Option<String>,
        #[arg(required = true)]
        files: Vec<PathBuf>,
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
    /// Sets the save directory for received nearby files (absolute non-symlink path).
    DownloadDir {
        /// Target download directory (supports `~/...`).
        path: String,
    },
    /// Configures how `nearby send --keep-network` authorizes the privileged helper
    /// (`prompt`: administrator password every time; `remember`: install a polkit rule once).
    KeepNetworkAuth {
        /// Authorization mode to store in the configuration.
        #[arg(value_enum)]
        mode: CliKeepNetworkAuth,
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

fn expand_home(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}

struct TransferInterrupt {
    cancel: CancellationToken,
    listener: tokio::task::JoinHandle<()>,
}

impl TransferInterrupt {
    fn listen() -> Result<Self, String> {
        use tokio::signal::unix::{signal, SignalKind};

        let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
        let mut terminate = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
        let (source, cancel) = CancellationSource::new();
        let listener = tokio::spawn(async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
            source.cancel();
            eprintln!("Cancelling nearby transfer and restoring the network. Press Ctrl+C again to exit immediately.");
            if interrupt.recv().await.is_some() {
                eprintln!("Forced exit. If network cleanup was interrupted, run `ltk-daemon nearby recover`.");
                std::process::exit(130);
            }
        });
        Ok(Self { cancel, listener })
    }
}

impl Drop for TransferInterrupt {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

async fn confirm_offer(yes: bool) -> bool {
    if yes {
        return true;
    }
    eprint!("Accept? [y/N] ");
    let (decision, answer) = tokio::sync::oneshot::channel();
    // Tokio's stdin runs on its blocking pool and can stall runtime shutdown.
    // This one-shot CLI reader can be left behind when the cancelled command exits.
    let reader = std::thread::Builder::new()
        .name("nearby-confirm".into())
        .spawn(move || {
            let mut line = String::new();
            let accepted = std::io::stdin()
                .lock()
                .take(64)
                .read_line(&mut line)
                .is_ok()
                && line.trim().eq_ignore_ascii_case("y");
            let _ = decision.send(accepted);
        });
    reader.is_ok() && answer.await.unwrap_or(false)
}

fn transfer_result<T>(
    result: Result<T, String>,
    cleanup: ltk_nearby::Result<()>,
) -> Result<T, String> {
    match (result, cleanup) {
        (result, Ok(())) => result,
        (result, Err(err)) => {
            let cleanup = format!("network teardown error: {err}; run `ltk-daemon nearby recover`");
            match result {
                Ok(_) => Err(cleanup),
                Err(transfer) => Err(format!("{transfer}; {cleanup}")),
            }
        }
    }
}

pub(crate) fn require_receive_band(
    policy: ltk_core::TransferPolicyMode,
    frequency_mhz: Option<u32>,
) -> Result<(), String> {
    use ltk_nearby::WifiBand;
    let required = match policy {
        ltk_core::TransferPolicyMode::Band24Only => WifiBand::Ghz2_4,
        ltk_core::TransferPolicyMode::Band5Only => WifiBand::Ghz5,
        _ => return Ok(()),
    };
    match frequency_mhz {
        Some(mhz) if WifiBand::from_freq_mhz(mhz) == Some(required) => Ok(()),
        Some(mhz) => Err(format!(
            "Receive requires {}, but the group is on {mhz} MHz",
            required.label()
        )),
        None => Err(format!(
            "Receive requires {}, but the group frequency could not be verified",
            required.label()
        )),
    }
}

struct NmRollbackExec;

fn is_valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Recovers any unfinished NetworkManager transaction left by an interrupted session before a new
/// session starts. Returns an error if resources could not be released safely.
fn recover_pending_network(state_dir: &std::path::Path) -> Result<(), String> {
    let store = JournalStore::new(state_dir);
    let mut exec = NmRollbackExec;
    let result = store
        .rollback_idempotent(&mut exec)
        .map_err(|e| e.to_string())?;
    if let Some(journal) = result {
        if matches!(journal.state, ltk_nearby::TxState::NeedsManualRecovery) {
            return Err(format!(
                "unfinished nearby network transaction could not be recovered: {}",
                journal
                    .note
                    .unwrap_or_else(|| "manual recovery required".into())
            ));
        }
    }
    Ok(())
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

pub(crate) struct SendRequest<'a> {
    pub peer: &'a str,
    pub sender_id: Option<&'a str>,
    pub device_name: &'a str,
    pub config_allows_disconnect: bool,
    pub session_user_consent: bool,
    pub hotspot_band: HotspotBand,
    pub forced_band: Option<ltk_nearby::WifiBand>,
    pub channel_width: &'a str,
    pub transfer_policy: ltk_core::TransferPolicyMode,
    pub allow_band_fallback: bool,
    pub remember_peer_band: bool,
    pub prefer_independent_nic: ltk_core::IndependentNicPreference,
    pub peer_supports_5ghz: Option<bool>,
    pub cancel: &'a CancellationToken,
    pub progress: Option<Arc<AtomicU64>>,
    /// Whether the user previously chose "remember" authorisation for the keep-network helper.
    pub remember_auth: bool,
    /// Optional history store directory (`data_dir`) and entry limit.
    pub history: Option<(PathBuf, usize)>,
}

fn remember_rule_marker(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join("nearby").join("polkit_rule_v2")
}

fn mark_remember_rule_installed(state_dir: &std::path::Path) -> Result<(), String> {
    let path = remember_rule_marker(state_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    write_atomic_private(&path, b"v2\n").map_err(|e| e.to_string())
}

fn clear_remember_rule_marker(state_dir: &std::path::Path) {
    let path = remember_rule_marker(state_dir);
    if let Err(err) = std::fs::remove_file(&path) {
        if err.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(error = %err, "failed to clear remembered polkit rule marker");
        }
    }
}

pub(crate) async fn send_files(
    state_dir: &std::path::Path,
    staged: Vec<ltk_nearby::StagedSendFile>,
    request: SendRequest<'_>,
    mut event: impl FnMut(serde_json::Value),
) -> Result<(), String> {
    let _lock = SingleInstanceLock::acquire(state_dir.join("nearby/network.lock"))
        .map_err(|error| error.to_string())?;
    recover_pending_network(state_dir)?;
    let session_id = ltk_core::random_hex_id().map_err(|e| e.to_string())?;
    let mut go = ltk_nearby::create_p2p_go_session_with_band(
        NetworkSessionOptions {
            journal_store: JournalStore::new(state_dir),
            session_id: &session_id,
            config_allows_disconnect: request.config_allows_disconnect,
            session_user_consent: request.session_user_consent,
            activation_timeout: Duration::from_secs(25),
            cancel: request.cancel,
        },
        request.hotspot_band,
    )
    .await
    .map_err(|e| e.to_string())?;

    event(serde_json::json!({
        "event": "p2p_ap_ready",
        "bind_ip": go.bind_ip.to_string(),
        "frequency_mhz": request.hotspot_band.frequency_mhz(),
    }));
    let run = send_over_link(
        &session_id,
        staged,
        &request,
        SendLink {
            bind_ip: go.bind_ip,
            ssid: &go.ssid,
            psk: &go.psk,
            mac: &go.local_mac,
            frequency_mhz: request.hotspot_band.frequency_mhz(),
        },
        &mut event,
    )
    .await;
    transfer_result(run, go.teardown().await)
}

struct SendLink<'a> {
    bind_ip: Ipv4Addr,
    ssid: &'a str,
    psk: &'a str,
    mac: &'a str,
    frequency_mhz: u32,
}

async fn send_over_link(
    session_id: &str,
    staged: Vec<ltk_nearby::StagedSendFile>,
    request: &SendRequest<'_>,
    link: SendLink<'_>,
    event: &mut impl FnMut(serde_json::Value),
) -> Result<(), String> {
    let file_count = staged.len() as u32;
    // Preserve the handshake allowance and reserve time for the quoted payload.
    // The transport still expires after 120 seconds without control or data activity.
    let transfer_bytes: u64 = staged.iter().map(|file| file.size_bytes).sum();
    let session_timeout = Duration::from_secs(180 + transfer_bytes.div_ceil(4 * 1024 * 1024));
    let device_name = request.device_name;
    let task_id = ltk_core::random_hex_id().map_err(|e| e.to_string())?;
    let server =
        ltk_nearby::MtaSenderServer::bind(link.bind_ip, 0, device_name.to_owned(), task_id, staged)
            .await
            .map_err(|e| e.to_string())?;
    let port = server.local_addr().port();
    ltk_nearby::send_gatt_p2p_handshake_selected(
        &ltk_nearby::PeerSelector {
            peer_id: Some(request.peer),
            sender_id: request.sender_id,
        },
        &ltk_nearby::OutgoingP2pHandshake {
            id: &session_id[..8.min(session_id.len())],
            name: device_name,
            ssid: link.ssid,
            psk: link.psk,
            mac: link.mac,
            freq: link.frequency_mhz,
            count: file_count,
            port,
        },
        request.cancel,
    )
    .await
    .map_err(|e| e.to_string())?;
    event(serde_json::json!({
        "event": "gatt_handshake_sent",
        "peer": request.peer,
        "port": port,
    }));
    match &request.progress {
        Some(progress) => {
            server
                .serve_once_with_progress(session_timeout, request.cancel.clone(), progress.clone())
                .await
        }
        None => {
            server
                .serve_once(session_timeout, request.cancel.clone())
                .await
        }
    }
    .map_err(|e| e.to_string())
}

const KEEP_NETWORK_START_TIMEOUT: Duration = Duration::from_secs(180);
const KEEP_NETWORK_STOP_TIMEOUT: Duration = Duration::from_secs(60);

fn is_auth_cancel_or_denied(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("prompt cancelled")
        || lower.contains("request dismissed")
        || lower.contains("authorization cancelled")
        || lower.contains("not authorized")
        || lower.contains("not installed")
        || lower.contains("untrusted")
}

/// Ensures the per-user polkit rule is installed *before* launching `ltk-nearby-helper` when
/// `remember_auth` is active and the marker file is absent, eliminating the first-time double prompt.
async fn ensure_remember_rule_before_helper(
    state_dir: &std::path::Path,
    remember_auth: bool,
) -> Result<(), String> {
    let has_delegated_caller = std::env::var_os("PKEXEC_UID").is_some()
        || std::env::var_os("SUDO_UID").is_some()
        || !effective_uid_is_root();
    if remember_auth && has_delegated_caller && !remember_rule_marker(state_dir).exists() {
        run_privileged_helper_action("install-polkit-rule").await?;
        mark_remember_rule_installed(state_dir)?;
    }
    Ok(())
}

/// Sends through an independent Wi-Fi Direct group owner created by the privileged helper
/// (`ltk-nearby-helper` via `pkexec`), leaving the current Wi-Fi connection untouched.
///
/// Follows the unified adaptive band policy: prefers same-channel 5 GHz, then other legal
/// non-DFS 5 GHz channels, then 2.4 GHz compatibility fallback (unless `5-only` or fallback disabled).
pub(crate) async fn send_files_keep_network(
    state_dir: &std::path::Path,
    staged: Vec<ltk_nearby::StagedSendFile>,
    request: SendRequest<'_>,
    mut event: impl FnMut(serde_json::Value),
) -> Result<(), String> {
    let _lock = SingleInstanceLock::acquire(state_dir.join("nearby/network.lock"))
        .map_err(|error| error.to_string())?;
    recover_pending_network(state_dir)?;

    let caps = ltk_nearby::probe_wireless_caps();
    let sta_freq = caps.primary_sta().and_then(|s| s.frequency_mhz);
    let band_history = ltk_nearby::PeerBandHistory::new(state_dir);
    let peer_key = request
        .sender_id
        .map(str::to_string)
        .unwrap_or_else(|| ltk_nearby::redact_mac(request.peer));
    let peer_record = if request.remember_peer_band {
        band_history.get(&peer_key)
    } else {
        None
    };

    let plan = ltk_nearby::plan_band_candidates(
        &caps,
        &ltk_nearby::BandPlanRequest {
            role: ltk_nearby::P2pRole::P2pGo,
            policy: request.transfer_policy,
            allow_band_fallback: request.allow_band_fallback,
            allow_temp_disconnect: false,
            prefer_independent_nic: request.prefer_independent_nic,
            forced_band: request.forced_band,
            peer_supports_5ghz: request.peer_supports_5ghz,
            peer_go_freq_mhz: None,
            peer_history: peer_record,
        },
    )
    .map_err(|e| e.to_string())?;

    let keep_candidates: Vec<_> = plan.into_iter().filter(|c| c.keep_network).collect();
    if keep_candidates.is_empty() {
        return Err(
            "no keep-network Wi-Fi Direct channel is eligible under current policy and regulatory rules"
                .into(),
        );
    }
    event(serde_json::json!({
        "event": "band_plan",
        "role": "P2P-GO",
        "sta_frequency_mhz": sta_freq,
        "candidates": keep_candidates.iter().map(|c| serde_json::json!({
            "frequency_mhz": c.frequency_mhz,
            "channel": c.channel,
            "band": c.band.label(),
            "concurrency_kind": c.concurrency_kind,
            "conditional_ir_concurrent": c.conditional_ir_concurrent,
        })).collect::<Vec<_>>(),
    }));

    let route_baseline = ltk_nearby::capture_route_dns_baseline();
    // Single-prompt UX fix: install rule once *before* starting helper if marker is missing.
    ensure_remember_rule_before_helper(state_dir, request.remember_auth).await?;

    let session_id = ltk_core::random_hex_id().map_err(|e| e.to_string())?;
    let mut attempt_errors = Vec::new();
    let mut active: Option<(KeepNetHelper, PreparedP2pGroup, ltk_nearby::BandCandidate)> = None;
    let mut fallback_from: Option<u32> = None;
    let mut fallback_reason: Option<String> = None;

    for (idx, candidate) in keep_candidates.iter().enumerate() {
        let freq = candidate.frequency_mhz.unwrap_or(2437);
        event(serde_json::json!({
            "event": "band_attempt",
            "attempt": idx + 1,
            "frequency_mhz": freq,
            "channel": candidate.channel,
            "band": candidate.band.label(),
            "concurrency_kind": candidate.concurrency_kind,
            "conditional_ir_concurrent": candidate.conditional_ir_concurrent,
        }));
        match KeepNetHelper::spawn(freq, request.channel_width, request.cancel, &session_id).await {
            Ok((helper, group)) => {
                if ltk_nearby::WifiBand::from_freq_mhz(group.frequency_mhz) != Some(candidate.band)
                {
                    let err = format!(
                        "Wi-Fi Direct group reported {} MHz after a {} MHz request, outside the selected {} band",
                        group.frequency_mhz,
                        freq,
                        candidate.band.label(),
                    );
                    return transfer_result(
                        Err(err),
                        helper.shutdown().await.map_err(ltk_nearby::NearbyError::Io),
                    );
                }
                active = Some((helper, group, candidate.clone()));
                break;
            }
            Err(mut err) => {
                if request.cancel.is_cancelled() || is_auth_cancel_or_denied(&err) {
                    return Err(err);
                }
                if candidate.conditional_ir_concurrent
                    && err.contains("wpa_supplicant rejected P2P_GROUP_ADD:")
                {
                    err.push_str(concat!(
                        ". This channel advertises NO_IR with conditional IR_CONCURRENT, ",
                        "which requires support from the system wireless stack",
                    ));
                }
                if request.remember_peer_band {
                    band_history.record_failure(&peer_key, freq);
                }
                if fallback_from.is_none() {
                    fallback_from = Some(freq);
                    fallback_reason = Some(err.clone());
                }
                event(serde_json::json!({
                    "event": "band_fallback",
                    "failed_frequency_mhz": freq,
                    "reason": err,
                }));
                attempt_errors.push(format!("{freq} MHz: {err}"));
            }
        }
    }

    let Some((helper, group, chosen)) = active else {
        return Err(format!(
            "All keep-network Wi-Fi Direct group attempts failed. {}",
            attempt_errors.join(" | "),
        ));
    };

    let has_delegated_caller = std::env::var_os("PKEXEC_UID").is_some()
        || std::env::var_os("SUDO_UID").is_some()
        || !effective_uid_is_root();
    if request.remember_auth && !group.polkit_rule_current && has_delegated_caller {
        // Fallback repair if an administrator removed the rule externally after marker creation.
        let repair = match run_privileged_helper_action("install-polkit-rule").await {
            Ok(()) => mark_remember_rule_installed(state_dir),
            Err(err) => Err(err),
        };
        if let Err(err) = repair {
            let cleanup = helper.shutdown().await;
            return Err(match cleanup {
                Ok(()) => err,
                Err(cleanup_err) => format!("{err}; helper teardown error: {cleanup_err}"),
            });
        }
    }

    let actual_freq = group.frequency_mhz;
    let actual_channel = ltk_nearby::freq_to_channel(actual_freq);
    let actual_band = ltk_nearby::WifiBand::from_freq_mhz(actual_freq)
        .map(|b| b.label())
        .unwrap_or("unknown");
    let group_ifname = group.group_ifname.clone();
    let total_bytes: u64 = staged.iter().map(|f| f.size_bytes).sum();
    let file_names: Vec<String> = staged.iter().map(|f| f.name.clone()).collect();
    let started_at = std::time::Instant::now();

    event(serde_json::json!({
        "event": "p2p_go_ready",
        "interface": group.group_ifname,
        "bind_ip": group.bind_ip.to_string(),
        "frequency_mhz": actual_freq,
        "requested_frequency_mhz": group.requested_frequency_mhz,
        "channel": actual_channel,
        "band": actual_band,
        "width_mhz": group.width_mhz,
        "role": "P2P-GO",
        "concurrency_kind": chosen.concurrency_kind,
        "sta_frequency_mhz": sta_freq,
        "subnet_collisions": group.subnet_collisions,
        "route_isolated": group.route_isolated,
        "keep_network": true,
        "fallback_from_mhz": fallback_from,
        "fallback_reason": fallback_reason,
    }));

    let link = SendLink {
        bind_ip: group.bind_ip,
        ssid: &group.ssid,
        psk: &group.psk,
        mac: &group.mac,
        frequency_mhz: actual_freq,
    };
    let run = send_over_link(&session_id, staged, &request, link, &mut event).await;
    let mid_continuity = ltk_nearby::check_continuity(&route_baseline, group_ifname.as_deref());
    let cleanup = helper.shutdown().await;
    let post_continuity = ltk_nearby::check_continuity(&route_baseline, None);

    event(serde_json::json!({
        "event": "network_continuity",
        "mid_transfer": mid_continuity,
        "post_transfer": post_continuity,
    }));

    let elapsed_secs = started_at.elapsed().as_secs_f64().max(0.001);
    let outcome = match (&run, &cleanup) {
        (Ok(()), Ok(())) => "completed",
        _ if request.cancel.is_cancelled() => "cancelled",
        _ => "failed",
    };
    if request.remember_peer_band {
        if run.is_ok() {
            let bps = (total_bytes > 0).then_some((total_bytes as f64 / elapsed_secs) as u64);
            band_history.record_success(&peer_key, actual_freq, bps);
        } else if !request.cancel.is_cancelled() {
            band_history.record_failure(&peer_key, actual_freq);
        }
    }
    if let Some((ref data_dir, limit)) = request.history {
        let store = ltk_nearby::HistoryStore::new(data_dir, limit);
        let _ = store.append(ltk_nearby::HistoryEntry {
            session_id: session_id.clone(),
            direction: ltk_nearby::TransferDirection::Send,
            peer_id: request.peer.to_string(),
            vendor: ltk_nearby::MtaVendor::GenericMta,
            file_names,
            total_bytes,
            outcome: outcome.to_string(),
            timestamp: String::new(),
        });
    }

    match (run, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(err)) => Err(format!("Wi-Fi Direct group teardown error: {err}")),
        (Err(err), Ok(())) => Err(err),
        (Err(err), Err(cleanup)) => Err(format!(
            "{err}; Wi-Fi Direct group teardown error: {cleanup}"
        )),
    }
}

pub(crate) struct KeepNetHelper {
    child: tokio::process::Child,
    stdin: Option<tokio::process::ChildStdin>,
    _stdout: tokio::io::BufReader<tokio::process::ChildStdout>,
    _stderr: Option<tokio::process::ChildStderr>,
}

impl KeepNetHelper {
    /// Launches the helper (through `pkexec` unless already root) and waits for its JSON handshake.
    async fn spawn(
        frequency_mhz: u32,
        channel_width: &str,
        cancel: &CancellationToken,
        session_id: &str,
    ) -> Result<(Self, PreparedP2pGroup), String> {
        use tokio::io::AsyncBufReadExt;

        let helper_path = helper_binary_path()?;
        let mut command = if effective_uid_is_root() {
            tokio::process::Command::new(&helper_path)
        } else {
            let mut command = tokio::process::Command::new("/usr/bin/pkexec");
            command.arg(&helper_path);
            command
        };
        command
            .arg("keep-network")
            .arg("--frequency-mhz")
            .arg(frequency_mhz.to_string())
            .arg("--channel-width")
            .arg(channel_width)
            .arg("--session-id")
            .arg(session_id)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|e| format!("failed to start ltk-nearby-helper: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "ltk-nearby-helper stdout pipe unavailable".to_string())?;
        let mut stderr = child.stderr.take();
        let mut reader = tokio::io::BufReader::new(stdout);
        let mut line = String::new();
        let mut cancel_watch = cancel.clone();
        let read = tokio::select! {
            read = tokio::time::timeout(KEEP_NETWORK_START_TIMEOUT, reader.read_line(&mut line)) => Some(read),
            _ = cancel_watch.cancelled() => None,
        };
        let read = match read {
            None => {
                let _ = child.kill().await;
                return Err("nearby operation cancelled".into());
            }
            Some(read) => read,
        };
        let announced = matches!(&read, Ok(Ok(len)) if *len > 0);
        if !announced {
            let _ = child.kill().await;
            let mut detail = String::new();
            if let Some(mut pipe) = stderr.take() {
                use tokio::io::AsyncReadExt;
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), pipe.read_to_string(&mut detail))
                        .await;
            }
            let detail = detail.trim();
            return Err(if detail.is_empty() {
                "ltk-nearby-helper exited before announcing the Wi-Fi Direct group (was the pkexec prompt cancelled?)".into()
            } else {
                format!("ltk-nearby-helper failed: {detail}")
            });
        }
        let group = PreparedP2pGroup::parse(line.trim().as_bytes())?;
        Ok((
            Self {
                child,
                stdin,
                _stdout: reader,
                _stderr: stderr,
            },
            group,
        ))
    }

    /// Closes the helper's stdin (which triggers its teardown) and waits for it to exit.
    pub(crate) async fn shutdown(mut self) -> Result<(), String> {
        drop(self.stdin.take());
        match tokio::time::timeout(KEEP_NETWORK_STOP_TIMEOUT, self.child.wait()).await {
            Ok(Ok(status)) if status.success() => Ok(()),
            Ok(Ok(status)) => Err(format!("ltk-nearby-helper exited with {status}")),
            Ok(Err(err)) => Err(format!("failed to wait for ltk-nearby-helper: {err}")),
            Err(_) => {
                let _ = self.child.kill().await;
                Err("ltk-nearby-helper did not finish teardown in time".into())
            }
        }
    }
}

fn effective_uid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Uid:").map(str::to_string))
        })
        .and_then(|rest| {
            rest.split_whitespace()
                .nth(1)
                .and_then(|value| value.parse::<u32>().ok())
        })
        == Some(0)
}

/// Resolves the trusted installed transfer helper. Development/testing builds must install the
/// helper to `/usr/bin` (root-owned, non-user-writable); user-writable build paths are never
/// passed to `pkexec`, and environment overrides are not honoured.
fn helper_binary_path() -> Result<PathBuf, String> {
    let installed = PathBuf::from("/usr/bin/ltk-nearby-helper");
    if is_regular_file_nofollow(&installed) {
        return Ok(installed);
    }
    Err("privileged helper /usr/bin/ltk-nearby-helper is not installed as a regular file; install the LinuxToolKit package".into())
}

/// Resolves the administrative helper (rule install/removal always requires administrator auth).
fn admin_binary_path() -> Result<PathBuf, String> {
    let installed = PathBuf::from("/usr/bin/ltk-nearby-admin");
    if is_regular_file_nofollow(&installed) {
        return Ok(installed);
    }
    Err("privileged helper /usr/bin/ltk-nearby-admin is not installed as a regular file; install the LinuxToolKit package".into())
}

fn is_regular_file_nofollow(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file() && !meta.file_type().is_symlink())
        .unwrap_or(false)
}

/// Runs a one-shot administrative helper action (`install-polkit-rule` / `remove-polkit-rule`).
/// This always uses `ltk-nearby-admin`, which is never covered by the remembered transfer rule,
/// so managing authorisation retains an explicit administrator authentication prompt.
async fn run_privileged_helper_action(action: &str) -> Result<(), String> {
    let admin_path = admin_binary_path()?;
    let mut command = if effective_uid_is_root() {
        tokio::process::Command::new(&admin_path)
    } else {
        let mut command = tokio::process::Command::new("/usr/bin/pkexec");
        command.arg(&admin_path);
        command
    };
    command.arg(action).kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(300), command.output())
        .await
        .map_err(|_| "timed out waiting for administrator authorisation".to_string())?
        .map_err(|e| format!("failed to start ltk-nearby-admin: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = stderr.trim();
    Err(if message.is_empty() {
        format!("ltk-nearby-admin {action} failed with {}", output.status)
    } else {
        format!("ltk-nearby-admin {action} failed: {message}")
    })
}

#[derive(serde::Deserialize)]
pub(crate) struct PreparedP2pClient {
    pub local_ip: Ipv4Addr,
    pub peer_go_ip: Ipv4Addr,
    pub group_ifname: String,
    #[serde(default)]
    pub frequency_mhz: Option<u32>,
    #[serde(default)]
    pub width_mhz: Option<u32>,
    #[serde(default)]
    pub subnet_collisions: Vec<String>,
    #[serde(default)]
    pub host_route_added: bool,
    #[serde(default)]
    pub route_isolated: bool,
    #[serde(default)]
    pub polkit_rule_current: bool,
}

/// Launches `ltk-nearby-helper keep-network-client` to join a phone's GO on an independent
/// virtual P2P-client interface without disconnecting the primary STA.
pub(crate) async fn spawn_keep_network_client(
    state_dir: &std::path::Path,
    remember_auth: bool,
    ssid: &str,
    psk: &str,
    peer_freq_mhz: Option<u32>,
    cancel: &CancellationToken,
    session_id: &str,
) -> Result<(KeepNetHelper, PreparedP2pClient), String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    ensure_remember_rule_before_helper(state_dir, remember_auth).await?;
    let helper_path = helper_binary_path()?;
    let mut command = if effective_uid_is_root() {
        tokio::process::Command::new(&helper_path)
    } else {
        let mut command = tokio::process::Command::new("/usr/bin/pkexec");
        command.arg(&helper_path);
        command
    };
    command
        .arg("keep-network-client")
        .arg("--session-id")
        .arg(session_id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("failed to start ltk-nearby-helper keep-network-client: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "ltk-nearby-helper stdin unavailable".to_string())?;
    #[derive(serde::Serialize)]
    struct ClientJoinWire<'a> {
        ssid: &'a str,
        psk: &'a str,
        peer_freq_mhz: Option<u32>,
    }
    let mut spec_bytes = zeroize::Zeroizing::new(
        serde_json::to_vec(&ClientJoinWire {
            ssid,
            psk,
            peer_freq_mhz,
        })
        .map_err(|e| e.to_string())?,
    );
    spec_bytes.push(b'\n');
    stdin
        .write_all(&spec_bytes)
        .await
        .map_err(|e| format!("failed to send client join spec: {e}"))?;
    stdin
        .flush()
        .await
        .map_err(|e| format!("failed to flush client join spec: {e}"))?;
    zeroize::Zeroize::zeroize(&mut *spec_bytes);

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "ltk-nearby-helper stdout unavailable".to_string())?;
    let mut stderr = child.stderr.take();
    let mut reader = tokio::io::BufReader::new(stdout);
    let mut line = String::new();
    let mut cancel_watch = cancel.clone();
    let read = tokio::select! {
        read = tokio::time::timeout(Duration::from_secs(45), reader.read_line(&mut line)) => Some(read),
        _ = cancel_watch.cancelled() => None,
    };
    let read = match read {
        None => {
            let _ = child.kill().await;
            return Err("nearby operation cancelled".into());
        }
        Some(read) => read,
    };
    let announced = matches!(&read, Ok(Ok(len)) if *len > 0);
    if !announced {
        let _ = child.kill().await;
        let mut detail = String::new();
        if let Some(mut pipe) = stderr.take() {
            use tokio::io::AsyncReadExt;
            let _ = tokio::time::timeout(Duration::from_secs(2), pipe.read_to_string(&mut detail))
                .await;
        }
        let detail = detail.trim();
        return Err(if detail.is_empty() {
            "ltk-nearby-helper keep-network-client exited before connecting (was the pkexec prompt cancelled?)".into()
        } else {
            format!("ltk-nearby-helper keep-network-client failed: {detail}")
        });
    }
    let client: PreparedP2pClient = serde_json::from_slice(line.trim().as_bytes())
        .map_err(|_| "invalid keep-network-client handshake JSON".to_string())?;
    Ok((
        KeepNetHelper {
            child,
            stdin: Some(stdin),
            _stdout: reader,
            _stderr: stderr,
        },
        client,
    ))
}

#[derive(serde::Deserialize)]
struct PreparedP2pGroup {
    bind_ip: Ipv4Addr,
    ssid: String,
    psk: String,
    mac: String,
    frequency_mhz: u32,
    #[serde(default)]
    requested_frequency_mhz: Option<u32>,
    #[serde(default)]
    width_mhz: Option<u32>,
    /// Optional kernel interface name of the group owner (reported by `ltk-nearby-helper`).
    #[serde(default)]
    group_ifname: Option<String>,
    #[serde(default)]
    subnet_collisions: Vec<String>,
    #[serde(default)]
    route_isolated: bool,
    /// Whether the current caller's per-user polkit rule is present and current-safe.
    #[serde(default)]
    polkit_rule_current: bool,
}

impl PreparedP2pGroup {
    fn parse(data: &[u8]) -> Result<Self, String> {
        let group: Self = serde_json::from_slice(data)
            .map_err(|_| "invalid prepared group parameters".to_string())?;
        if !group.bind_ip.is_private()
            || !group.ssid.starts_with("DIRECT-")
            || group.ssid.len() > 32
            || !(8..=63).contains(&group.psk.len())
            || group.mac.split(':').count() != 6
            || !group
                .mac
                .split(':')
                .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
            || !matches!(group.frequency_mhz, 2412..=2472 | 5180..=5825)
            || group.group_ifname.as_deref().is_some_and(|name| {
                name.is_empty()
                    || name.len() > 15
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return Err("invalid prepared group address, credentials or frequency".into());
        }
        Ok(group)
    }
}

impl Drop for PreparedP2pGroup {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.psk);
    }
}

fn read_prepared_group() -> Result<PreparedP2pGroup, String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err("prepared group parameters are required on stdin".into());
    }
    let mut data = zeroize::Zeroizing::new(Vec::new());
    stdin
        .lock()
        .take(4097)
        .read_to_end(&mut data)
        .map_err(|err| err.to_string())?;
    if data.len() > 4096 {
        return Err("prepared group parameters are too large".into());
    }
    PreparedP2pGroup::parse(&data)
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
            let mut snapshot = serde_json::to_value(service.status()).map_err(|e| e.to_string())?;
            if let Some(object) = snapshot.as_object_mut() {
                object.insert(
                    "keep_network_auth".into(),
                    serde_json::json!(cfg.nearby.keep_network_auth),
                );
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?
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
        Command::Caps => {
            let caps = tokio::task::spawn_blocking(ltk_nearby::probe_wireless_caps)
                .await
                .map_err(|e| e.to_string())?;
            let go_plan = ltk_nearby::plan_band_candidates(
                &caps,
                &ltk_nearby::BandPlanRequest {
                    role: ltk_nearby::P2pRole::P2pGo,
                    policy: cfg.nearby.transfer_policy,
                    allow_band_fallback: cfg.nearby.allow_band_fallback,
                    allow_temp_disconnect: cfg.nearby.allow_temp_disconnect,
                    prefer_independent_nic: cfg.nearby.prefer_independent_nic,
                    forced_band: None,
                    peer_supports_5ghz: None,
                    peer_go_freq_mhz: None,
                    peer_history: None,
                },
            )
            .ok();
            let client_plan = ltk_nearby::plan_band_candidates(
                &caps,
                &ltk_nearby::BandPlanRequest {
                    role: ltk_nearby::P2pRole::P2pClient,
                    policy: cfg.nearby.transfer_policy,
                    allow_band_fallback: cfg.nearby.allow_band_fallback,
                    allow_temp_disconnect: cfg.nearby.allow_temp_disconnect,
                    prefer_independent_nic: cfg.nearby.prefer_independent_nic,
                    forced_band: None,
                    peer_supports_5ghz: None,
                    peer_go_freq_mhz: None,
                    peer_history: None,
                },
            )
            .ok();
            let baseline = ltk_nearby::capture_route_dns_baseline();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "wireless_caps": caps,
                    "route_dns_baseline": baseline,
                    "policy": {
                        "transfer_policy": cfg.nearby.transfer_policy,
                        "allow_temp_disconnect": cfg.nearby.allow_temp_disconnect,
                        "allow_band_fallback": cfg.nearby.allow_band_fallback,
                        "remember_peer_band": cfg.nearby.remember_peer_band,
                        "prefer_independent_nic": cfg.nearby.prefer_independent_nic,
                        "show_network_diagnostics": cfg.nearby.show_network_diagnostics,
                    },
                    "planned_go_candidates": go_plan,
                    "planned_client_candidates": client_plan,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Policy {
            mode,
            allow_temp_disconnect,
            allow_band_fallback,
            remember_peer_band,
            prefer_independent_nic,
            diagnostics,
        } => {
            let mut changed = false;
            if let Some(m) = mode {
                cfg.nearby.transfer_policy = m.into();
                changed = true;
            }
            if let Some(v) = allow_temp_disconnect {
                cfg.nearby.allow_temp_disconnect = v;
                changed = true;
            }
            if let Some(v) = allow_band_fallback {
                cfg.nearby.allow_band_fallback = v;
                changed = true;
            }
            if let Some(v) = remember_peer_band {
                cfg.nearby.remember_peer_band = v;
                changed = true;
            }
            if let Some(p) = prefer_independent_nic {
                cfg.nearby.prefer_independent_nic = p.into();
                changed = true;
            }
            if let Some(v) = diagnostics {
                cfg.nearby.show_network_diagnostics = v;
                changed = true;
            }
            if changed {
                store.save(&cfg).map_err(|e| e.to_string())?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "transfer_policy": cfg.nearby.transfer_policy,
                    "allow_temp_disconnect": cfg.nearby.allow_temp_disconnect,
                    "allow_band_fallback": cfg.nearby.allow_band_fallback,
                    "remember_peer_band": cfg.nearby.remember_peer_band,
                    "prefer_independent_nic": cfg.nearby.prefer_independent_nic,
                    "show_network_diagnostics": cfg.nearby.show_network_diagnostics,
                }))
                .map_err(|e| e.to_string())?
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
                let legacy_adv_payload_hex =
                    ltk_nearby::encode_hex(&ltk_nearby::encode_legacy_adv_payload(sender_id));
                let legacy_scan_rsp_hex = ltk_nearby::encode_hex(
                    &ltk_nearby::encode_legacy_scan_rsp(sender_id, &display_name),
                );
                info["legacy_adv_payload_hex"] = serde_json::Value::String(legacy_adv_payload_hex);
                info["legacy_scan_rsp_hex"] = serde_json::Value::String(legacy_scan_rsp_hex);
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
                            "sender_name": hs.name,
                            "freq": hs.freq,
                            "count": hs.count,
                            "port": hs.port,
                            "encrypted": hs.encrypted,
                            "note": "credentials redacted & zeroized"
                        })
                    );
                }
            }
            handle.stop().await;
            println!("{}", serde_json::json!({"advertising": false}));
            Ok(())
        }
        Command::Receive {
            name,
            wait_secs,
            advertise_mode,
            approve_network_disconnect,
            approve_self_signed_tls,
            yes,
        } => {
            if !approve_self_signed_tls {
                return Err("phone Wi-Fi Direct GOs use per-session self-signed TLS; pass --approve-self-signed-tls to allow it for this session only".into());
            }
            let interrupt = TransferInterrupt::listen()?;
            let mut cancel = interrupt.cancel.clone();
            let _lock = SingleInstanceLock::acquire(paths.state_dir.join("nearby/network.lock"))
                .map_err(|err| err.to_string())?;
            recover_pending_network(&paths.state_dir)?;
            let dest = expand_home(&cfg.nearby.download_dir);
            std::fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
            let display_name = name.unwrap_or_else(|| cfg.nearby.device_name.clone());
            let secs = wait_secs.clamp(5, 600);
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let (mut handle, sender_id) = ltk_nearby::start_mta_advertiser_with_mode(
                &display_name,
                secs as u16,
                advertise_mode.into(),
                tx,
            )
            .await
            .map_err(|e| e.to_string())?;
            let advertising = handle.active_mode() != "gatt_only";
            let mut info = serde_json::json!({
                "waiting_for_phone": true,
                "gatt_server": true,
                "advertising": advertising,
                "adapter_path": handle.adapter_path(),
                "adv_mode": handle.active_mode(),
                "name_frame_active": handle.name_frame_active(),
            });
            if !advertising {
                info["legacy_adv_payload_hex"] = serde_json::Value::String(ltk_nearby::encode_hex(
                    &ltk_nearby::encode_legacy_adv_payload(sender_id),
                ));
                info["legacy_scan_rsp_hex"] = serde_json::Value::String(ltk_nearby::encode_hex(
                    &ltk_nearby::encode_legacy_scan_rsp(sender_id, &display_name),
                ));
                if matches!(advertise_mode, CliAdvMode::Receive) {
                    info["discovery_error"] = serde_json::Value::String(
                        "BlueZ does not support the MTA scan response; automatic phone discovery is unavailable".into(),
                    );
                }
            }
            println!("{info}");
            let hs = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(ltk_nearby::NearbyError::Cancelled.to_string()),
                hs = rx.recv() => hs.ok_or_else(|| "phone handshake channel closed".into()),
                _ = tokio::time::sleep(Duration::from_secs(secs)) => Err("no phone connected before timeout".into()),
            };
            let hs = match hs {
                Ok(hs) => hs,
                Err(err) => {
                    handle.stop().await;
                    return Err(err);
                }
            };
            // The phone sender starts its 10s WSS connect countdown right after the GATT write;
            // unregister the GATT/advertiser concurrently while joining its Wi-Fi Direct group.
            let stop_task = tokio::spawn(async move { handle.stop().await });
            let handshake_at = std::time::Instant::now();

            let transfer_result: Result<(), String> = async {
                if hs.key.is_some() {
                    return Err(
                        "CHAR_P2P ECDH handshake was not decrypted by the GATT layer".into(),
                    );
                }
                let mut ssid = hs.ssid.clone();
                let mut psk = hs.psk.clone();
                let port = hs.port;
                let encrypted = hs.encrypted;
                let peer_freq_mhz = hs.freq;
                let sender_name = hs.name.clone().unwrap_or_else(|| "Nearby phone".into());
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "incoming_p2p_handshake",
                        "sender_name": sender_name,
                        "freq": peer_freq_mhz,
                        "count": hs.count,
                        "port": port,
                        "encrypted": encrypted,
                    })
                );
                drop(hs);

                let session_id = ltk_core::random_hex_id().map_err(|e| e.to_string())?;
                let route_baseline = ltk_nearby::capture_route_dns_baseline();
                let remember_auth =
                    cfg.nearby.keep_network_auth == KeepNetworkAuthorization::Remember;

                // Enforce unified transfer policy on receive path as well.
                let caps = ltk_nearby::probe_wireless_caps();
                let _rx_plan = ltk_nearby::plan_band_candidates(
                    &caps,
                    &ltk_nearby::BandPlanRequest {
                        role: ltk_nearby::P2pRole::P2pClient,
                        policy: cfg.nearby.transfer_policy,
                        allow_band_fallback: cfg.nearby.allow_band_fallback,
                        allow_temp_disconnect: approve_network_disconnect,
                        prefer_independent_nic: cfg.nearby.prefer_independent_nic,
                        forced_band: None,
                        peer_supports_5ghz: None,
                        peer_go_freq_mhz: peer_freq_mhz,
                        peer_history: None,
                    },
                )
                .map_err(|e| {
                    zeroize::Zeroize::zeroize(&mut ssid);
                    zeroize::Zeroize::zeroize(&mut psk);
                    e.to_string()
                })?;

                // Prefer bidirectional keep-network P2P-client on an independent virtual interface.
                // Only fall back to temporary STA disconnect when explicitly authorized.
                let keep_attempt = spawn_keep_network_client(
                    &paths.state_dir,
                    remember_auth,
                    &ssid,
                    &psk,
                    peer_freq_mhz,
                    &cancel,
                    &session_id,
                )
                .await;

                let opts_for = |peer_ip: Ipv4Addr| ltk_nearby::ReceiveOptions {
                    peer_ip,
                    port,
                    dest_dir: dest.clone(),
                    max_total_bytes: cfg.nearby.max_total_bytes,
                    tls_policy: ltk_nearby::TlsPeerPolicy::SessionIsolatedSelfSigned {
                        approved_for_session: true,
                    },
                };

                let rx_outcome = match keep_attempt {
                    Ok((helper, client)) => {
                        let has_delegated_caller = std::env::var_os("PKEXEC_UID").is_some()
                            || std::env::var_os("SUDO_UID").is_some()
                            || !effective_uid_is_root();
                        if remember_auth && !client.polkit_rule_current && has_delegated_caller {
                            if let Ok(()) = run_privileged_helper_action("install-polkit-rule").await {
                                let _ = mark_remember_rule_installed(&paths.state_dir);
                            }
                        }
                        let actual_freq = client.frequency_mhz;
                        if let Err(err) = require_receive_band(cfg.nearby.transfer_policy, actual_freq) {
                            zeroize::Zeroize::zeroize(&mut ssid);
                            zeroize::Zeroize::zeroize(&mut psk);
                            return transfer_result(Err(err), helper.shutdown().await.map_err(ltk_nearby::NearbyError::Io));
                        }
                        println!(
                            "{}",
                            serde_json::json!({
                                "event": "p2p_network_joined",
                                "keep_network": true,
                                "role": "P2P-client",
                                "interface": client.group_ifname,
                                "local_ip": client.local_ip.to_string(),
                                "frequency_mhz": actual_freq,
                                "peer_requested_frequency_mhz": peer_freq_mhz,
                                "channel": actual_freq.and_then(ltk_nearby::freq_to_channel),
                                "width_mhz": client.width_mhz,
                                "subnet_collisions": client.subnet_collisions,
                                "host_route_added": client.host_route_added,
                                "route_isolated": client.route_isolated,
                                "elapsed_ms": handshake_at.elapsed().as_millis() as u64,
                                "peer_go_ip": client.peer_go_ip.to_string(),
                            })
                        );
                        zeroize::Zeroize::zeroize(&mut ssid);
                        zeroize::Zeroize::zeroize(&mut psk);
                        let opts = opts_for(client.peer_go_ip);
                        let res = ltk_nearby::receive_from_p2p_sender_with_confirmation(
                            &opts,
                            &cancel,
                            |offer| {
                                eprintln!("{}", serde_json::json!({"offer": offer}));
                                confirm_offer(yes)
                            },
                        )
                        .await
                        .map_err(|e| e.to_string());
                        let cleanup = helper.shutdown().await;
                        let post = ltk_nearby::check_continuity(&route_baseline, None);
                        println!("{}", serde_json::json!({"event": "network_continuity", "post_transfer": post}));
                        match (res, cleanup) {
                            (Ok(done), Ok(())) => Ok(done),
                            (Ok(_), Err(te)) => Err(format!("P2P-client teardown error: {te}")),
                            (Err(err), Ok(())) => Err(err),
                            (Err(err), Err(te)) => Err(format!("{err}; P2P-client teardown error: {te}")),
                        }
                    }
                    Err(keep_err) => {
                        if let Err(band_err) = require_receive_band(cfg.nearby.transfer_policy, None) {
                            zeroize::Zeroize::zeroize(&mut ssid);
                            zeroize::Zeroize::zeroize(&mut psk);
                            return Err(format!("{keep_err}; {band_err}. The legacy STA switch does not report the group frequency."));
                        }
                        if !approve_network_disconnect || cancel.is_cancelled() {
                            zeroize::Zeroize::zeroize(&mut ssid);
                            zeroize::Zeroize::zeroize(&mut psk);
                            return Err(format!(
                                "keep-network P2P-client receive failed ({keep_err}); temporary Wi-Fi disconnect is not authorized (pass --approve-network-disconnect to allow fallback)"
                            ));
                        }
                        println!(
                            "{}",
                            serde_json::json!({
                                "event": "receive_fallback_to_disconnect",
                                "reason": keep_err,
                            })
                        );
                        let journal = JournalStore::new(&paths.state_dir);
                        let joined = ltk_nearby::join_p2p_go_session(
                            NetworkSessionOptions {
                                journal_store: journal,
                                session_id: &session_id,
                                config_allows_disconnect: true,
                                session_user_consent: true,
                                activation_timeout: Duration::from_secs(25),
                                cancel: &cancel,
                            },
                            &ssid,
                            &psk,
                        )
                        .await;
                        zeroize::Zeroize::zeroize(&mut ssid);
                        zeroize::Zeroize::zeroize(&mut psk);
                        let mut session = joined.map_err(|e| e.to_string())?;
                        println!(
                            "{}",
                            serde_json::json!({
                                "event": "p2p_network_joined",
                                "keep_network": false,
                                "role": "STA-switch",
                                "peer_requested_frequency_mhz": peer_freq_mhz,
                                "elapsed_ms": handshake_at.elapsed().as_millis() as u64,
                                "peer_go_ip": session.peer_go_ip.to_string(),
                            })
                        );
                        let opts = opts_for(session.peer_go_ip);
                        let result = ltk_nearby::receive_from_p2p_sender_with_confirmation(
                            &opts,
                            &cancel,
                            |offer| {
                                eprintln!("{}", serde_json::json!({"offer": offer}));
                                confirm_offer(yes)
                            },
                        )
                        .await
                        .map_err(|e| e.to_string());
                        transfer_result(result, session.teardown().await)
                    }
                };
                let outcome = rx_outcome?;
                let _ = service.history().append(ltk_nearby::HistoryEntry {
                    session_id,
                    direction: ltk_nearby::TransferDirection::Receive,
                    peer_id: sender_name,
                    vendor: ltk_nearby::infer_vendor(None, None),
                    file_names: outcome
                        .files
                        .iter()
                        .filter_map(|f| {
                            f.final_path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .map(str::to_string)
                        })
                        .collect(),
                    total_bytes: outcome.files.iter().map(|f| f.size_bytes).sum(),
                    outcome: "completed".into(),
                    timestamp: String::new(),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&outcome).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            .await;
            let _ = stop_task.await;
            transfer_result?;
            Ok(())
        }
        Command::Send {
            peer,
            sender_id,
            approve_network_disconnect,
            hotspot_band,
            channel_width,
            keep_network,
            files,
        } => {
            if keep_network && approve_network_disconnect {
                return Err(
                    "--keep-network and --approve-network-disconnect are mutually exclusive".into(),
                );
            }
            if !matches!(channel_width.as_str(), "auto" | "20" | "40" | "80") {
                return Err("--channel-width must be one of: auto, 20, 40, 80".into());
            }
            if let Some(ref sid) = sender_id {
                if sid.len() != 4 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("--sender-id must be exactly 4 hex characters (e.g. 7d2b)".into());
                }
            }
            let interrupt = TransferInterrupt::listen()?;
            let cancel = interrupt.cancel.clone();
            let staged = ltk_nearby::stage_files_for_send(&files, cfg.nearby.max_total_bytes)
                .map_err(|e| e.to_string())?;
            if keep_network || !approve_network_disconnect {
                send_files_keep_network(
                    &paths.state_dir,
                    staged,
                    SendRequest {
                        peer: &peer,
                        sender_id: sender_id.as_deref(),
                        device_name: &cfg.nearby.device_name,
                        config_allows_disconnect: false,
                        session_user_consent: false,
                        hotspot_band: hotspot_band.into(),
                        forced_band: hotspot_band.forced_band(),
                        channel_width: &channel_width,
                        transfer_policy: cfg.nearby.transfer_policy,
                        allow_band_fallback: cfg.nearby.allow_band_fallback,
                        remember_peer_band: cfg.nearby.remember_peer_band,
                        prefer_independent_nic: cfg.nearby.prefer_independent_nic,
                        peer_supports_5ghz: None,
                        cancel: &cancel,
                        progress: None,
                        remember_auth: cfg.nearby.keep_network_auth
                            == KeepNetworkAuthorization::Remember,
                        history: Some((paths.data_dir.clone(), cfg.nearby.history_max_entries)),
                    },
                    |event| println!("{event}"),
                )
                .await?;
            } else {
                send_files(
                    &paths.state_dir,
                    staged,
                    SendRequest {
                        peer: &peer,
                        sender_id: sender_id.as_deref(),
                        device_name: &cfg.nearby.device_name,
                        config_allows_disconnect: approve_network_disconnect,
                        session_user_consent: approve_network_disconnect,
                        hotspot_band: hotspot_band.into(),
                        forced_band: hotspot_band.forced_band(),
                        channel_width: &channel_width,
                        transfer_policy: cfg.nearby.transfer_policy,
                        allow_band_fallback: cfg.nearby.allow_band_fallback,
                        remember_peer_band: cfg.nearby.remember_peer_band,
                        prefer_independent_nic: cfg.nearby.prefer_independent_nic,
                        peer_supports_5ghz: None,
                        cancel: &cancel,
                        progress: None,
                        remember_auth: false,
                        history: Some((paths.data_dir.clone(), cfg.nearby.history_max_entries)),
                    },
                    |event| println!("{event}"),
                )
                .await?;
            }
            println!("{}", serde_json::json!({"sent": true}));
            Ok(())
        }
        Command::SendPreparedP2p {
            peer,
            sender_id,
            files,
        } => {
            let group = read_prepared_group()?;
            let interrupt = TransferInterrupt::listen()?;
            let _lock = SingleInstanceLock::acquire(paths.state_dir.join("nearby/network.lock"))
                .map_err(|error| error.to_string())?;
            let staged = ltk_nearby::stage_files_for_send(&files, cfg.nearby.max_total_bytes)
                .map_err(|err| err.to_string())?;
            let session = ltk_core::random_hex_id().map_err(|err| err.to_string())?;
            let request = SendRequest {
                peer: &peer,
                sender_id: sender_id.as_deref(),
                device_name: &cfg.nearby.device_name,
                config_allows_disconnect: false,
                session_user_consent: false,
                hotspot_band: HotspotBand::default(),
                forced_band: None,
                channel_width: "auto",
                transfer_policy: cfg.nearby.transfer_policy,
                allow_band_fallback: cfg.nearby.allow_band_fallback,
                remember_peer_band: cfg.nearby.remember_peer_band,
                prefer_independent_nic: cfg.nearby.prefer_independent_nic,
                peer_supports_5ghz: None,
                cancel: &interrupt.cancel,
                progress: None,
                remember_auth: false,
                history: None,
            };
            send_over_link(
                &session,
                staged,
                &request,
                SendLink {
                    bind_ip: group.bind_ip,
                    ssid: &group.ssid,
                    psk: &group.psk,
                    mac: &group.mac,
                    frequency_mhz: group.frequency_mhz,
                },
                &mut |event| println!("{event}"),
            )
            .await?;
            println!("{}", serde_json::json!({"sent": true}));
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
            cfg.modules
                .entry("nearby.mta".to_string())
                .or_default()
                .enabled = true;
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
            cfg.modules
                .entry("nearby.mta".to_string())
                .or_default()
                .enabled = false;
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
        Command::DownloadDir { path } => {
            if path.is_empty()
                || path.contains('\0')
                || path.split('/').any(|seg| seg == "..")
                || !(path.starts_with('/') || path.starts_with("~/"))
            {
                return Err(
                    "download-dir must be an absolute path (or ~/...) without '..' traversal"
                        .into(),
                );
            }
            let expanded = expand_home(&path);
            let meta = std::fs::symlink_metadata(&expanded).map_err(|_| {
                format!("download directory does not exist: {}", expanded.display())
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "download directory must be a real directory (not a symlink): {}",
                    expanded.display()
                ));
            }
            cfg.nearby.download_dir = path.clone();
            store.save(&cfg).map_err(|e| e.to_string())?;
            println!("{}", serde_json::json!({ "download_dir": path }));
            Ok(())
        }
        Command::KeepNetworkAuth { mode } => {
            let target: KeepNetworkAuthorization = mode.into();
            match target {
                KeepNetworkAuthorization::Remember => {
                    run_privileged_helper_action("install-polkit-rule").await?;
                    mark_remember_rule_installed(&paths.state_dir)?;
                    cfg.nearby.keep_network_auth = target;
                    if let Err(err) = store.save(&cfg) {
                        clear_remember_rule_marker(&paths.state_dir);
                        let _ = run_privileged_helper_action("remove-polkit-rule").await;
                        return Err(format!("cannot persist keep_network_auth setting: {err}"));
                    }
                }
                KeepNetworkAuthorization::Prompt => {
                    // Always attempt removal: an older shared rule may still be active even when
                    // the local configuration already says "prompt".
                    run_privileged_helper_action("remove-polkit-rule").await?;
                    clear_remember_rule_marker(&paths.state_dir);
                    cfg.nearby.keep_network_auth = target;
                    store.save(&cfg).map_err(|e| e.to_string())?;
                }
            }
            println!("{}", serde_json::json!({ "keep_network_auth": target }));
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
            let _lock = SingleInstanceLock::acquire(paths.state_dir.join("nearby/network.lock"))
                .map_err(|err| err.to_string())?;
            let journal_store = JournalStore::new(&paths.state_dir);
            let mut exec = NmRollbackExec;
            let result = journal_store
                .rollback_idempotent(&mut exec)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
            );
            if let Some(journal) = result {
                if matches!(journal.state, ltk_nearby::TxState::NeedsManualRecovery) {
                    return Err(format!(
                        "nearby network recovery incomplete: {}",
                        journal
                            .note
                            .unwrap_or_else(|| "manual recovery required".into())
                    ));
                }
            }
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
        Command::QueueSend => crate::desktop_nearby::queue_nautilus_selection().await,
    }
}
