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

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliHotspotBand {
    #[value(name = "2.4")]
    Ghz2_4,
    #[value(name = "5")]
    Ghz5,
}

impl From<CliHotspotBand> for HotspotBand {
    fn from(band: CliHotspotBand) -> Self {
        match band {
            CliHotspotBand::Ghz2_4 => Self::Ghz2_4,
            CliHotspotBand::Ghz5 => Self::Ghz5,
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
    /// Receives files from a phone: hosts the `0x9955` GATT server, joins the phone's temporary
    /// Wi-Fi Direct group, and downloads over WSS/HTTPS (explicit consent flags required).
    Receive {
        /// Broadcast display name.
        #[arg(long)]
        name: Option<String>,
        /// Seconds to wait for a phone to connect (5..=600).
        #[arg(long, default_value_t = 120)]
        wait_secs: u64,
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
        /// Wi-Fi hotspot band (2.4 GHz remains the compatibility default).
        #[arg(long, value_enum, default_value = "2.4")]
        hotspot_band: CliHotspotBand,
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
    pub cancel: &'a CancellationToken,
    pub progress: Option<Arc<AtomicU64>>,
    /// Whether the user previously chose "remember" authorisation for the keep-network helper.
    pub remember_auth: bool,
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

/// Sends through an independent Wi-Fi Direct group owner created by the privileged helper
/// (`ltk-nearby-helper` via `pkexec`), leaving the current Wi-Fi connection untouched.
pub(crate) async fn send_files_keep_network(
    state_dir: &std::path::Path,
    staged: Vec<ltk_nearby::StagedSendFile>,
    request: SendRequest<'_>,
    mut event: impl FnMut(serde_json::Value),
) -> Result<(), String> {
    if request.hotspot_band != HotspotBand::Ghz2_4 {
        return Err(
            "--keep-network currently supports 2.4 GHz (channels 1-13) only; retry with --hotspot-band 2.4"
                .into(),
        );
    }
    let _lock = SingleInstanceLock::acquire(state_dir.join("nearby/network.lock"))
        .map_err(|error| error.to_string())?;
    recover_pending_network(state_dir)?;
    let session_id = ltk_core::random_hex_id().map_err(|e| e.to_string())?;
    let (helper, group) = KeepNetHelper::spawn(
        request.hotspot_band.frequency_mhz(),
        request.cancel,
        &session_id,
    )
    .await?;
    let has_delegated_caller = std::env::var_os("PKEXEC_UID").is_some()
        || std::env::var_os("SUDO_UID").is_some()
        || !effective_uid_is_root();
    if request.remember_auth && !group.polkit_rule_current && has_delegated_caller {
        // The helper ran (after an explicit pkexec prompt) but the per-user rule is missing or
        // stale (e.g. removed by an administrator or an interrupted upgrade). Repair it once so
        // the remembered preference becomes passwordless again.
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
    event(serde_json::json!({
        "event": "p2p_go_ready",
        "interface": group.group_ifname,
        "bind_ip": group.bind_ip.to_string(),
        "frequency_mhz": group.frequency_mhz,
        "keep_network": true,
    }));
    let link = SendLink {
        bind_ip: group.bind_ip,
        ssid: &group.ssid,
        psk: &group.psk,
        mac: &group.mac,
        frequency_mhz: group.frequency_mhz,
    };
    let run = send_over_link(&session_id, staged, &request, link, &mut event).await;
    let cleanup = helper.shutdown().await;
    match (run, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(err)) => Err(format!("Wi-Fi Direct group teardown error: {err}")),
        (Err(err), Ok(())) => Err(err),
        (Err(err), Err(cleanup)) => Err(format!(
            "{err}; Wi-Fi Direct group teardown error: {cleanup}"
        )),
    }
}

struct KeepNetHelper {
    child: tokio::process::Child,
    stdin: Option<tokio::process::ChildStdin>,
    _stdout: tokio::io::BufReader<tokio::process::ChildStdout>,
    _stderr: Option<tokio::process::ChildStderr>,
}

impl KeepNetHelper {
    /// Launches the helper (through `pkexec` unless already root) and waits for its JSON handshake.
    async fn spawn(
        frequency_mhz: u32,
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
    async fn shutdown(mut self) -> Result<(), String> {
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
struct PreparedP2pGroup {
    bind_ip: Ipv4Addr,
    ssid: String,
    psk: String,
    mac: String,
    frequency_mhz: u32,
    /// Optional kernel interface name of the group owner (reported by `ltk-nearby-helper`).
    #[serde(default)]
    group_ifname: Option<String>,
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
                let idx = handle.adapter_index().unwrap_or(0);
                info["legacy_adv_payload_hex"] =
                    serde_json::Value::String(legacy_adv_payload_hex.clone());
                info["legacy_scan_rsp_hex"] =
                    serde_json::Value::String(legacy_scan_rsp_hex.clone());
                info["btmgmt_cmd"] = serde_json::Value::String(format!(
                    "sudo btmgmt --index {idx} clr-adv 2>/dev/null || true; sudo btmgmt --index {idx} add-ext-adv-params -c -g -r 160 -x 200 -t 0 2 && sudo btmgmt --index {idx} add-ext-adv-data -d {legacy_adv_payload_hex} -s {legacy_scan_rsp_hex} 2"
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
                AdvMode::GattOnly,
                tx,
            )
            .await
            .map_err(|e| e.to_string())?;
            let adv_payload =
                ltk_nearby::encode_hex(&ltk_nearby::encode_legacy_adv_payload(sender_id));
            let scan_rsp = ltk_nearby::encode_hex(&ltk_nearby::encode_legacy_scan_rsp(
                sender_id,
                &display_name,
            ));
            let idx = handle.adapter_index().unwrap_or(0);
            println!(
                "{}",
                serde_json::json!({
                    "waiting_for_phone": true,
                    "gatt_server": true,
                    "btmgmt_cmd": format!("sudo btmgmt --index {idx} clr-adv 2>/dev/null || true; sudo btmgmt --index {idx} add-ext-adv-params -c -g -r 160 -x 200 -t 0 2 && sudo btmgmt --index {idx} add-ext-adv-data -d {adv_payload} -s {scan_rsp} 2"),
                })
            );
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
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "incoming_p2p_handshake",
                        "sender_name": hs.name,
                        "freq": hs.freq,
                        "count": hs.count,
                        "port": port,
                        "encrypted": encrypted,
                    })
                );
                drop(hs);

                let session_id = ltk_core::random_hex_id().map_err(|e| e.to_string())?;
                let journal = JournalStore::new(&paths.state_dir);
                let joined = ltk_nearby::join_p2p_go_session(
                    NetworkSessionOptions {
                        journal_store: journal,
                        session_id: &session_id,
                        config_allows_disconnect: approve_network_disconnect,
                        session_user_consent: approve_network_disconnect,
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
                        "elapsed_ms": handshake_at.elapsed().as_millis() as u64,
                        "peer_go_ip": session.peer_go_ip.to_string(),
                    })
                );

                let opts = ltk_nearby::ReceiveOptions {
                    peer_ip: session.peer_go_ip,
                    port,
                    dest_dir: dest,
                    max_total_bytes: cfg.nearby.max_total_bytes,
                    tls_policy: ltk_nearby::TlsPeerPolicy::SessionIsolatedSelfSigned {
                        approved_for_session: true,
                    },
                };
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
                let outcome = transfer_result(result, session.teardown().await)?;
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
            keep_network,
            files,
        } => {
            if keep_network && approve_network_disconnect {
                return Err(
                    "--keep-network and --approve-network-disconnect are mutually exclusive".into(),
                );
            }
            if keep_network && matches!(hotspot_band, CliHotspotBand::Ghz5) {
                return Err(
                    "--keep-network currently supports 2.4 GHz (channels 1-13) only; retry with --hotspot-band 2.4".into(),
                );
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
            if keep_network {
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
                        cancel: &cancel,
                        progress: None,
                        remember_auth: cfg.nearby.keep_network_auth
                            == KeepNetworkAuthorization::Remember,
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
                        cancel: &cancel,
                        progress: None,
                        remember_auth: false,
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
                cancel: &interrupt.cancel,
                progress: None,
                remember_auth: false,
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
