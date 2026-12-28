//! File selection and send jobs for the existing GNOME desktop service.

use crate::nearby::{send_files, send_files_keep_network, SendRequest};
use ltk_core::{
    read_file_bounded_nofollow, AppConfig, AppPaths, CancellationSource, KeepNetworkAuthorization,
    NearbyConfig,
};
use ltk_nearby::{
    enabled_vendor_set, scan_mta_peers, stage_files_for_send, DiscoveredPeer, HotspotBand,
    StagedSendFile,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, AtomicU8, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::{
    sync::{Mutex, Semaphore},
    task::JoinHandle,
    time::Instant,
};
use zbus::{fdo, object_server::SignalEmitter, Connection, Proxy};

pub(crate) const SERVICE: &str = "org.linuxtoolkit.Desktop1";
pub(crate) const PATH: &str = "/org/linuxtoolkit/Desktop";
const MAX_PATH_BYTES: usize = 4096;
const MAX_SELECTION_BYTES: usize = 64 * 1024;
const MAX_PEERS: usize = 16;
const PEER_TTL: Duration = Duration::from_secs(120);

fn failed(text: impl Into<String>) -> fdo::Error {
    fdo::Error::Failed(text.into())
}

fn config(path: &Path) -> fdo::Result<NearbyConfig> {
    match read_file_bounded_nofollow(path, 1024 * 1024)
        .map_err(|_| failed("cannot read nearby settings"))?
    {
        Some(content) => {
            let raw =
                std::str::from_utf8(&content).map_err(|_| failed("invalid nearby settings"))?;
            let cfg: AppConfig =
                toml::from_str(raw).map_err(|_| failed("invalid nearby settings"))?;
            cfg.validate()
                .map_err(|_| failed("invalid nearby settings"))?;
            Ok(cfg.nearby)
        }
        None => Ok(NearbyConfig::default()),
    }
}

/// Whether the desktop send path is allowed: either the classic temporary Wi-Fi switch
/// (with native compatibility) or the independent Wi-Fi Direct group (`desktop_keep_network`).
fn desktop_send_allowed(cfg: &NearbyConfig) -> bool {
    cfg.desktop_keep_network || (cfg.allow_single_nic_disconnect && cfg.allow_legacy_compat_mode)
}

fn require_enabled(cfg: &NearbyConfig) -> fdo::Result<()> {
    if !cfg.enabled {
        return Err(fdo::Error::NotSupported(
            "enable Nearby sharing in LinuxToolKit settings".into(),
        ));
    }
    Ok(())
}

struct Batch {
    id: String,
    files: Vec<StagedSendFile>,
}

struct Job {
    cancel: CancellationSource,
    cancelling: bool,
    phase: Arc<AtomicU8>,
    progress: Option<(Arc<AtomicU64>, u64)>,
    handle: JoinHandle<()>,
}

#[derive(Default)]
struct State {
    batch: Option<Batch>,
    devices: Vec<DiscoveredPeer>,
    scan_at: Option<Instant>,
    job: Option<Job>,
    result: Option<(&'static str, String)>,
    closed: bool,
}

impl State {
    fn ready(&self) -> fdo::Result<()> {
        if self.closed || self.job.is_some() {
            return Err(failed("Nearby sharing is busy"));
        }
        Ok(())
    }

    fn devices(&self) -> &[DiscoveredPeer] {
        if self.scan_at.is_some_and(|t| t.elapsed() < PEER_TTL) {
            &self.devices
        } else {
            &[]
        }
    }
}

pub(crate) struct NearbyDesktop {
    paths: AppPaths,
    state: Mutex<State>,
    stage_slot: Semaphore,
}

impl NearbyDesktop {
    pub(crate) fn new(paths: AppPaths) -> Arc<Self> {
        Arc::new(Self {
            paths,
            state: Mutex::new(State::default()),
            stage_slot: Semaphore::new(1),
        })
    }

    pub(crate) async fn snapshot(&self) -> fdo::Result<String> {
        let cfg = config(&self.paths.config_file())?;
        let mut state = self.state.lock().await;
        if !cfg.enabled {
            state.batch = None;
            state.devices.clear();
            state.scan_at = None;
        }
        let devices: Vec<_> = state.devices().iter().map(|p| json!({
            "id": p.peer_id,
            "name": p.display_name.chars().filter(|c| !c.is_control()).take(64).collect::<String>(),
        })).collect();
        let batch = state.batch.as_ref().map(|batch| json!({
            "id": batch.id,
            "count": batch.files.len(),
            "names": batch.files.iter().take(6).map(|file| file.name.as_str()).collect::<Vec<_>>(),
            "bytes": batch.files.iter().map(|file| file.size_bytes).sum::<u64>(),
        }));
        let phase = state.job.as_ref().map(|job| {
            if job.cancelling {
                "cancelling"
            } else {
                match job.phase.load(Ordering::Relaxed) {
                    0 => "scanning",
                    1 => "starting",
                    2 => "connecting",
                    _ => "waiting_for_phone",
                }
            }
        });
        let progress = state
            .job
            .as_ref()
            .and_then(|job| job.progress.as_ref())
            .and_then(|(written, total)| {
                let written = written.load(Ordering::Relaxed);
                (written > 0).then(|| (written.saturating_mul(100) / (*total).max(1)).min(99))
            });
        let result = state
            .result
            .as_ref()
            .map(|(kind, message)| json!({"kind": kind, "message":message}));
        Ok(json!({
            "outbound": true,
            "available": cfg.enabled,
            "notifications": cfg.notifications_enabled,
            "progress": progress,
            "send_allowed": desktop_send_allowed(&cfg),
            "keep_network": cfg.desktop_keep_network,
            "visible": false,
            "devices": if cfg.enabled { devices } else { Vec::new() },
            "requests": [],
            "transfers": [],
            "batch": if cfg.enabled { batch } else { None },
            "phase": phase,
            "result": result,
        })
        .to_string())
    }

    pub(crate) async fn publish(&self, signal: &SignalEmitter<'_>) {
        if let Ok(payload) = self.snapshot().await {
            let _ = signal.emit(SERVICE, "NearbyChanged", &(payload,)).await;
        }
    }

    pub(crate) async fn stage(&self, uris: Vec<String>) -> fdo::Result<()> {
        let cfg = config(&self.paths.config_file())?;
        require_enabled(&cfg)?;
        let _permit = self
            .stage_slot
            .try_acquire()
            .map_err(|_| failed("a file selection is being checked"))?;
        let max_file = cfg.max_file_bytes;
        let paths = selection(uris)?;
        let files =
            tokio::task::spawn_blocking(move || stage_files_for_send(&paths, cfg.max_total_bytes))
                .await
                .map_err(|_| failed("could not inspect the file selection"))?
                .map_err(|err| failed(err.to_string()))?;
        if files.iter().any(|file| file.size_bytes > max_file) {
            return Err(failed("a selected file exceeds the per-file size limit"));
        }
        let mut state = self.state.lock().await;
        state.ready()?;
        if state.batch.is_some() {
            return Err(failed("review or clear the pending selection first"));
        }
        state.batch = Some(Batch {
            id: ltk_core::random_hex_id().map_err(|_| failed("cannot create a selection"))?,
            files,
        });
        state.result = None;
        Ok(())
    }

    pub(crate) async fn scan(self: &Arc<Self>, signal: SignalEmitter<'static>) -> fdo::Result<()> {
        let cfg = config(&self.paths.config_file())?;
        require_enabled(&cfg)?;
        let mut state = self.state.lock().await;
        state.ready()?;
        state.devices.clear();
        state.scan_at = None;
        state.result = None;
        let (cancel, mut token) = CancellationSource::new();
        let controller = self.clone();
        let handle = tokio::spawn(async move {
            let vendors = enabled_vendor_set(&cfg.supported_vendors);
            let mut policy_disabled = false;
            let mut policy_check = tokio::time::interval(Duration::from_secs(1));
            let scan_fut = scan_mta_peers(Duration::from_secs(8), &vendors, true);
            let mut scan_fut = std::pin::pin!(scan_fut);
            let result = loop {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => break Err(ltk_nearby::NearbyError::Cancelled),
                    result = &mut scan_fut => break result,
                    _ = policy_check.tick() => {
                        if !config(&controller.paths.config_file()).is_ok_and(|cfg| cfg.enabled) {
                            policy_disabled = true;
                            break Err(ltk_nearby::NearbyError::Cancelled);
                        }
                    }
                }
            };
            let mut state = controller.state.lock().await;
            match result {
                Ok(mut peers) => {
                    peers.truncate(MAX_PEERS);
                    state.devices = peers;
                    state.scan_at = Some(Instant::now());
                }
                Err(ltk_nearby::NearbyError::Cancelled) if policy_disabled => {
                    state.result = Some((
                        "cancelled",
                        "Scan cancelled because Nearby sharing was disabled in settings.".into(),
                    ));
                }
                Err(ltk_nearby::NearbyError::Cancelled) => {}
                Err(ref err) => {
                    tracing::warn!("desktop nearby scan failed: {err}");
                    state.result = Some(("failed", classify_scan_error(err).into()));
                }
            }
            state.job = None;
            drop(state);
            controller.publish(&signal).await;
        });
        state.job = Some(Job {
            cancel,
            cancelling: false,
            phase: Arc::new(AtomicU8::new(0)),
            progress: None,
            handle,
        });
        Ok(())
    }

    pub(crate) async fn send(
        self: &Arc<Self>,
        selection_id: &str,
        peer_id: &str,
        signal: SignalEmitter<'static>,
    ) -> fdo::Result<()> {
        tracing::info!(peer = %peer_id, "desktop nearby send requested");
        let cfg = config(&self.paths.config_file())?;
        require_enabled(&cfg)?;
        if !desktop_send_allowed(&cfg) {
            tracing::warn!(
                "desktop nearby send denied: nearby switch/keep-network settings are off"
            );
            return Err(fdo::Error::AccessDenied(
                "enable single-NIC switching and native compatibility, or desktop keep-network, in Nearby settings".into(),
            ));
        }
        let mut state = self.state.lock().await;
        state.ready()?;
        let peer = state
            .devices()
            .iter()
            .find(|p| p.peer_id == peer_id)
            .cloned()
            .ok_or_else(|| {
                tracing::warn!(peer = %peer_id, "desktop nearby send: peer is outside the scan window");
                failed("scan again to select a current nearby phone")
            })?;
        let batch = state
            .batch
            .as_ref()
            .filter(|b| b.id == selection_id)
            .ok_or_else(|| {
                tracing::warn!("desktop nearby send: selection is stale or was cleared");
                failed("the file selection has changed")
            })?;
        let files = batch.files.clone();
        let (cancel, token) = CancellationSource::new();
        let phase = Arc::new(AtomicU8::new(1));
        let task_phase = phase.clone();
        let progress = Arc::new(AtomicU64::new(0));
        let total = files.iter().map(|file| file.size_bytes).sum();
        let task_progress = progress.clone();
        let controller = self.clone();
        let policy_cancel = cancel.clone();
        let initial_keep_network = cfg.desktop_keep_network;
        let handle = tokio::spawn(async move {
            let (phase_tx, mut phase_rx) = tokio::sync::watch::channel(1u8);
            let task = async {
                let paths: Vec<_> = files.iter().map(|file| file.path.clone()).collect();
                let current = tokio::task::spawn_blocking(move || {
                    stage_files_for_send(&paths, cfg.max_total_bytes)
                })
                .await
                .map_err(|_| "cannot recheck selection".to_string())?
                .map_err(|err| err.to_string())?;
                if current.iter().zip(&files).any(|(current, expected)| {
                    !current.same_source(expected) || current.size_bytes > cfg.max_file_bytes
                }) {
                    return Err("file selection has changed".into());
                }
                let keep_network = cfg.desktop_keep_network;
                let mut on_event = |event: serde_json::Value| {
                    let next =
                        if event["event"] == "p2p_ap_ready" || event["event"] == "p2p_go_ready" {
                            2
                        } else {
                            3
                        };
                    let prev = task_phase.swap(next, Ordering::Relaxed);
                    if prev != next {
                        let _ = phase_tx.send(next);
                    }
                };
                let request = SendRequest {
                    peer: &peer.peer_id,
                    sender_id: peer.sender_id.as_deref(),
                    device_name: &cfg.device_name,
                    config_allows_disconnect: !keep_network && cfg.allow_single_nic_disconnect,
                    session_user_consent: true,
                    hotspot_band: HotspotBand::default(),
                    cancel: &token,
                    progress: Some(task_progress),
                    remember_auth: cfg.keep_network_auth == KeepNetworkAuthorization::Remember,
                };
                if keep_network {
                    send_files_keep_network(
                        &controller.paths.state_dir,
                        current,
                        request,
                        &mut on_event,
                    )
                    .await
                } else {
                    send_files(&controller.paths.state_dir, current, request, &mut on_event).await
                }
            };
            let mut task = std::pin::pin!(task);
            let mut policy_check = tokio::time::interval(Duration::from_secs(1));
            let mut policy_disabled = false;
            let mut phase_open = true;
            let result = loop {
                tokio::select! {
                    result = &mut task => break result,
                    changed = phase_rx.changed(), if phase_open => {
                        if changed.is_ok() {
                            controller.publish(&signal).await;
                        } else {
                            phase_open = false;
                        }
                    }
                    _ = policy_check.tick() => {
                        if !config(&controller.paths.config_file()).is_ok_and(|cfg|
                            cfg.enabled
                                && desktop_send_allowed(&cfg)
                                && cfg.desktop_keep_network == initial_keep_network
                        ) {
                            policy_disabled = true;
                            policy_cancel.cancel();
                            break task.await;
                        }
                    }
                }
            };
            if let Err(ref err) = result {
                tracing::warn!("desktop nearby send failed: {err}");
            }
            let outcome = match result {
                Ok(()) => ("sent", "The phone confirmed receipt."),
                Err(ref err) => classify_send_error(err, token.is_cancelled(), policy_disabled),
            };
            if outcome.0 == "sent" {
                tracing::info!("desktop nearby send completed");
            }
            let mut state = controller.state.lock().await;
            state.job = None;
            state.result = Some((outcome.0, outcome.1.into()));
            if outcome.0 == "sent" {
                state.batch = None;
            }
            drop(state);
            controller.publish(&signal).await;
        });
        state.result = None;
        state.job = Some(Job {
            cancel,
            cancelling: false,
            phase,
            progress: Some((progress, total)),
            handle,
        });
        Ok(())
    }

    pub(crate) async fn cancel(&self) -> fdo::Result<()> {
        let mut state = self.state.lock().await;
        let job = state
            .job
            .as_mut()
            .ok_or_else(|| failed("no active nearby operation"))?;
        job.cancelling = true;
        job.cancel.cancel();
        Ok(())
    }

    pub(crate) async fn clear(&self) -> fdo::Result<()> {
        let mut state = self.state.lock().await;
        state.ready()?;
        state.batch = None;
        state.result = None;
        Ok(())
    }

    pub(crate) async fn shutdown(&self) {
        let mut state = self.state.lock().await;
        state.closed = true;
        let job = state.job.take();
        drop(state);
        if let Some(job) = job {
            job.cancel.cancel();
            let _ = job.handle.await;
        }
    }
}

fn classify_scan_error(err: &ltk_nearby::NearbyError) -> &'static str {
    match err {
        ltk_nearby::NearbyError::Unavailable(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("permission") || lower.contains("denied") || lower.contains("auth") {
                "Bluetooth permission denied or unavailable."
            } else {
                "Bluetooth is unavailable or turned off."
            }
        }
        ltk_nearby::NearbyError::Timeout(_) => "Scanning for nearby phones timed out.",
        ltk_nearby::NearbyError::Security(_) => "Bluetooth scan was rejected by system policy.",
        _ => "Could not scan for nearby phones.",
    }
}

fn classify_send_error(
    err: &str,
    user_cancelled: bool,
    policy_disabled: bool,
) -> (&'static str, &'static str) {
    if err.contains("run `ltk-daemon nearby recover`") {
        return (
            "failed",
            "Network cleanup needs attention. Run ltk-daemon nearby recover.",
        );
    }
    if policy_disabled {
        return (
            "cancelled",
            "Transfer cancelled because Nearby sharing was disabled in settings.",
        );
    }
    if user_cancelled {
        return ("cancelled", "Transfer cancelled.");
    }
    let lower = err.to_ascii_lowercase();
    if lower.contains("request dismissed")
        || lower.contains("authorization cancelled")
        || lower.contains("pkexec prompt cancelled")
        || lower.contains("prompt cancelled")
        || lower.contains("pkexec") && (lower.contains("dismissed") || lower.contains("126"))
        || lower.contains("not authorized")
    {
        return ("failed", "Administrator authorization was cancelled.");
    }
    if lower.contains("ltk-nearby-helper")
        && (lower.contains("not found")
            || lower.contains("no such file")
            || lower.contains("missing")
            || lower.contains("untrusted"))
    {
        return (
            "failed",
            "Keep-network helper is missing or not installed in a trusted system path.",
        );
    }
    if lower.contains("polkit") || lower.contains("pkexec") {
        return (
            "failed",
            "Polkit authorization failed. Check your system polkit configuration.",
        );
    }
    if lower.contains("--hotspot-band 2.4")
        || lower.contains("2.4 ghz") && lower.contains("keep-network")
        || lower.contains("5 ghz") && lower.contains("keep-network")
    {
        return (
            "failed",
            "Keep-network mode currently supports 2.4 GHz only. Retry with 2.4 GHz.",
        );
    }
    if lower.contains("bluetooth")
        || lower.contains("bluez")
        || lower.contains("rfkill")
        || lower.contains("adapter")
        || lower.contains("powered")
    {
        return ("failed", "Bluetooth is unavailable or turned off.");
    }
    if lower.contains("file selection has changed")
        || lower.contains("changed while")
        || lower.contains("source file changed")
    {
        return (
            "failed",
            "A selected file changed before sending. Select the files again.",
        );
    }
    if lower.contains("disk space")
        || lower.contains("no space")
        || lower.contains("quota")
        || lower.contains("exceeds maximum")
        || lower.contains("too large")
    {
        return (
            "failed",
            "Transfer rejected because of insufficient disk space or size limit.",
        );
    }
    if lower.contains("busy")
        || lower.contains("unreachable")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("gatt")
        || lower.contains("declined")
        || lower.contains("refuse")
        || lower.contains("connect")
    {
        return (
            "failed",
            "The phone was busy, unreachable, or declined the transfer.",
        );
    }
    ("failed", "The phone transfer failed or was declined.")
}

fn selection(uris: Vec<String>) -> fdo::Result<Vec<PathBuf>> {
    if uris.is_empty() || uris.len() > ltk_nearby::protocol::MAX_FILES_PER_REQUEST {
        return Err(fdo::Error::InvalidArgs(
            "select a supported number of local files".into(),
        ));
    }
    let mut total = 0;
    uris.into_iter()
        .map(|uri| {
            total += uri.len();
            if uri.len() > MAX_PATH_BYTES || total > MAX_SELECTION_BYTES {
                return Err(fdo::Error::LimitsExceeded(
                    "nearby file selection is too large".into(),
                ));
            }
            let parsed = url::Url::parse(&uri).map_err(|_| failed("invalid file URI"))?;
            if !uri.starts_with("file:///")
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err(failed("only local file URIs can be sent"));
            }
            parsed
                .to_file_path()
                .map_err(|_| failed("invalid local file URI"))
        })
        .collect()
}

pub(crate) async fn queue_nautilus_selection() -> Result<(), String> {
    let raw = std::env::var("NAUTILUS_SCRIPT_SELECTED_URIS")
        .map_err(|_| "no Nautilus files selected".to_string())?;
    if raw.len() > MAX_SELECTION_BYTES {
        return Err("nearby file selection is too large".into());
    }
    let uris: Vec<String> = raw
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    selection(uris.clone()).map_err(|err| err.to_string())?;
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        let connection = Connection::session().await?;
        let proxy = Proxy::new(&connection, SERVICE, PATH, SERVICE).await?;
        proxy.call::<_, _, ()>("StageNearbySend", &(uris,)).await
    })
    .await
    .map_err(|_| "nearby desktop service did not respond".to_string())?
    .map_err(|err| err.to_string());
    if let Err(ref message) = result {
        tracing::warn!("could not stage Nautilus selection: {message}");
        let summary: String = message
            .chars()
            .filter(|ch| !ch.is_control())
            .take(180)
            .collect();
        if Path::new("/usr/bin/notify-send").is_file() {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::process::Command::new("/usr/bin/notify-send")
                    .args([
                        "--app-name=LinuxToolKit",
                        "--icon=dialog-error",
                        "LinuxToolKit Nearby",
                        &summary,
                    ])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status(),
            )
            .await;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_unambiguous_local_file_uris() -> fdo::Result<()> {
        assert_eq!(
            selection(vec!["file:///tmp/Offer%20%E4%B8%AD%E6%96%87.txt".into()])?,
            [PathBuf::from("/tmp/Offer 中文.txt")]
        );
        for uri in [
            "file://remote/tmp/file",
            "file:///tmp/file?query",
            "file:///tmp/file#fragment",
            "https://example.invalid/file",
        ] {
            assert!(selection(vec![uri.into()]).is_err());
        }
        assert!(selection(vec![]).is_err());
        assert!(selection(vec!["file:///tmp/a".into(); 257]).is_err());
        Ok(())
    }

    #[test]
    fn desktop_send_allowed_supports_classic_or_keep_network() {
        let mut cfg = NearbyConfig::default();
        assert!(!desktop_send_allowed(&cfg));
        cfg.allow_single_nic_disconnect = true;
        assert!(!desktop_send_allowed(&cfg));
        cfg.allow_legacy_compat_mode = true;
        assert!(desktop_send_allowed(&cfg));
        cfg.allow_single_nic_disconnect = false;
        cfg.allow_legacy_compat_mode = false;
        cfg.desktop_keep_network = true;
        assert!(desktop_send_allowed(&cfg));
    }

    #[test]
    fn classifies_send_errors_and_policy_cancellation() {
        assert_eq!(classify_send_error("cancelled", true, true).0, "cancelled");
        assert!(classify_send_error("cancelled", true, true)
            .1
            .contains("disabled"));
        assert_eq!(
            classify_send_error("cancelled", true, false),
            ("cancelled", "Transfer cancelled.")
        );
        assert!(
            classify_send_error("pkexec exited with 126: Request dismissed", false, false)
                .1
                .contains("Administrator authorization")
        );
        assert!(
            classify_send_error("ltk-nearby-helper not found", false, false)
                .1
                .contains("helper is missing")
        );
        assert!(
            classify_send_error("Bluetooth StartDiscovery failed", false, false)
                .1
                .contains("Bluetooth")
        );
        assert!(
            classify_send_error("file selection has changed", false, false)
                .1
                .contains("changed")
        );
        assert!(
            classify_send_error("insufficient free disk space", false, false)
                .1
                .contains("disk space")
        );
        assert!(
            classify_send_error("--keep-network currently supports 2.4 GHz", false, false)
                .1
                .contains("2.4 GHz")
        );
        assert!(
            classify_send_error("run `ltk-daemon nearby recover`", false, false)
                .1
                .contains("recover")
        );
        assert_eq!(
            classify_send_error(
                "ltk-nearby-helper exited before announcing the Wi-Fi Direct group (was the pkexec prompt cancelled?)",
                false,
                false
            ),
            ("failed", "Administrator authorization was cancelled.")
        );
    }
}
