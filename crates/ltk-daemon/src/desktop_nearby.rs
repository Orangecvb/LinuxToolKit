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
            let result = tokio::select! {
                biased;
                _ = token.cancelled() => Err(ltk_nearby::NearbyError::Cancelled),
                result = scan_mta_peers(Duration::from_secs(8), &vendors, true) => result,
            };
            let mut state = controller.state.lock().await;
            match result {
                Ok(mut peers) => {
                    peers.truncate(MAX_PEERS);
                    state.devices = peers;
                    state.scan_at = Some(Instant::now());
                }
                Err(ltk_nearby::NearbyError::Cancelled) => {}
                Err(_) => {
                    state.result = Some(("failed", "Could not scan for nearby phones.".into()))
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
        let handle = tokio::spawn(async move {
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
                    let phase =
                        if event["event"] == "p2p_ap_ready" || event["event"] == "p2p_go_ready" {
                            2
                        } else {
                            3
                        };
                    task_phase.store(phase, Ordering::Relaxed);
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
            let result = loop {
                tokio::select! {
                    result = &mut task => break result,
                    _ = policy_check.tick() => {
                        if !config(&controller.paths.config_file()).is_ok_and(|cfg|
                            cfg.enabled && desktop_send_allowed(&cfg)
                        ) {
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
                Err(ref err) if err.contains("run `ltk-daemon nearby recover`") => (
                    "failed",
                    "Network cleanup needs attention. Run ltk-daemon nearby recover.",
                ),
                Err(_) if token.is_cancelled() => ("cancelled", "Transfer cancelled."),
                Err(_) => ("failed", "The phone transfer failed or was declined."),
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
}
