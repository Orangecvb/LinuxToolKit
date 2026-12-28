//! File selection and send jobs for the existing GNOME desktop service.

use crate::nearby::{
    require_receive_band, send_files, send_files_keep_network, spawn_keep_network_client,
    SendRequest,
};
use ltk_core::{
    read_file_bounded_nofollow, AppConfig, AppPaths, CancellationSource, KeepNetworkAuthorization,
    NearbyConfig,
};
use ltk_nearby::{
    enabled_vendor_set, receive_from_p2p_sender_with_progress, scan_mta_peers,
    stage_files_for_send, start_mta_advertiser_with_mode, AdvMode, DiscoveredPeer, HotspotBand,
    ReceiveOptions, StagedSendFile, TlsPeerPolicy,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, AtomicU8, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::{
    sync::{oneshot, Mutex, Semaphore},
    task::JoinHandle,
    time::Instant,
};
use zbus::{fdo, object_server::SignalEmitter, Connection, Proxy};
use zeroize::Zeroize;

pub(crate) const SERVICE: &str = "org.linuxtoolkit.Desktop1";
pub(crate) const PATH: &str = "/org/linuxtoolkit/Desktop";
const MAX_PATH_BYTES: usize = 4096;
const MAX_SELECTION_BYTES: usize = 64 * 1024;
const MAX_PEERS: usize = 16;
const PEER_TTL: Duration = Duration::from_secs(120);
const RECEIVE_WAIT_SECS: u64 = 180;
const OFFER_DECISION_TIMEOUT: Duration = Duration::from_secs(60);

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

struct IncomingOfferState {
    id: String,
    device: String,
    file_count: u32,
    total_bytes: u64,
    primary_file: String,
    decision_tx: Option<oneshot::Sender<bool>>,
}

struct Job {
    cancel: CancellationSource,
    cancelling: bool,
    direction: &'static str,
    device: String,
    phase: Arc<AtomicU8>,
    progress: Option<(Arc<AtomicU64>, u64)>,
    radio_info: Arc<std::sync::Mutex<Option<serde_json::Value>>>,
    started_at: Instant,
    handle: JoinHandle<()>,
}

#[derive(Default)]
struct State {
    batch: Option<Batch>,
    devices: Vec<DiscoveredPeer>,
    scan_at: Option<Instant>,
    job: Option<Job>,
    incoming: Option<IncomingOfferState>,
    last_received: Option<(PathBuf, PathBuf)>,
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
            } else if job.direction == "in" {
                match job.phase.load(Ordering::Relaxed) {
                    0 => "starting_advertising",
                    1 => "connecting",
                    2 => "awaiting_confirmation",
                    3 => "receiving",
                    4 => "waiting_for_sender",
                    _ => "gatt_only",
                }
            } else {
                match job.phase.load(Ordering::Relaxed) {
                    0 => "scanning",
                    1 => "starting",
                    2 => "connecting",
                    _ => "waiting_for_phone",
                }
            }
        });
        let visible = phase == Some("waiting_for_sender");
        let measured = state.job.as_ref().and_then(|job| {
            let (written, total) = job.progress.as_ref()?;
            Some((
                written.load(Ordering::Relaxed),
                *total,
                job.started_at.elapsed().as_secs_f64(),
            ))
        });
        let progress = measured.and_then(|(bytes, total, _)| {
            bytes
                .saturating_mul(100)
                .checked_div(total)
                .map(|pct| pct.min(99))
        });
        let speed_bps = measured.and_then(|(bytes, _, secs)| {
            (bytes > 0 && secs >= 0.25).then_some((bytes as f64 / secs) as u64)
        });
        let eta_secs = measured.and_then(|(bytes, total, _)| {
            let bps = speed_bps.filter(|&bps| bps > 0)?;
            (total > bytes).then(|| (total - bytes).div_ceil(bps))
        });
        let radio = state
            .job
            .as_ref()
            .and_then(|job| job.radio_info.lock().ok().and_then(|g| g.clone()));
        let diagnostics = cfg
            .show_network_diagnostics
            .then(|| radio.clone())
            .flatten();
        let requests = state
            .incoming
            .as_ref()
            .map(|req| {
                vec![json!({
                    "id": req.id,
                    "device": req.device,
                    "count": req.file_count,
                    "bytes": req.total_bytes,
                    "name": req.primary_file,
                    "save_dir": cfg.download_dir,
                })]
            })
            .unwrap_or_default();
        let transfers = state
            .job
            .as_ref()
            .filter(|job| {
                !job.device.is_empty()
                    && (job.direction != "in" || job.phase.load(Ordering::Relaxed) >= 3)
            })
            .map(|job| {
                vec![json!({
                    "id": "active",
                    "direction": job.direction,
                    "device": job.device,
                    "progress": progress.unwrap_or(0),
                    "speed_bps": speed_bps,
                    "cancellable": !job.cancelling,
                })]
            })
            .unwrap_or_default();
        let last_received = state.last_received.as_ref().map(|(file, dir)| {
            json!({
                "name": file.file_name().and_then(|n| n.to_str()).unwrap_or_default(),
                "dir": dir.file_name().and_then(|n| n.to_str()).unwrap_or_default(),
            })
        });
        let result = state
            .result
            .as_ref()
            .map(|(kind, message)| json!({"kind": kind, "message":message}));
        Ok(json!({
            "outbound": false,
            "available": cfg.enabled,
            "notifications": cfg.notifications_enabled,
            "progress": progress,
            "speed_bps": speed_bps,
            "eta_secs": eta_secs,
            "radio": radio,
            "diagnostics": diagnostics,
            "transfer_policy": cfg.transfer_policy,
            "send_allowed": desktop_send_allowed(&cfg),
            "keep_network": cfg.desktop_keep_network,
            "receive_allowed": true,
            "temp_disconnect_allowed": cfg.allow_single_nic_disconnect || cfg.allow_temp_disconnect,
            "save_dir": cfg.download_dir,
            "visible": cfg.enabled && visible,
            "devices": if cfg.enabled { devices } else { Vec::new() },
            "requests": if cfg.enabled { requests } else { Vec::new() },
            "transfers": if cfg.enabled { transfers } else { Vec::new() },
            "last_received": if cfg.enabled { last_received } else { None },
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
            direction: "scan",
            device: String::new(),
            phase: Arc::new(AtomicU8::new(0)),
            progress: None,
            radio_info: Arc::new(std::sync::Mutex::new(None)),
            started_at: Instant::now(),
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
        let radio_info = Arc::new(std::sync::Mutex::new(None));
        let task_radio = radio_info.clone();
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
                    if matches!(
                        event["event"].as_str(),
                        Some("p2p_go_ready" | "p2p_ap_ready" | "band_fallback")
                    ) {
                        if let Ok(mut guard) = task_radio.lock() {
                            *guard = Some(event.clone());
                        }
                    }
                    let next =
                        if event["event"] == "p2p_ap_ready" || event["event"] == "p2p_go_ready" {
                            2
                        } else if event["event"] == "gatt_handshake_sent" {
                            3
                        } else {
                            task_phase.load(Ordering::Relaxed)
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
                    forced_band: None,
                    channel_width: "auto",
                    transfer_policy: cfg.transfer_policy,
                    allow_band_fallback: cfg.allow_band_fallback,
                    remember_peer_band: cfg.remember_peer_band,
                    prefer_independent_nic: cfg.prefer_independent_nic,
                    peer_supports_5ghz: Some(peer.supports_5ghz),
                    cancel: &token,
                    progress: Some(task_progress),
                    remember_auth: cfg.keep_network_auth == KeepNetworkAuthorization::Remember,
                    history: Some((controller.paths.data_dir.clone(), cfg.history_max_entries)),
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
        let peer_name: String = peer
            .display_name
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        state.job = Some(Job {
            cancel,
            cancelling: false,
            direction: "out",
            device: peer_name,
            phase,
            progress: Some((progress, total)),
            radio_info,
            started_at: Instant::now(),
            handle,
        });
        Ok(())
    }

    pub(crate) async fn show(self: &Arc<Self>, signal: SignalEmitter<'static>) -> fdo::Result<()> {
        let cfg = config(&self.paths.config_file())?;
        require_enabled(&cfg)?;
        let mut state = self.state.lock().await;
        state.ready()?;
        let (cancel, mut token) = CancellationSource::new();
        let phase = Arc::new(AtomicU8::new(0));
        let task_phase = phase.clone();
        let radio_info = Arc::new(std::sync::Mutex::new(None));
        let task_radio = radio_info.clone();
        let progress = Arc::new(AtomicU64::new(0));
        let controller = self.clone();
        let dest = expand_home_path(&cfg.download_dir);
        let handle = tokio::spawn(async move {
            let result: Result<(PathBuf, PathBuf, usize), String> = async {
                let dest_meta = std::fs::symlink_metadata(&dest)
                    .map_err(|_| "download directory is unavailable".to_string())?;
                if dest_meta.file_type().is_symlink() || !dest_meta.is_dir() {
                    return Err("download directory must be a real directory".into());
                }
                let (tx, mut rx) = tokio::sync::mpsc::channel(4);
                let (mut adv, _sender_id) = start_mta_advertiser_with_mode(
                    &cfg.device_name,
                    RECEIVE_WAIT_SECS as u16,
                    AdvMode::Receive,
                    tx,
                )
                .await
                .map_err(|e| e.to_string())?;
                let using_external_advertisement = adv.active_mode() == "gatt_only";
                task_phase.store(if using_external_advertisement { 5 } else { 4 }, Ordering::Relaxed);
                controller.publish(&signal).await;
                let hs = tokio::select! {
                    biased;
                    _ = token.cancelled() => Err("Receive cancelled.".to_string()),
                    hs = rx.recv() => hs.ok_or_else(|| "Phone handshake channel closed.".to_string()),
                    _ = tokio::time::sleep(Duration::from_secs(RECEIVE_WAIT_SECS)) => {
                        Err(if using_external_advertisement {
                            "BlueZ does not support the MTA scan response. Automatic phone discovery is unavailable.".to_string()
                        } else {
                            "No phone connected before visibility timeout.".to_string()
                        })
                    }
                };
                let hs = match hs {
                    Ok(hs) => hs,
                    Err(err) => {
                        adv.stop().await;
                        return Err(err);
                    }
                };
                let stop_adv = tokio::spawn(async move { adv.stop().await });
                let mut ssid = zeroize::Zeroizing::new(hs.ssid.clone());
                let mut psk = zeroize::Zeroizing::new(hs.psk.clone());
                let port = hs.port;
                let peer_freq_mhz = hs.freq;
                let sender_label: String = hs
                    .name
                    .as_deref()
                    .unwrap_or("Nearby phone")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(64)
                    .collect();
                let rx_result: Result<(PathBuf, PathBuf, usize), String> = async {
                    if hs.key.is_some() {
                        return Err("Incoming handshake was not decrypted by GATT layer.".into());
                    }
                    drop(hs);
                    task_phase.store(1, Ordering::Relaxed);
                    controller.publish(&signal).await;
                    let session_id = ltk_core::random_hex_id().map_err(|e| e.to_string())?;
                    let remember_auth =
                        cfg.keep_network_auth == KeepNetworkAuthorization::Remember;

                    // Enforce unified transfer policy on desktop receive path.
                    let caps = ltk_nearby::probe_wireless_caps();
                    if let Err(err) = ltk_nearby::plan_band_candidates(
                        &caps,
                        &ltk_nearby::BandPlanRequest {
                            role: ltk_nearby::P2pRole::P2pClient,
                            policy: cfg.transfer_policy,
                            allow_band_fallback: cfg.allow_band_fallback,
                            allow_temp_disconnect: false,
                            prefer_independent_nic: cfg.prefer_independent_nic,
                            forced_band: None,
                            peer_supports_5ghz: None,
                            peer_go_freq_mhz: peer_freq_mhz,
                            peer_history: None,
                        },
                    ) {
                        ssid.zeroize();
                        psk.zeroize();
                        return Err(err.to_string());
                    }

                    let keep_attempt = spawn_keep_network_client(
                        &controller.paths.state_dir,
                        remember_auth,
                        &ssid,
                        &psk,
                        peer_freq_mhz,
                        &token,
                        &session_id,
                    )
                    .await;

                    let confirm_fn = |offer: &ltk_nearby::IncomingTransferOffer| {
                        let offer_sender = offer.sender_name.clone();
                        let offer_name = offer.file_name.clone();
                        let offer_count = offer.file_count;
                        let offer_bytes = offer.total_bytes;
                        let offer_controller = controller.clone();
                        let offer_signal = signal.clone();
                        let offer_phase = task_phase.clone();
                        let offer_progress = Arc::clone(&progress);
                        let sender_fallback = sender_label.clone();
                        async move {
                            let (decision_tx, decision_rx) = oneshot::channel();
                            let req_id =
                                ltk_core::random_hex_id().unwrap_or_else(|_| "offer".to_string());
                            let device_name: String = if offer_sender.trim().is_empty() {
                                sender_fallback
                            } else {
                                offer_sender
                                    .chars()
                                    .filter(|c| !c.is_control())
                                    .take(64)
                                    .collect()
                            };
                            let primary_file: String = offer_name
                                .chars()
                                .filter(|c| !c.is_control())
                                .take(120)
                                .collect();
                            {
                                let mut state = offer_controller.state.lock().await;
                                if state.closed {
                                    return false;
                                }
                                state.incoming = Some(IncomingOfferState {
                                    id: req_id,
                                    device: device_name.clone(),
                                    file_count: offer_count,
                                    total_bytes: offer_bytes,
                                    primary_file,
                                    decision_tx: Some(decision_tx),
                                });
                            }
                            offer_phase.store(2, Ordering::Relaxed);
                            offer_controller.publish(&offer_signal).await;
                            let accepted = matches!(
                                tokio::time::timeout(OFFER_DECISION_TIMEOUT, decision_rx).await,
                                Ok(Ok(true))
                            );
                            {
                                let mut state = offer_controller.state.lock().await;
                                state.incoming = None;
                                if let Some(job) = state.job.as_mut().filter(|_| accepted) {
                                    job.device = device_name;
                                    job.started_at = Instant::now();
                                    job.progress = Some((offer_progress, offer_bytes));
                                    offer_phase.store(3, Ordering::Relaxed);
                                }
                            }
                            offer_controller.publish(&offer_signal).await;
                            accepted
                        }
                    };

                    match keep_attempt {
                        Ok((helper, client)) => {
                            let actual_freq = client.frequency_mhz;
                            if let Err(err) = require_receive_band(cfg.transfer_policy, actual_freq) {
                                return Err(match helper.shutdown().await {
                                    Ok(()) => err,
                                    Err(cleanup) => format!("{err}; P2P-client teardown failed: {cleanup}"),
                                });
                            }
                            if let Ok(mut guard) = task_radio.lock() {
                                *guard = Some(json!({
                                    "event": "p2p_network_joined",
                                    "keep_network": true,
                                    "role": "P2P-client",
                                    "interface": client.group_ifname,
                                    "frequency_mhz": actual_freq,
                                    "peer_requested_frequency_mhz": peer_freq_mhz,
                                    "channel": actual_freq.and_then(ltk_nearby::freq_to_channel),
                                    "band": actual_freq.and_then(ltk_nearby::WifiBand::from_freq_mhz).map(|b| b.label()),
                                    "width_mhz": client.width_mhz,
                                    "route_isolated": client.route_isolated,
                                    "subnet_collisions": client.subnet_collisions,
                                }));
                            }
                            ssid.zeroize();
                            psk.zeroize();
                            let opts = ReceiveOptions {
                                peer_ip: client.peer_go_ip,
                                port,
                                dest_dir: dest.clone(),
                                max_total_bytes: cfg.max_total_bytes,
                                tls_policy: TlsPeerPolicy::SessionIsolatedSelfSigned {
                                    approved_for_session: true,
                                },
                            };
                            let written = Arc::clone(&progress);
                            let outcome = receive_from_p2p_sender_with_progress(
                                &opts, &token, confirm_fn, move |bytes| {
                                    written.fetch_add(bytes, Ordering::Relaxed);
                                },
                            )
                            .await
                            .map_err(|e| e.to_string());
                            let teardown = helper.shutdown().await;
                            match (outcome, teardown) {
                                (Ok(done), Ok(())) => {
                                    let first = done
                                        .files
                                        .first()
                                        .map(|f| f.final_path.clone())
                                        .unwrap_or_else(|| dest.clone());
                                    Ok((first, dest, done.files.len()))
                                }
                                (Err(err), Ok(())) => Err(err),
                                (Ok(_), Err(te)) => Err(format!(
                                    "Received files, but P2P-client teardown failed: {te}"
                                )),
                                (Err(err), Err(te)) => {
                                    Err(format!("{err}; P2P-client teardown failed: {te}"))
                                }
                            }
                        }
                        Err(keep_err) => {
                            // Never silently fall back to disconnecting Wi-Fi without explicit
                            // per-session consent from the user.
                            ssid.zeroize();
                            psk.zeroize();
                            Err(format!(
                                "Keep-network P2P-client receive failed ({keep_err}). Wi-Fi was kept connected; temporary disconnect requires explicit per-session consent."
                            ))
                        }
                    }
                }
                .await;
                let _ = stop_adv.await;
                rx_result
            }
            .await;

            let mut state = controller.state.lock().await;
            state.incoming = None;
            state.job = None;
            match result {
                Ok((file, dir, count)) => {
                    state.last_received = Some((file, dir));
                    state.result = Some(("received", format!("Received {count} file(s).")));
                }
                Err(msg) => {
                    let kind = if token.is_cancelled() {
                        "cancelled"
                    } else {
                        "failed"
                    };
                    state.result = Some((kind, msg));
                }
            }
            drop(state);
            controller.publish(&signal).await;
        });
        state.result = None;
        state.job = Some(Job {
            cancel,
            cancelling: false,
            direction: "in",
            device: "Waiting for sender".into(),
            phase,
            progress: None,
            radio_info,
            started_at: Instant::now(),
            handle,
        });
        Ok(())
    }

    pub(crate) async fn hide(&self) -> fdo::Result<()> {
        let mut state = self.state.lock().await;
        if let Some(mut req) = state.incoming.take() {
            if let Some(tx) = req.decision_tx.take() {
                let _ = tx.send(false);
            }
        }
        let Some(job) = state.job.as_mut().filter(|j| j.direction == "in") else {
            return Ok(());
        };
        job.cancelling = true;
        job.cancel.cancel();
        Ok(())
    }

    pub(crate) async fn decide_incoming(&self, request_id: &str, accept: bool) -> fdo::Result<()> {
        let mut state = self.state.lock().await;
        let req = state
            .incoming
            .as_mut()
            .filter(|r| r.id == request_id)
            .ok_or_else(|| failed("incoming transfer request has expired"))?;
        let tx = req
            .decision_tx
            .take()
            .ok_or_else(|| failed("incoming transfer request was already answered"))?;
        let _ = tx.send(accept);
        state.incoming = None;
        Ok(())
    }

    pub(crate) async fn open_received(&self, open_dir: bool) -> fdo::Result<()> {
        let cfg = config(&self.paths.config_file())?;
        let base_dir = expand_home_path(&cfg.download_dir);
        let state = self.state.lock().await;
        let target = match (open_dir, state.last_received.as_ref()) {
            (true, Some((_, dir))) => dir.clone(),
            (true, None) => base_dir.clone(),
            (false, Some((file, _))) => file.clone(),
            (false, None) => return Err(failed("no received file to open")),
        };
        drop(state);
        validate_open_target(&base_dir, &target)?;
        if Path::new("/usr/bin/xdg-open").is_file() {
            let mut child = tokio::process::Command::new("/usr/bin/xdg-open")
                .arg(&target)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map_err(|e| failed(format!("cannot open target: {e}")))?;
            tokio::spawn(async move {
                let _ = child.wait().await;
            });
            Ok(())
        } else {
            Err(failed("xdg-open is not available"))
        }
    }

    pub(crate) async fn cancel(&self) -> fdo::Result<()> {
        let mut state = self.state.lock().await;
        if let Some(mut req) = state.incoming.take() {
            if let Some(tx) = req.decision_tx.take() {
                let _ = tx.send(false);
            }
        }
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
        if let Some(mut req) = state.incoming.take() {
            if let Some(tx) = req.decision_tx.take() {
                let _ = tx.send(false);
            }
        }
        let job = state.job.take();
        drop(state);
        if let Some(job) = job {
            job.cancel.cancel();
            let _ = job.handle.await;
        }
    }
}

fn expand_home_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}

fn validate_open_target(base_dir: &Path, target: &Path) -> fdo::Result<()> {
    let base_meta = std::fs::symlink_metadata(base_dir)
        .map_err(|_| failed("download directory is unavailable"))?;
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return Err(failed("download directory must not be a symlink"));
    }
    let target_meta =
        std::fs::symlink_metadata(target).map_err(|_| failed("received file no longer exists"))?;
    if target_meta.file_type().is_symlink() {
        return Err(failed("refusing to open symlink target"));
    }
    let base_real =
        std::fs::canonicalize(base_dir).map_err(|_| failed("cannot resolve download directory"))?;
    let target_real =
        std::fs::canonicalize(target).map_err(|_| failed("cannot resolve target path"))?;
    if !target_real.starts_with(&base_real) {
        return Err(failed("target path is outside the download directory"));
    }
    Ok(())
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

    #[tokio::test]
    async fn incoming_request_accept_reject_and_open_target_safety() {
        let root = std::env::temp_dir().join(format!(
            "ltk-desktop-nearby-test-{}-{}",
            std::process::id(),
            ltk_core::random_hex_id().unwrap_or_else(|_| "0".into())
        ));
        let dl = root.join("downloads");
        assert!(std::fs::create_dir_all(&dl).is_ok());
        let file = dl.join("sample.txt");
        assert!(std::fs::write(&file, b"ok").is_ok());
        let outside = root.join("secret.txt");
        assert!(std::fs::write(&outside, b"no").is_ok());
        let link = dl.join("link.txt");
        assert!(std::os::unix::fs::symlink(&outside, &link).is_ok());

        assert!(validate_open_target(&dl, &file).is_ok());
        assert!(validate_open_target(&dl, &dl).is_ok());
        assert!(validate_open_target(&dl, &outside).is_err());
        assert!(validate_open_target(&dl, &link).is_err());

        let paths = AppPaths::from_root(&root);
        let controller = NearbyDesktop::new(paths);
        let (tx, rx) = oneshot::channel();
        {
            let mut state = controller.state.lock().await;
            state.incoming = Some(IncomingOfferState {
                id: "req-1".into(),
                device: "vivo X100s".into(),
                file_count: 2,
                total_bytes: 1234,
                primary_file: "photo.jpg".into(),
                decision_tx: Some(tx),
            });
        }
        assert!(controller.decide_incoming("wrong", true).await.is_err());
        assert!(controller.decide_incoming("req-1", true).await.is_ok());
        assert_eq!(rx.await.ok(), Some(true));
        // Second decision for the same request must fail closed.
        assert!(controller.decide_incoming("req-1", false).await.is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
