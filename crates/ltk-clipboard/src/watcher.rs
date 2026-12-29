//! Event-driven passive clipboard watcher adapter and rate limiting.
//!
//! Uses Wayland `wl-paste --watch` for event-driven notifications on compositors
//! that support data-control protocols.

use crate::error::{ClipboardError, Result};
use ltk_core::CancellationToken;
use std::collections::VecDeque;
use std::future::Future;
use std::os::fd::AsFd;
use std::process::Stdio;
use std::time::Instant;
use tokio::io::unix::AsyncFd;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use x11rb::connection::Connection;
use x11rb::protocol::xfixes::{self, ConnectionExt as _};
use x11rb::protocol::xproto::ConnectionExt as _;
use x11rb::protocol::Event;
use x11rb::rust_connection::RustConnection;

const SLIDING_WINDOW_MS: u64 = 60_000;

/// Configuration for the event-driven passive clipboard watcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatcherConfig {
    /// Minimum interval between consecutive capture triggers, in milliseconds.
    pub min_interval_ms: u64,
    /// Maximum number of capture triggers allowed per 60-second sliding window.
    pub max_events_per_minute: u32,
    /// Legacy caller label, retained for compatibility; never trusted as a live event source.
    pub source_app: Option<String>,
}

impl WatcherConfig {
    /// The current passive backends do not provide trustworthy per-event app identity.
    pub fn capture_request(&self) -> crate::service::ClipboardRpcRequest {
        crate::service::ClipboardRpcRequest::CaptureFromBackend { source_app: None }
    }
}

impl Default for WatcherConfig {
    fn default() -> Self {
        Self {
            min_interval_ms: 250,
            max_events_per_minute: 60,
            source_app: None,
        }
    }
}

/// Minimum-interval and sliding-window rate limiter guarding against clipboard event storms.
#[derive(Debug, Clone)]
pub struct EventRateLimiter {
    min_interval_ms: u64,
    max_events_per_minute: u32,
    last_allowed_ms: Option<u64>,
    recent_ms: VecDeque<u64>,
}

impl EventRateLimiter {
    /// Creates a new rate limiter enforcing `min_interval_ms` and `max_events_per_minute`.
    pub fn new(min_interval_ms: u64, max_events_per_minute: u32) -> Self {
        Self {
            min_interval_ms,
            max_events_per_minute,
            last_allowed_ms: None,
            recent_ms: VecDeque::new(),
        }
    }

    /// Returns `true` if an event at `now_ms` is permitted and records it in the window.
    pub fn allow(&mut self, now_ms: u64) -> bool {
        if self.max_events_per_minute == 0 {
            return false;
        }
        if let Some(last) = self.last_allowed_ms {
            if now_ms.saturating_sub(last) < self.min_interval_ms {
                return false;
            }
        }
        while let Some(&oldest) = self.recent_ms.front() {
            if now_ms.saturating_sub(oldest) >= SLIDING_WINDOW_MS {
                let _ = self.recent_ms.pop_front();
            } else {
                break;
            }
        }
        if self.recent_ms.len() >= self.max_events_per_minute as usize {
            return false;
        }
        self.last_allowed_ms = Some(now_ms);
        self.recent_ms.push_back(now_ms);
        true
    }
}

/// Returns an honest capability note describing passive clipboard watching across Linux sessions.
pub fn watcher_capability_note() -> &'static str {
    "Wayland passive watching uses `wl-paste --watch` and requires `wl-clipboard` plus a \
     compositor exposing `zwlr_data_control_manager_v1` (or `ext_data_control_manager_v1`). \
     Native X11 uses `XFIXES` selection notifications and xclip TARGETS. GNOME 46 Wayland \
     lacks the required data-control protocols; use explicit CLI/IPC record and copy commands."
}

/// Watches the native X11 clipboard through XFIXES selection events. The normal X11
/// connection is scoped to this watcher and dropping it ends the subscription.
pub async fn run_xfixes_watch<F, Fut>(
    config: WatcherConfig,
    mut cancel: CancellationToken,
    mut capture: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    let connection = tokio::task::spawn_blocking(connect_xfixes);
    let (connection, clipboard) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(()),
        result = connection => result.map_err(xfixes_error)??,
    };
    let fd = connection
        .stream()
        .as_fd()
        .try_clone_to_owned()
        .map_err(xfixes_error)?;
    // `fd` is an `OwnedFd` (I/O-safe); workspace forbids `unsafe_code` required by `AsyncFd::register`.
    #[allow(deprecated)]
    let ready = AsyncFd::new(fd).map_err(xfixes_error)?;
    let mut limiter = EventRateLimiter::new(config.min_interval_ms, config.max_events_per_minute);
    let start = Instant::now();
    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        // x11rb may queue events while reading setup replies, so check its queue
        // before waiting for socket readability.
        if let Some(event) = connection.poll_for_event().map_err(xfixes_error)? {
            if let Event::XfixesSelectionNotify(event) = event {
                if event.selection == clipboard && event.owner != 0 {
                    let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    if limiter.allow(now) {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Ok(()),
                            _ = capture() => {}
                        }
                    }
                }
            }
            continue;
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            result = ready.readable() => result.map_err(xfixes_error)?.clear_ready(),
        }
    }
}

fn connect_xfixes() -> Result<(RustConnection, u32)> {
    let (connection, screen) = RustConnection::connect(None).map_err(xfixes_error)?;
    let root = connection.setup().roots[screen].root;
    connection
        .xfixes_query_version(2, 0)
        .map_err(xfixes_error)?
        .reply()
        .map_err(xfixes_error)?;
    let clipboard = connection
        .intern_atom(false, b"CLIPBOARD")
        .map_err(xfixes_error)?
        .reply()
        .map_err(xfixes_error)?
        .atom;
    connection
        .xfixes_select_selection_input(
            root,
            clipboard,
            xfixes::SelectionEventMask::SET_SELECTION_OWNER,
        )
        .map_err(xfixes_error)?
        .check()
        .map_err(xfixes_error)?;
    Ok((connection, clipboard))
}

fn xfixes_error(err: impl std::fmt::Display) -> ClipboardError {
    ClipboardError::BackendUnavailable(format!("X11 XFIXES clipboard watch failed: {err}"))
}

/// Runs the explicitly started Wayland watcher until cancellation or helper exit.
/// The child reports fixed clipboard state markers, and only a data marker triggers capture.
pub async fn run_wl_paste_watch<F, Fut>(
    config: WatcherConfig,
    cancel: CancellationToken,
    capture: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    let mut command = Command::new("wl-paste");
    command.args(["--watch", "/usr/bin/printenv", "CLIPBOARD_STATE"]);
    run_watch_command(command, config, cancel, capture).await
}

async fn run_watch_command<F, Fut>(
    mut command: Command,
    config: WatcherConfig,
    mut cancel: CancellationToken,
    mut capture: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    if cancel.is_cancelled() {
        return Ok(());
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| {
            ClipboardError::BackendUnavailable(format!(
                "cannot start wl-paste watcher: {err}. {}",
                watcher_capability_note()
            ))
        })?;
    let mut stdout = child.stdout.take().ok_or_else(|| {
        ClipboardError::BackendUnavailable("wl-paste watcher has no event pipe".into())
    })?;

    let events = async {
        let mut limiter =
            EventRateLimiter::new(config.min_interval_ms, config.max_events_per_minute);
        let start = Instant::now();
        let mut chunk = [0u8; 128];
        let mut marker = [0u8; 16];
        let mut len = 0;
        loop {
            let n = stdout.read(&mut chunk).await?;
            if n == 0 {
                return Ok::<(), std::io::Error>(());
            }
            for &byte in &chunk[..n] {
                if byte == b'\n' {
                    if &marker[..len] == b"data" {
                        let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        if limiter.allow(now) {
                            capture().await;
                        }
                    }
                    len = 0;
                } else if len < marker.len() {
                    marker[len] = byte;
                    len += 1;
                } else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected clipboard watcher event",
                    ));
                }
            }
        }
    };
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = child.kill().await;
            return Ok(());
        }
        result = events => result,
    };
    if let Err(err) = result {
        let _ = child.kill().await;
        return Err(ClipboardError::BackendUnavailable(format!(
            "clipboard watcher event pipe failed: {err}"
        )));
    }

    let status = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = child.kill().await;
            return Ok(());
        }
        status = child.wait() => status,
    };
    match status {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(ClipboardError::BackendUnavailable(format!(
            "wl-paste watcher exited with {status}. {}",
            watcher_capability_note()
        ))),
        Err(err) => Err(ClipboardError::BackendUnavailable(format!(
            "could not wait for wl-paste watcher: {err}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::CancellationSource;
    use std::time::Duration;

    #[test]
    fn default_config_values() {
        let cfg = WatcherConfig::default();
        assert_eq!(cfg.min_interval_ms, 250);
        assert_eq!(cfg.max_events_per_minute, 60);
        assert!(cfg.source_app.is_none());
    }

    #[test]
    fn static_watch_label_does_not_become_live_capture_identity() {
        let cfg = WatcherConfig {
            source_app: Some("allowed-editor".into()),
            ..Default::default()
        };
        assert!(matches!(
            cfg.capture_request(),
            crate::service::ClipboardRpcRequest::CaptureFromBackend { source_app: None }
        ));
    }

    #[test]
    fn rate_limiter_enforces_min_interval() {
        let mut limiter = EventRateLimiter::new(250, 60);
        assert!(limiter.allow(0));
        assert!(!limiter.allow(100));
        assert!(!limiter.allow(249));
        assert!(limiter.allow(250));
    }

    #[test]
    fn rate_limiter_enforces_per_minute_cap_and_slides() {
        let mut limiter = EventRateLimiter::new(0, 3);
        assert!(limiter.allow(0));
        assert!(limiter.allow(10_000));
        assert!(limiter.allow(20_000));
        assert!(!limiter.allow(30_000));
        assert!(!limiter.allow(59_999));
        // Oldest event (t=0) leaves the 60s window at t=60_000.
        assert!(limiter.allow(60_000));
        assert!(!limiter.allow(60_001));
        assert!(limiter.allow(70_000));
    }

    #[test]
    fn rate_limiter_zero_cap_and_clock_rollback() {
        let mut zero = EventRateLimiter::new(0, 0);
        assert!(!zero.allow(0));
        assert!(!zero.allow(1_000));

        let mut limiter = EventRateLimiter::new(250, 10);
        assert!(limiter.allow(500));
        // Non-monotonic timestamp must not panic or bypass min_interval_ms.
        assert!(!limiter.allow(400));
        assert!(limiter.allow(750));
    }

    #[test]
    fn capability_note_mentions_key_platforms() {
        let note = watcher_capability_note();
        assert!(note.contains("wl-paste --watch"));
        assert!(note.contains("XFIXES"));
        assert!(note.contains("GNOME 46"));
        assert!(note.contains("zwlr_data_control_manager_v1"));
    }

    #[tokio::test]
    async fn watch_fails_cleanly_when_wl_paste_missing() {
        let (_source, cancel) = CancellationSource::new();
        let result = run_watch_command(
            Command::new("nonexistent-wl-paste-binary-for-ltk-test"),
            WatcherConfig::default(),
            cancel,
            || async {},
        )
        .await;
        assert!(matches!(result, Err(ClipboardError::BackendUnavailable(_))));
    }

    #[tokio::test]
    async fn idle_watcher_stops_on_cancellation() {
        let (source, cancel) = CancellationSource::new();
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        let task = tokio::spawn(run_watch_command(
            command,
            WatcherConfig::default(),
            cancel,
            || async {},
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!task.is_finished());
        source.cancel();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), task).await,
            Ok(Ok(Ok(())))
        ));
    }
}
