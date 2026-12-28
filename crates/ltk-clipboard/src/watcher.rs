//! Event-driven passive clipboard watcher adapter and rate limiting.
//!
//! Uses Wayland `wl-paste --watch echo changed` for zero-polling change notifications
//! where the compositor supports data-control protocols, paired with a sleeping expiry
//! thread that wipes expired sensitive items from memory and disk even when idle.

use crate::error::{ClipboardError, Result};
use crate::service::{ClipboardRpcRequest, ClipboardRpcResponse, ClipboardService};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const MAX_EXPIRY_WAIT_SECS: u64 = 60;
const MAX_STDERR_BYTES: usize = 4096;
const SLIDING_WINDOW_MS: u64 = 60_000;

/// Configuration for the event-driven passive clipboard watcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatcherConfig {
    /// Minimum interval between consecutive capture triggers, in milliseconds.
    pub min_interval_ms: u64,
    /// Maximum number of capture triggers allowed per 60-second sliding window.
    pub max_events_per_minute: u32,
    /// Optional source application identifier forwarded to `CaptureFromBackend`.
    pub source_app: Option<String>,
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
     X11 `XFIXES` event-driven watching is not implemented in this adapter (no high-frequency \
     polling fallback is used by default). GNOME 46 Wayland does not expose \
     `zwlr_data_control_manager_v1`, so passive background monitoring is unavailable there \
     without bypassing compositor security; use explicit CLI/IPC record and copy commands instead."
}

/// Drop guard that ensures a spawned watcher child process is always killed and reaped.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn wait_and_reap(&mut self) -> Option<std::process::ExitStatus> {
        self.child.take()?.wait().ok()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Runs the event-driven Wayland `wl-paste --watch` clipboard watcher until `stop` is set
/// or the child exits.
///
/// While waiting for clipboard change notifications, a lightweight background timer thread
/// sleeps until the next sensitive-item expiry deadline (capped at 60s) so expired secrets
/// are wiped from memory and disk even when no RPC requests arrive.
pub fn run_wl_paste_watch(
    service: Arc<ClipboardService>,
    config: WatcherConfig,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    run_wl_paste_watch_cmd("wl-paste", service, config, stop)
}

fn run_wl_paste_watch_cmd(
    program: &str,
    service: Arc<ClipboardService>,
    config: WatcherConfig,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let mut child = Command::new(program)
        .args(["--watch", "echo", "changed"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            ClipboardError::BackendUnavailable(format!(
                "{program} --watch spawn failed: {err}. {}",
                watcher_capability_note()
            ))
        })?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let mut child_guard = ChildGuard::new(child);

    let Some(stdout_pipe) = stdout else {
        return Err(ClipboardError::BackendUnavailable(format!(
            "{program} --watch did not provide stdout pipe. {}",
            watcher_capability_note()
        )));
    };

    // Drain stderr on a dedicated thread so a chatty subprocess can never block on a full pipe,
    // retaining only the first `MAX_STDERR_BYTES` for diagnostic error reporting.
    let stderr_handle = std::thread::spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut pipe) = stderr {
            let mut buf = [0u8; 512];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let remaining = MAX_STDERR_BYTES.saturating_sub(kept.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    kept.extend_from_slice(&buf[..take]);
                }
            }
        }
        String::from_utf8_lossy(&kept).trim().to_string()
    });

    // Wakeup signal `(done, generation)` shared with the sensitive-expiry timer thread.
    let expiry_signal = Arc::new((Mutex::new((false, 0u64)), Condvar::new()));
    let expiry_signal_bg = Arc::clone(&expiry_signal);
    let expiry_service = Arc::clone(&service);
    let expiry_stop = Arc::clone(&stop);

    let expiry_handle = std::thread::spawn(move || {
        let (lock, cvar) = &*expiry_signal_bg;
        loop {
            let (done, seen_gen) = *lock.lock().unwrap_or_else(|e| e.into_inner());
            if done || expiry_stop.load(Ordering::Acquire) {
                break;
            }
            let wait_secs = match expiry_service.next_sensitive_expiry_secs() {
                Some(0) => match expiry_service.expire_sensitive_now() {
                    Ok(()) => match expiry_service.next_sensitive_expiry_secs() {
                        Some(0) | None => MAX_EXPIRY_WAIT_SECS,
                        Some(next) => next.min(MAX_EXPIRY_WAIT_SECS),
                    },
                    Err(err) => {
                        tracing::warn!(error = %err, "sensitive expiry sweep failed");
                        MAX_EXPIRY_WAIT_SECS
                    }
                },
                Some(next) => next.min(MAX_EXPIRY_WAIT_SECS),
                None => MAX_EXPIRY_WAIT_SECS,
            };

            let state_guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if state_guard.0 || expiry_stop.load(Ordering::Acquire) {
                break;
            }
            if state_guard.1 != seen_gen {
                continue;
            }
            let _ = cvar.wait_timeout(state_guard, Duration::from_secs(wait_secs));
        }
    });

    let mut limiter = EventRateLimiter::new(config.min_interval_ms, config.max_events_per_minute);
    let start = Instant::now();
    let mut reader = BufReader::new(stdout_pipe);
    let mut line = String::new();
    let mut io_err: Option<std::io::Error> = None;

    while !stop.load(Ordering::Acquire) {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break, // EOF (wl-paste exited or stop killed the stream)
            Ok(_) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                if !limiter.allow(now_ms) {
                    tracing::debug!("clipboard watch event rate-limited");
                    continue;
                }
                if service.is_capture_suppressed() {
                    tracing::debug!("clipboard watch skipped while paused or in private mode");
                    continue;
                }
                let resp = service.handle_request(ClipboardRpcRequest::CaptureFromBackend {
                    source_app: config.source_app.clone(),
                });
                match resp {
                    ClipboardRpcResponse::Recorded(outcome) => {
                        tracing::debug!(
                            item_id = outcome.item_id,
                            deduplicated = outcome.deduplicated,
                            "captured clipboard item"
                        );
                        // Wake expiry waiter so newly captured sensitive items schedule their exact TTL.
                        let (lock, cvar) = &*expiry_signal;
                        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                        state.1 = state.1.wrapping_add(1);
                        cvar.notify_all();
                    }
                    ClipboardRpcResponse::Skipped { reason } => {
                        tracing::debug!(%reason, "skipped clipboard capture");
                    }
                    ClipboardRpcResponse::Error { code, message } => {
                        tracing::warn!(%code, %message, "clipboard capture failed");
                    }
                    _ => {}
                }
            }
            Err(err) => {
                io_err = Some(err);
                break;
            }
        }
    }

    // Signal the expiry timer thread to exit immediately.
    {
        let (lock, cvar) = &*expiry_signal;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        state.0 = true;
        cvar.notify_all();
    }

    let status = if stop.load(Ordering::Acquire) || io_err.is_some() {
        drop(child_guard);
        None
    } else {
        child_guard.wait_and_reap()
    };

    let _ = expiry_handle.join();
    let stderr_text = stderr_handle.join().unwrap_or_default();

    if stop.load(Ordering::Acquire) {
        return Ok(());
    }
    if let Some(err) = io_err {
        return Err(ClipboardError::BackendUnavailable(format!(
            "{program} --watch read failed: {err}. {}",
            watcher_capability_note()
        )));
    }
    if let Some(st) = status {
        if !st.success() {
            let detail = if stderr_text.is_empty() {
                format!("{program} --watch exited with status {st}")
            } else {
                format!("{program} --watch exited with status {st}: {stderr_text}")
            };
            return Err(ClipboardError::BackendUnavailable(format!(
                "{detail}. {}",
                watcher_capability_note()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ClipboardBackendProbe, SelectedClipboardBackend};
    use crate::types::{BackendKind, ClipboardPolicy};
    use ltk_platform::SessionKind;

    #[test]
    fn default_config_values() {
        let cfg = WatcherConfig::default();
        assert_eq!(cfg.min_interval_ms, 250);
        assert_eq!(cfg.max_events_per_minute, 60);
        assert!(cfg.source_app.is_none());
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

    #[test]
    fn watch_fails_cleanly_when_wl_paste_missing() {
        let Ok(tmp) = tempfile::tempdir() else {
            panic!("failed to create tempdir");
        };
        let backend = SelectedClipboardBackend::from_probe(ClipboardBackendProbe {
            backend_kind: BackendKind::ManualOnly,
            backend_name: "manual-only".to_string(),
            session_kind: SessionKind::Unknown,
            desktop: None,
            has_wlr_data_control: false,
            has_ext_data_control: false,
            has_wl_clipboard_tools: false,
            has_xclip: false,
            has_xsel: false,
            has_portal_clipboard: false,
            can_monitor: false,
            can_direct_io: false,
            warning: None,
        });
        let policy = ClipboardPolicy {
            encrypted_at_rest: false,
            ..ClipboardPolicy::default()
        };
        let Ok(svc) = ClipboardService::open_with_backend(tmp.path(), policy, backend) else {
            panic!("failed to open ClipboardService");
        };
        let stop = Arc::new(AtomicBool::new(false));
        let res = run_wl_paste_watch_cmd(
            "nonexistent-wl-paste-binary-for-ltk-test",
            Arc::new(svc),
            WatcherConfig::default(),
            stop,
        );
        assert!(matches!(res, Err(ClipboardError::BackendUnavailable(_))));
    }
}
