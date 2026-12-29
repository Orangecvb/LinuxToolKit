//! Desktop-capability-aware Linux clipboard backend selection and Wayland global probing.

use crate::error::{ClipboardError, Result};
use crate::types::BackendKind;
use ltk_platform::{probe_linux_capabilities, CapabilityState, ClipboardBackend, SessionKind};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SUBPROCESS_OUTPUT: u64 = 4 * 1024 * 1024;
const MAX_MIME_LIST_OUTPUT: u64 = 64 * 1024;
use wayland_client::protocol::wl_registry;
use wayland_client::{Connection, Dispatch, QueueHandle};

/// Live probe result describing Wayland/X11/Portal clipboard capabilities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardBackendProbe {
    /// Selected backend classification.
    pub backend_kind: BackendKind,
    /// Human-readable backend identifier.
    pub backend_name: String,
    /// Detected session type (`wayland`, `x11`, `unknown`).
    pub session_kind: SessionKind,
    /// Desktop environment string (`XDG_CURRENT_DESKTOP`).
    pub desktop: Option<String>,
    /// Whether `zwlr_data_control_manager_v1` is advertised by the Wayland compositor.
    pub has_wlr_data_control: bool,
    /// Whether `ext_data_control_manager_v1` is advertised by the Wayland compositor.
    pub has_ext_data_control: bool,
    /// Whether `wl-paste` and `wl-copy` helper tools are installed in `PATH`.
    pub has_wl_clipboard_tools: bool,
    /// Whether `xclip` is installed in `PATH`.
    pub has_xclip: bool,
    /// Whether `xsel` is installed in `PATH`.
    pub has_xsel: bool,
    /// Whether `org.freedesktop.portal.Clipboard` is available on the session bus.
    pub has_portal_clipboard: bool,
    /// Whether passive background clipboard monitoring is supported without bypassing permissions.
    pub can_monitor: bool,
    /// Whether direct daemon-side clipboard read/write is available right now.
    pub can_direct_io: bool,
    /// Explicit actionable warning when passive monitoring is unsupported or degraded.
    pub warning: Option<String>,
}

struct RegistryProbeState {
    has_wlr_data_control: bool,
    has_ext_data_control: bool,
    probe_ok: bool,
}

impl Dispatch<wl_registry::WlRegistry, ()> for RegistryProbeState {
    fn event(
        state: &mut Self,
        _proxy: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global { interface, .. } = event {
            if interface == "zwlr_data_control_manager_v1" {
                state.has_wlr_data_control = true;
            } else if interface == "ext_data_control_manager_v1" {
                state.has_ext_data_control = true;
            }
        }
    }
}

/// Probes the live Wayland registry (if `WAYLAND_DISPLAY` is set) for data-control globals.
fn probe_wayland_data_control() -> (bool, bool, bool) {
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return (false, false, false);
    }
    let Ok(conn) = Connection::connect_to_env() else {
        return (false, false, false);
    };
    let display = conn.display();
    let mut event_queue = conn.new_event_queue();
    let qh = event_queue.handle();
    let _registry = display.get_registry(&qh, ());
    let mut state = RegistryProbeState {
        has_wlr_data_control: false,
        has_ext_data_control: false,
        probe_ok: true,
    };
    if event_queue.roundtrip(&mut state).is_err() {
        return (false, false, false);
    }
    (
        state.has_wlr_data_control,
        state.has_ext_data_control,
        state.probe_ok,
    )
}

fn command_in_path(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(name);
        std::fs::metadata(&candidate)
            .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    })
}

fn run_with_timeout(prog: &str, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<Vec<u8>> {
    run_with_timeout_limit(prog, args, stdin_bytes, MAX_SUBPROCESS_OUTPUT)
}

fn run_with_timeout_limit(
    prog: &str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    max_output: u64,
) -> Result<Vec<u8>> {
    let mut child = Command::new(prog)
        .process_group(0)
        .args(args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        // Some selection owners (notably xclip) keep a background process alive
        // after consuming stdin and returning a successful exit status. Those
        // descendants can retain stdout/stderr, so collecting write-side output
        // would hang waiting for EOF even after the input and parent exit.
        // Write commands never consume output; keep read-side diagnostics intact.
        .stdout(if stdin_bytes.is_some() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stderr(if stdin_bytes.is_some() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .spawn()
        .map_err(|e| ClipboardError::BackendUnavailable(format!("{prog} spawn failed: {e}")))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdin_pipe = child.stdin.take();

    let (stdout_buf, stderr_buf, status) = std::thread::scope(|s| {
        let cap = max_output.saturating_add(1);
        let out_h = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(p) = stdout_pipe {
                let _ = p.take(cap).read_to_end(&mut buf);
            }
            buf
        });
        let err_h = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(p) = stderr_pipe {
                let _ = p.take(64 * 1024).read_to_end(&mut buf);
            }
            buf
        });
        let input_h = s.spawn(move || {
            if let (Some(mut w), Some(bytes)) = (stdin_pipe, stdin_bytes) {
                w.write_all(bytes)
            } else {
                Ok(())
            }
        });

        let deadline = Instant::now() + SUBPROCESS_TIMEOUT;
        let wait_res = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Ok(st),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Ok(None) => {
                    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                        let _ =
                            rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(ClipboardError::BackendUnavailable(format!(
                        "{prog} timed out after {}s",
                        SUBPROCESS_TIMEOUT.as_secs()
                    )));
                }
                Err(e) => {
                    break Err(ClipboardError::BackendUnavailable(format!(
                        "{prog} wait failed: {e}"
                    )));
                }
            }
        };

        // Always reap on a wait error, so a blocked input writer cannot keep the transaction alive.
        if wait_res.is_err() {
            if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        let write_res = input_h
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("clipboard writer panicked")));
        let wait_res = wait_res.and_then(|status| {
            write_res.map(|_| status).map_err(|_| {
                ClipboardError::BackendUnavailable("clipboard input write failed".into())
            })
        });
        let out_b = out_h.join().unwrap_or_default();
        let err_b = err_h.join().unwrap_or_default();
        (out_b, err_b, wait_res)
    });

    let exit = status?;
    if !exit.success() {
        let err_txt = String::from_utf8_lossy(&stderr_buf).trim().to_string();
        return Err(ClipboardError::BackendUnavailable(if err_txt.is_empty() {
            format!("{prog} exited with status {exit}")
        } else {
            format!("{prog} failed: {err_txt}")
        }));
    }
    if stdout_buf.len() as u64 > max_output {
        return Err(ClipboardError::InvalidInput(format!(
            "{prog} output exceeded {max_output} byte safety limit"
        )));
    }
    Ok(stdout_buf)
}

/// Probes the live Linux desktop environment and selects the safest honest clipboard backend.
pub fn probe_clipboard_backend() -> ClipboardBackendProbe {
    let caps = probe_linux_capabilities();
    let (has_wlr, has_ext, _wl_ok) = if caps.session_kind == SessionKind::Wayland {
        probe_wayland_data_control()
    } else {
        (false, false, false)
    };
    let has_wl_tools = command_in_path("wl-paste") && command_in_path("wl-copy");
    let has_xclip = command_in_path("xclip");
    let has_xsel = command_in_path("xsel");
    let has_portal_clipboard = matches!(caps.portal_clipboard, CapabilityState::Available);

    let (backend_kind, backend_name, can_monitor, can_direct_io, warning) = match caps.session_kind
    {
        SessionKind::Wayland => {
            if (has_wlr || has_ext) && has_wl_tools {
                (
                    BackendKind::WlrDataControl,
                    "wayland-data-control (wl-clipboard)".to_string(),
                    true,
                    true,
                    None,
                )
            } else if has_wlr || has_ext {
                (
                    BackendKind::ManualOnly,
                    "wayland-data-control-missing-tools".to_string(),
                    false,
                    false,
                    Some(
                        "Compositor exposes Wayland data-control, but wl-paste/wl-copy are not installed. \
                         Passive monitoring is disabled; install wl-clipboard or record items explicitly via CLI/IPC."
                            .to_string(),
                    ),
                )
            } else if has_portal_clipboard {
                let desktop = caps.desktop.as_deref().unwrap_or("Wayland compositor");
                (
                    BackendKind::PortalSessionRequired,
                    "xdg-portal-clipboard-session".to_string(),
                    false,
                    false,
                    Some(format!(
                        "{desktop} does not expose zwlr_data_control_manager_v1 or ext_data_control_manager_v1. \
                         Passive background clipboard monitoring is unavailable without bypassing compositor security. \
                         org.freedesktop.portal.Clipboard requires an active user-consented RemoteDesktop/InputCapture session. \
                         Use explicit record/copy CLI/IPC or focused-window paste."
                    )),
                )
            } else {
                (
                    BackendKind::ManualOnly,
                    "manual-only".to_string(),
                    false,
                    false,
                    Some(
                        "No Wayland data-control protocol or Clipboard portal is available. \
                         Passive monitoring is disabled; use explicit CLI/IPC record and query commands."
                            .to_string(),
                    ),
                )
            }
        }
        SessionKind::X11 => {
            if has_xclip {
                (
                    BackendKind::X11Selection,
                    "x11-xclip".to_string(),
                    true,
                    true,
                    None,
                )
            } else if has_xsel {
                (
                    BackendKind::X11Selection,
                    "x11-xsel".to_string(),
                    false,
                    true,
                    Some("Passive X11 monitoring requires xclip to verify clipboard targets before reading.".to_string()),
                )
            } else {
                (
                    BackendKind::ManualOnly,
                    "x11-missing-tools".to_string(),
                    false,
                    false,
                    Some(
                        "X11 session detected, but neither xclip nor xsel is installed. \
                         Install xclip/xsel for live selection access, or use explicit CLI/IPC recording."
                            .to_string(),
                    ),
                )
            }
        }
        SessionKind::Unknown => (
            BackendKind::ManualOnly,
            "manual-only".to_string(),
            false,
            false,
            Some(
                "No graphical Wayland/X11 session detected. Passive clipboard monitoring is unavailable; \
                 explicit CLI/IPC history and snippet operations remain active."
                    .to_string(),
            ),
        ),
    };

    ClipboardBackendProbe {
        backend_kind,
        backend_name,
        session_kind: caps.session_kind,
        desktop: caps.desktop,
        has_wlr_data_control: has_wlr,
        has_ext_data_control: has_ext,
        has_wl_clipboard_tools: has_wl_tools,
        has_xclip,
        has_xsel,
        has_portal_clipboard,
        can_monitor,
        can_direct_io,
        warning,
    }
}

/// Returns the first MIME type signaling a password manager or secret payload.
pub fn detect_password_hint_mime(types: &[String]) -> Option<String> {
    types.iter().find_map(|mime| {
        let trimmed = mime.trim();
        if crate::privacy::PrivacyGuard::is_password_mime_hint(trimmed) {
            Some(trimmed.to_string())
        } else {
            None
        }
    })
}

/// Active Linux clipboard backend selected from live desktop capability probing.
#[derive(Debug, Clone)]
pub struct SelectedClipboardBackend {
    probe: ClipboardBackendProbe,
}

impl SelectedClipboardBackend {
    /// Creates a backend by probing the live session.
    pub fn auto_detect() -> Self {
        Self {
            probe: probe_clipboard_backend(),
        }
    }

    /// Creates a backend from an explicit probe snapshot (useful for deterministic unit tests).
    pub fn from_probe(probe: ClipboardBackendProbe) -> Self {
        Self { probe }
    }

    /// Returns the probe snapshot describing active capabilities and warnings.
    pub fn probe(&self) -> &ClipboardBackendProbe {
        &self.probe
    }

    /// Returns the backend classification.
    pub fn kind(&self) -> BackendKind {
        self.probe.backend_kind
    }

    /// Returns the explicit capability warning, if passive monitoring is unavailable.
    pub fn warning(&self) -> Option<&str> {
        self.probe.warning.as_deref()
    }

    /// Reads current UTF-8 text from the desktop clipboard if the active backend permits it.
    pub fn read_text(&self) -> Result<String> {
        match self.probe.backend_kind {
            BackendKind::WlrDataControl => {
                let bytes = run_with_timeout(
                    "wl-paste",
                    &["--no-newline", "--type", "text/plain;charset=utf-8"],
                    None,
                )?;
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            }
            BackendKind::X11Selection => {
                let (prog, args): (&str, &[&str]) = if self.probe.has_xclip {
                    ("xclip", &["-selection", "clipboard", "-o"])
                } else {
                    ("xsel", &["--clipboard", "--output"])
                };
                let bytes = run_with_timeout(prog, args, None)?;
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            }
            BackendKind::PortalSessionRequired | BackendKind::ManualOnly => {
                Err(ClipboardError::BackendUnavailable(
                    self.probe
                        .warning
                        .clone()
                        .unwrap_or_else(|| "clipboard backend cannot read passively".to_string()),
                ))
            }
        }
    }

    /// Lists MIME types / targets currently offered by the desktop clipboard (bounded to 64 KiB).
    pub fn list_mime_types(&self) -> Result<Vec<String>> {
        let bytes = match self.probe.backend_kind {
            BackendKind::WlrDataControl => {
                run_with_timeout_limit("wl-paste", &["--list-types"], None, MAX_MIME_LIST_OUTPUT)?
            }
            BackendKind::X11Selection if self.probe.has_xclip => run_with_timeout_limit(
                "xclip",
                &["-o", "-selection", "clipboard", "-t", "TARGETS"],
                None,
                MAX_MIME_LIST_OUTPUT,
            )?,
            BackendKind::X11Selection => {
                return Err(ClipboardError::BackendUnavailable(
                    "xsel does not support listing clipboard TARGETS".to_string(),
                ));
            }
            BackendKind::PortalSessionRequired | BackendKind::ManualOnly => {
                return Err(ClipboardError::BackendUnavailable(
                    self.probe
                        .warning
                        .clone()
                        .unwrap_or_else(|| "clipboard backend cannot list MIME types".to_string()),
                ));
            }
        };
        Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// Reads a previously advertised MIME target within the caller's clipboard size limit.
    pub(crate) fn read_mime(&self, target: &str, limit: usize) -> Result<Vec<u8>> {
        match self.probe.backend_kind {
            BackendKind::WlrDataControl => run_with_timeout_limit(
                "wl-paste",
                &["--no-newline", "--type", target],
                None,
                limit as u64,
            ),
            BackendKind::X11Selection if self.probe.has_xclip => run_with_timeout_limit(
                "xclip",
                &["-o", "-selection", "clipboard", "-t", target],
                None,
                limit as u64,
            ),
            _ => Err(ClipboardError::BackendUnavailable(
                "clipboard backend does not support reading a MIME target".into(),
            )),
        }
    }

    /// Writes UTF-8 text to the desktop clipboard if the active backend permits direct writes.
    pub fn write_text(&self, text: &str) -> Result<()> {
        let (prog, args): (&str, &[&str]) = match self.probe.backend_kind {
            BackendKind::WlrDataControl => ("wl-copy", &["--type", "text/plain;charset=utf-8"]),
            BackendKind::X11Selection if self.probe.has_xclip => {
                ("xclip", &["-selection", "clipboard", "-i"])
            }
            BackendKind::X11Selection => ("xsel", &["--clipboard", "--input"]),
            BackendKind::PortalSessionRequired | BackendKind::ManualOnly => {
                return Err(ClipboardError::BackendUnavailable(
                    self.probe
                        .warning
                        .clone()
                        .unwrap_or_else(|| "clipboard backend cannot write directly".to_string()),
                ));
            }
        };

        let _ = run_with_timeout(prog, args, Some(text.as_bytes()))?;
        Ok(())
    }

    /// Writes an already validated, bounded PNG through the supported MIME backend.
    pub fn write_png(&self, bytes: &[u8]) -> Result<()> {
        let (prog, args): (&str, &[&str]) = match self.probe.backend_kind {
            BackendKind::WlrDataControl if self.probe.has_wl_clipboard_tools => {
                ("wl-copy", &["--type", "image/png"])
            }
            BackendKind::X11Selection if self.probe.has_xclip => (
                "xclip",
                &["-selection", "clipboard", "-t", "image/png", "-i"],
            ),
            _ => {
                return Err(ClipboardError::BackendUnavailable(
                    "current session does not provide a safe PNG clipboard writer".into(),
                ))
            }
        };
        let _ = run_with_timeout(prog, args, Some(bytes))?;
        Ok(())
    }

    /// Writes a validated `text/uri-list` payload (`file://` URIs only, no CR/LF/NUL injection).
    pub fn write_uri_list(&self, uris: &[String]) -> Result<()> {
        if uris.is_empty() {
            return Err(ClipboardError::InvalidInput(
                "URI list cannot be empty".to_string(),
            ));
        }
        let mut validated = Vec::with_capacity(uris.len());
        for uri in uris {
            if uri.contains('\r') || uri.contains('\n') || uri.contains('\0') {
                return Err(ClipboardError::InvalidInput(
                    "URI contains forbidden CR/LF/NUL characters".to_string(),
                ));
            }
            let trimmed = uri.trim();
            if !trimmed.starts_with("file://") {
                return Err(ClipboardError::InvalidInput(format!(
                    "only file:// URIs are allowed in text/uri-list: '{trimmed}'"
                )));
            }
            validated.push(trimmed);
        }

        let (prog, args): (&str, &[&str]) = match self.probe.backend_kind {
            BackendKind::WlrDataControl => ("wl-copy", &["--type", "text/uri-list"]),
            BackendKind::X11Selection if self.probe.has_xclip => (
                "xclip",
                &["-selection", "clipboard", "-t", "text/uri-list", "-i"],
            ),
            BackendKind::X11Selection => {
                return Err(ClipboardError::BackendUnavailable(
                    "xsel does not support writing text/uri-list MIME type".to_string(),
                ));
            }
            BackendKind::PortalSessionRequired | BackendKind::ManualOnly => {
                return Err(ClipboardError::BackendUnavailable(
                    self.probe
                        .warning
                        .clone()
                        .unwrap_or_else(|| "clipboard backend cannot write directly".to_string()),
                ));
            }
        };

        let mut body = validated.join("\r\n");
        body.push_str("\r\n");
        let _ = run_with_timeout(prog, args, Some(body.as_bytes()))?;
        Ok(())
    }
}

impl ClipboardBackend for SelectedClipboardBackend {
    fn name(&self) -> &'static str {
        match self.probe.backend_kind {
            BackendKind::WlrDataControl => "wayland-data-control",
            BackendKind::X11Selection => "x11-selection",
            BackendKind::PortalSessionRequired => "xdg-portal-clipboard-session",
            BackendKind::ManualOnly => "manual-only",
        }
    }

    fn can_monitor(&self) -> bool {
        self.probe.can_monitor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manual_backend() -> SelectedClipboardBackend {
        SelectedClipboardBackend::from_probe(ClipboardBackendProbe {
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
        })
    }

    #[test]
    fn write_helper_returns_before_background_owner_releases_output() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!(
            "ltk-clipboard-owner-{}",
            ltk_core::random_hex_id().unwrap_or_else(|err| panic!("{err}"))
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .unwrap_or_else(|err| panic!("{err}"));
        let finished = dir.join("finished");
        let name = finished
            .to_str()
            .unwrap_or_else(|| panic!("invalid fixture path"));

        // Simulate a helper that consumes all input, exits, but leaves its
        // bounded-lived background selection owner with inherited stdio.
        // The marker is written just before that background shell exits.
        let start = Instant::now();
        let result = run_with_timeout_limit(
            "/bin/sh",
            &[
                "-c",
                r#"cat >/dev/null || exit 1; (sleep 4; printf done > "$1") & exit 0"#,
                "owner-fixture",
                name,
            ],
            Some(b"synthetic selection"),
            1024,
        );
        let returned_before_owner = !finished.exists();
        // Never intentionally leave a long-lived test owner. The child has a
        // fixed lifetime and is given time to finish before cleanup/assertions.
        let deadline = start + Duration::from_secs(12);
        let owner_finished = loop {
            if std::fs::read_to_string(&finished).is_ok_and(|v| v == "done") {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let _ = std::fs::remove_dir_all(&dir);
        assert!(owner_finished, "bounded background fixture did not finish");
        assert!(
            returned_before_owner,
            "write helper waited for inherited output EOF"
        );
        assert!(matches!(result, Ok(bytes) if bytes.is_empty()));
    }

    #[test]
    fn write_helper_rejects_nonzero_and_incomplete_input() {
        let nonzero = run_with_timeout_limit(
            "/bin/sh",
            &["-c", "cat >/dev/null; exit 7"],
            Some(b"synthetic selection"),
            1024,
        );
        assert!(
            matches!(nonzero, Err(ClipboardError::BackendUnavailable(message)) if message.contains("status") && message.contains('7'))
        );

        // A helper exiting without reading cannot accept this payload into its
        // finite stdin pipe. Even exit status 0 must not report success.
        let input = vec![b'x'; 2 * 1024 * 1024];
        let incomplete = run_with_timeout_limit("/bin/sh", &["-c", "exit 0"], Some(&input), 1024);
        assert!(
            matches!(incomplete, Err(ClipboardError::BackendUnavailable(message)) if message.contains("input write failed"))
        );

        // Reading still collects real output and rejects oversized output.
        assert!(
            matches!(run_with_timeout_limit("/bin/sh", &["-c", "printf read"], None, 4), Ok(bytes) if bytes == b"read")
        );
        assert!(matches!(
            run_with_timeout_limit("/bin/sh", &["-c", "printf read"], None, 3),
            Err(ClipboardError::InvalidInput(_))
        ));
    }

    #[test]
    fn detects_password_manager_mime_hints() {
        let normal = vec!["text/plain".to_string(), "UTF8_STRING".to_string()];
        assert_eq!(detect_password_hint_mime(&normal), None);

        let kde = vec![
            "text/plain".to_string(),
            "X-KDE-PasswordManagerHint".to_string(),
        ];
        assert_eq!(
            detect_password_hint_mime(&kde).as_deref(),
            Some("X-KDE-PasswordManagerHint")
        );

        let gnome = vec!["org.gnome.keyring.item".to_string()];
        assert_eq!(
            detect_password_hint_mime(&gnome).as_deref(),
            Some("org.gnome.keyring.item")
        );

        let app_pw = vec!["application/x-password".to_string()];
        assert_eq!(
            detect_password_hint_mime(&app_pw).as_deref(),
            Some("application/x-password")
        );
    }

    #[test]
    fn write_uri_list_validates_scheme_and_control_chars() {
        let backend = manual_backend();
        assert!(matches!(
            backend.write_uri_list(&[]),
            Err(ClipboardError::InvalidInput(_))
        ));
        assert!(matches!(
            backend.write_uri_list(&["file:///tmp/a\nfile:///tmp/b".to_string()]),
            Err(ClipboardError::InvalidInput(_))
        ));
        assert!(matches!(
            backend.write_uri_list(&["file:///tmp/a\r".to_string()]),
            Err(ClipboardError::InvalidInput(_))
        ));
        assert!(matches!(
            backend.write_uri_list(&["file:///tmp/a\0".to_string()]),
            Err(ClipboardError::InvalidInput(_))
        ));
        assert!(matches!(
            backend.write_uri_list(&["https://example.invalid/file".to_string()]),
            Err(ClipboardError::InvalidInput(_))
        ));
        assert!(matches!(
            backend.write_uri_list(&["file:///tmp/safe.txt".to_string()]),
            Err(ClipboardError::BackendUnavailable(_))
        ));
    }
}
