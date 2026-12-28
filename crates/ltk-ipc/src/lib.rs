//! Versioned framed IPC protocol over Unix domain sockets.
//!
//! Frame format (big-endian):
//! - 4 bytes magic (`LTKI`)
//! - 2 bytes protocol version (`u16`)
//! - 4 bytes payload length (`u32`, capped at [`MAX_FRAME_BYTES`])
//! - UTF-8 JSON payload

use ltk_core::ModuleSnapshot;
use rustix::fs::{chmod, Mode};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// Magic prefix identifying LinuxToolKit IPC frames.
pub const FRAME_MAGIC: [u8; 4] = *b"LTKI";

/// Current IPC wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum permitted IPC payload size (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Fixed frame header size in bytes (4 magic + 2 version + 4 length).
const HEADER_LEN: usize = 10;

/// Errors produced during IPC framing, validation, or transport.
#[derive(Debug, Error)]
pub enum IpcError {
    /// Underlying socket or I/O error.
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON encoding or decoding failed.
    #[error("IPC serialization error: {0}")]
    Codec(#[from] serde_json::Error),

    /// Frame magic bytes did not match `LTKI`.
    #[error("invalid IPC frame magic")]
    InvalidMagic,

    /// Peer used an unsupported IPC protocol version.
    #[error("IPC protocol version mismatch: got {got}, expected {expected}")]
    VersionMismatch {
        /// Version sent by the peer.
        got: u16,
        /// Version required by this endpoint.
        expected: u16,
    },

    /// Payload length exceeded [`MAX_FRAME_BYTES`].
    #[error("IPC frame too large: {size} bytes (max: {max})")]
    FrameTooLarge {
        /// Declared payload size.
        size: usize,
        /// Maximum allowed payload size.
        max: usize,
    },

    /// Request exceeded its timeout deadline.
    #[error("IPC request timed out after {timeout_ms}ms")]
    Timeout {
        /// Timeout in milliseconds.
        timeout_ms: u64,
    },
}

/// Convenience result alias for `ltk-ipc`.
pub type Result<T> = std::result::Result<T, IpcError>;

/// Envelope wrapping every IPC request with a correlation ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Caller-assigned correlation ID.
    pub id: u64,
    /// Protocol version duplicated inside payload for application-level checks.
    pub protocol_version: u16,
    /// Request command payload.
    pub command: Command,
}

/// Envelope wrapping every IPC response with a correlation ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    /// Matching request correlation ID.
    pub id: u64,
    /// Server protocol version.
    pub protocol_version: u16,
    /// Response result payload.
    pub response: Response,
}

/// Commands accepted by the daemon IPC server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Command {
    /// Liveness and version handshake check.
    Ping,
    /// Returns daemon status, PID, modules, and worker state.
    GetStatus,
    /// Starts a registered module by ID.
    StartModule {
        /// Target module ID.
        module_id: String,
    },
    /// Stops a registered module by ID.
    StopModule {
        /// Target module ID.
        module_id: String,
    },
    /// Spawns an isolated worker process on demand.
    SpawnWorker {
        /// Worker name.
        worker_name: String,
        /// Optional simulated crash mode (for fault-recovery verification).
        #[serde(default)]
        fail_immediately: bool,
    },
    /// Stops a supervised worker process.
    StopWorker {
        /// Worker name.
        worker_name: String,
    },
    /// Searches the live daemon-managed file index (and Tantivy full-text index).
    SearchFiles {
        /// Query text.
        query: String,
        /// Search mode (`filename`, `path`, `fuzzy`, `content`).
        mode: String,
        /// Pagination offset.
        #[serde(default)]
        offset: usize,
        /// Max results.
        #[serde(default = "default_search_limit")]
        limit: usize,
    },
    /// Triggers a full rescan of the live search index.
    TriggerRescan,
    /// Returns structured health status for the live search and full-text index.
    GetSearchHealth,
    /// Executes a clipboard RPC JSON request against `clipboard.manager`.
    ClipboardCall {
        /// Serialized `ClipboardRpcRequest` payload.
        request_json: String,
    },
    /// Returns structured health status for `clipboard.manager`.
    GetClipboardHealth,
    /// Lists matching XDG desktop applications from the daemon.
    ListApps {
        /// Optional search filter.
        #[serde(default)]
        query: String,
        /// Max results returned.
        #[serde(default = "default_search_limit")]
        limit: usize,
    },
    /// Lists registered quick-launch commands matching `query`.
    ListCommands {
        /// Optional search filter.
        #[serde(default)]
        query: String,
    },
    /// Lists saved quick-launch bookmarks matching `query`.
    ListBookmarks {
        /// Optional search filter.
        #[serde(default)]
        query: String,
    },
    /// Safely previews a regular file under authorized search roots.
    PreviewFile {
        /// Target file path.
        path: String,
    },
    /// Requests graceful daemon shutdown.
    Shutdown,
}

fn default_search_limit() -> usize {
    25
}

/// Daemon response payloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    /// Ping reply.
    Pong {
        /// Daemon process ID.
        pid: u32,
        /// Protocol version supported.
        protocol_version: u16,
    },
    /// Full daemon status snapshot.
    Status {
        /// Daemon process ID.
        pid: u32,
        /// Daemon version string.
        version: String,
        /// Active IPC protocol version.
        protocol_version: u16,
        /// Registered module snapshots.
        modules: Vec<ModuleSnapshot>,
        /// Active supervised worker summary.
        workers: Vec<WorkerSnapshot>,
    },
    /// Simple acknowledgement with optional message.
    Ok {
        /// Human-readable status note.
        message: String,
    },
    /// Structured error returned for invalid commands or runtime failures.
    Error {
        /// Stable error code.
        code: String,
        /// Redacted error description.
        message: String,
    },
    /// Raw JSON search result payload from the live index.
    SearchData {
        /// Serialized JSON result.
        json: String,
    },
    /// Raw JSON clipboard RPC response payload from `clipboard.manager`.
    ClipboardData {
        /// Serialized JSON result.
        json: String,
    },
    /// Matching XDG desktop application entries.
    AppEntries {
        /// Serialized desktop entry JSON objects.
        items: Vec<serde_json::Value>,
    },
    /// Matching registered quick-launch command entries.
    CommandEntries {
        /// Serialized command item JSON objects.
        items: Vec<serde_json::Value>,
    },
    /// Matching saved quick-launch bookmark entries.
    BookmarkEntries {
        /// Serialized bookmark item JSON objects.
        items: Vec<serde_json::Value>,
    },
    /// Safe bounded text preview for a regular file.
    FilePreview {
        /// Canonical or requested file path.
        path: String,
        /// UTF-8 (lossy) file preview content.
        content: String,
        /// Whether the file content was truncated to the preview cap.
        truncated: bool,
    },
}

/// Serializable summary of a supervised worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSnapshot {
    /// Logical worker name.
    pub name: String,
    /// Current state label (`stopped`, `running`, `circuit_open`).
    pub state: String,
    /// OS PID when running.
    pub pid: Option<u32>,
    /// Restart count within the current window.
    pub restarts: usize,
}

/// Writes a framed JSON message with explicit protocol version header.
pub async fn write_frame<W, T>(writer: &mut W, version: u16, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            size: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        size: payload.len(),
        max: MAX_FRAME_BYTES,
    })?;

    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(&FRAME_MAGIC);
    header[4..6].copy_from_slice(&version.to_be_bytes());
    header[6..10].copy_from_slice(&len_u32.to_be_bytes());

    writer.write_all(&header).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads and validates a framed JSON message, rejecting bad magic, version mismatch, or oversized payloads.
pub async fn read_frame<R, T>(reader: &mut R, expected_version: u16) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).await?;

    if header[0..4] != FRAME_MAGIC {
        return Err(IpcError::InvalidMagic);
    }

    let got_version = u16::from_be_bytes([header[4], header[5]]);
    if got_version != expected_version {
        return Err(IpcError::VersionMismatch {
            got: got_version,
            expected: expected_version,
        });
    }

    let len = u32::from_be_bytes([header[6], header[7], header[8], header[9]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            size: len,
            max: MAX_FRAME_BYTES,
        });
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let value = serde_json::from_slice(&payload)?;
    Ok(value)
}

/// Binds a Unix domain socket with owner-only (`0o600`) permissions.
pub fn bind_private_socket(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            match std::fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(IpcError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "socket parent is not a real directory: {}",
                                parent.display()
                            ),
                        )));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir_all(parent)?;
                }
                Err(err) => return Err(IpcError::Io(err)),
            }
            chmod(parent, Mode::RUSR | Mode::WUSR | Mode::XUSR).map_err(|errno| {
                IpcError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error()))
            })?;
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(IpcError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("refusing to replace non-socket path: {}", path.display()),
                )));
            }
            std::fs::remove_file(path)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(IpcError::Io(err)),
    }
    let listener = UnixListener::bind(path)?;
    chmod(path, Mode::RUSR | Mode::WUSR)
        .map_err(|errno| IpcError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error())))?;
    Ok(listener)
}

/// Sends a single request over `socket_path` with a timeout and reads its response.
pub async fn send_request(
    socket_path: &Path,
    command: Command,
    timeout_ms: u64,
) -> Result<ResponseEnvelope> {
    let dur = std::time::Duration::from_millis(timeout_ms);
    let fut = async {
        let mut stream = UnixStream::connect(socket_path).await?;
        let req = RequestEnvelope {
            id: 1,
            protocol_version: PROTOCOL_VERSION,
            command,
        };
        write_frame(&mut stream, PROTOCOL_VERSION, &req).await?;
        read_frame::<_, ResponseEnvelope>(&mut stream, PROTOCOL_VERSION).await
    };
    tokio::time::timeout(dur, fut)
        .await
        .map_err(|_| IpcError::Timeout { timeout_ms })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn round_trips_valid_frame() {
        let (mut client, mut server) = duplex(4096);
        let req = RequestEnvelope {
            id: 42,
            protocol_version: PROTOCOL_VERSION,
            command: Command::Ping,
        };
        write_frame(&mut client, PROTOCOL_VERSION, &req).await.ok();
        let decoded: std::result::Result<RequestEnvelope, IpcError> =
            read_frame(&mut server, PROTOCOL_VERSION).await;
        assert!(decoded.is_ok());
        if let Ok(env) = decoded {
            assert_eq!(env.id, 42);
            assert!(matches!(env.command, Command::Ping));
        }
    }

    #[tokio::test]
    async fn rejects_protocol_version_mismatch() {
        let (mut client, mut server) = duplex(4096);
        let req = RequestEnvelope {
            id: 1,
            protocol_version: 99,
            command: Command::Ping,
        };
        assert!(write_frame(&mut client, 99, &req).await.is_ok());
        let res: std::result::Result<RequestEnvelope, IpcError> =
            read_frame(&mut server, PROTOCOL_VERSION).await;
        assert!(matches!(
            res,
            Err(IpcError::VersionMismatch {
                got: 99,
                expected: PROTOCOL_VERSION
            })
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_magic_and_oversized_length() {
        let (mut client, mut server) = duplex(4096);
        assert!(client
            .write_all(b"NOPE\x00\x01\x00\x00\x00\x02{}")
            .await
            .is_ok());
        let res: Result<RequestEnvelope> = read_frame(&mut server, PROTOCOL_VERSION).await;
        assert!(matches!(res, Err(IpcError::InvalidMagic)));

        let (mut client2, mut server2) = duplex(4096);
        let mut hdr = [0u8; HEADER_LEN];
        hdr[0..4].copy_from_slice(&FRAME_MAGIC);
        hdr[4..6].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        hdr[6..10].copy_from_slice(&(u32::MAX).to_be_bytes());
        assert!(client2.write_all(&hdr).await.is_ok());
        let res2: Result<RequestEnvelope> = read_frame(&mut server2, PROTOCOL_VERSION).await;
        assert!(matches!(res2, Err(IpcError::FrameTooLarge { .. })));
    }

    #[tokio::test]
    async fn bind_private_socket_refuses_non_socket_and_symlink_parent() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "ltk-ipc-bind-{}",
            ltk_core::random_hex_id().unwrap_or_else(|_| "0".into())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());

        let regular = dir.join("not-a-socket");
        assert!(std::fs::write(&regular, b"keep").is_ok());
        assert!(bind_private_socket(&regular).is_err());
        assert_eq!(std::fs::read(&regular).ok().as_deref(), Some(&b"keep"[..]));

        let link_target = dir.join("real-dir");
        assert!(std::fs::create_dir_all(&link_target).is_ok());
        let link_parent = dir.join("sym-dir");
        assert!(std::os::unix::fs::symlink(&link_target, &link_parent).is_ok());
        assert!(bind_private_socket(&link_parent.join("daemon.sock")).is_err());

        let sock_dir = dir.join("run");
        let sock = sock_dir.join("daemon.sock");
        let listener = bind_private_socket(&sock);
        assert!(listener.is_ok());
        let sock_mode = std::fs::symlink_metadata(&sock)
            .map(|m| m.permissions().mode() & 0o777)
            .ok();
        assert_eq!(sock_mode, Some(0o600));
        let dir_mode = std::fs::symlink_metadata(&sock_dir)
            .map(|m| m.permissions().mode() & 0o777)
            .ok();
        assert_eq!(dir_mode, Some(0o700));
        drop(listener);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn round_trips_launcher_and_preview_commands() {
        let cases = vec![
            Command::ListApps {
                query: "term".into(),
                limit: 10,
            },
            Command::ListCommands {
                query: "git".into(),
            },
            Command::ListBookmarks {
                query: "docs".into(),
            },
            Command::PreviewFile {
                path: "/tmp/example.txt".into(),
            },
        ];
        for (i, cmd) in cases.into_iter().enumerate() {
            let (mut client, mut server) = duplex(4096);
            let req = RequestEnvelope {
                id: i as u64 + 1,
                protocol_version: PROTOCOL_VERSION,
                command: cmd,
            };
            assert!(write_frame(&mut client, PROTOCOL_VERSION, &req)
                .await
                .is_ok());
            let decoded: Result<RequestEnvelope> = read_frame(&mut server, PROTOCOL_VERSION).await;
            assert!(decoded.is_ok());
        }

        let responses = vec![
            Response::AppEntries {
                items: vec![serde_json::json!({"id": "demo.desktop"})],
            },
            Response::CommandEntries {
                items: vec![serde_json::json!({"id": "cmd-1"})],
            },
            Response::BookmarkEntries {
                items: vec![serde_json::json!({"id": "bm-1"})],
            },
            Response::FilePreview {
                path: "/tmp/example.txt".into(),
                content: "hello".into(),
                truncated: false,
            },
        ];
        for (i, resp) in responses.into_iter().enumerate() {
            let (mut client, mut server) = duplex(4096);
            let env = ResponseEnvelope {
                id: i as u64 + 1,
                protocol_version: PROTOCOL_VERSION,
                response: resp,
            };
            assert!(write_frame(&mut client, PROTOCOL_VERSION, &env)
                .await
                .is_ok());
            let decoded: Result<ResponseEnvelope> = read_frame(&mut server, PROTOCOL_VERSION).await;
            assert!(decoded.is_ok());
        }
    }
}
