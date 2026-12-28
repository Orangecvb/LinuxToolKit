//! Bounded streaming MTA WSS + HTTPS transport (client receiver & single-session sender server).
//!
//! Independently implemented in pure Rust (`GPL-3.0-only`, `#![forbid(unsafe_code)]`) over
//! `tokio-openssl` + `tokio-tungstenite` + streaming `zip`, matching the public MTA v1 wire
//! flow documented in MIT CatShare (`P2pReceiverService.kt` / `P2pSenderService.kt`):
//! - Single TLS port serving both `wss://<ip>:<port>/websocket` and `https://<ip>:<port>/download?taskId=...`
//! - Text WebSocket control frames (`<type>:<id>:<name>[?<json>]`) via [`crate::protocol::WireFrame`]
//! - Zero whole-archive / whole-file RAM buffering (64 KiB bounded pipes + streaming ZIP + atomic `0o600` publish)
//! - Explicit per-session TLS verification policy (no global certificate bypass).

use crate::crypto::{
    generate_ephemeral_tls_identity, x509_fingerprint_sha256, EphemeralTlsIdentity,
};
use crate::error::{NearbyError, Result};
use crate::protocol::{WireFrame, MAX_CONTROL_FRAME_BYTES, MAX_FILES_PER_REQUEST};
use crate::transfer::{
    receive_unknown_size_stream_atomic, validate_archive_expansion, validate_safe_filename,
    ReceivedFileReceipt, STREAM_CHUNK_BYTES,
};
use futures_util::{SinkExt, StreamExt};
use ltk_core::module::CancellationToken;
use openssl::ssl::{Ssl, SslAcceptor, SslConnector, SslMethod, SslVerifyMode, SslVersion};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc as std_mpsc, Arc};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tokio_openssl::SslStream;
use tokio_tungstenite::tungstenite::Message;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const PIPE_BOUNDED_CHUNKS: usize = 8;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
const RECEIVER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TRANSFER_ACTIVITY_INTERVAL_BYTES: usize = 1024 * 1024;
const MIN_FREE_DISK_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 8;

/// Explicit per-session TLS verification policy (`C004 P8-T02-R08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsPeerPolicy {
    /// Strict SHA-256 certificate fingerprint pinning (64 lowercase hex chars).
    VerifyPinnedFingerprint(String),
    /// Session-isolated compatibility mode for native MTA phones (vivo/OPPO/Xiaomi) whose
    /// ephemeral Wi-Fi Direct GO serves a freshly generated self-signed TLS certificate.
    ///
    /// Refused unless `approved_for_session == true` for the current local P2P session; never
    /// modifies global trust stores and never caches the peer as trusted.
    SessionIsolatedSelfSigned {
        /// Must be explicitly `true` for the current session.
        approved_for_session: bool,
    },
}

/// Incoming transfer offer parsed from the peer's `action:<id>:sendRequest` WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingTransferOffer {
    /// Sender task ID used for `/download?taskId=...` and `status` acks.
    pub task_id: String,
    /// Human-readable sender name.
    pub sender_name: String,
    /// Primary filename or batch label declared by sender.
    pub file_name: String,
    /// Total declared payload size in bytes.
    pub total_bytes: u64,
    /// Number of files declared by sender.
    pub file_count: u32,
    /// Peer TLS certificate SHA-256 fingerprint observed on this session.
    pub peer_cert_fingerprint: String,
}

/// Completed receive session summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveSessionOutcome {
    /// Accepted transfer offer metadata.
    pub offer: IncomingTransferOffer,
    /// Published file receipts (each with verified `0o600` non-overwrite path & SHA-256).
    pub files: Vec<ReceivedFileReceipt>,
}

/// Parameters controlling an MTA receive transfer over an already-active P2P IP link.
#[derive(Debug, Clone)]
pub struct ReceiveOptions {
    /// Phone Group Owner IPv4 address (e.g. `192.168.49.1`).
    pub peer_ip: Ipv4Addr,
    /// Phone WSS/HTTPS server port from `CHAR_P2P`.
    pub port: u16,
    /// Destination directory on disk (must be an existing real directory, never a symlink).
    pub dest_dir: PathBuf,
    /// Maximum cumulative received bytes allowed for this transfer.
    pub max_total_bytes: u64,
    /// Explicit per-session TLS verification policy.
    pub tls_policy: TlsPeerPolicy,
}

async fn connect_tls_stream(
    addr: SocketAddr,
    policy: &TlsPeerPolicy,
) -> Result<(SslStream<TcpStream>, String)> {
    match policy {
        TlsPeerPolicy::SessionIsolatedSelfSigned {
            approved_for_session: false,
        } => {
            return Err(NearbyError::Security(
                "refusing unapproved self-signed TLS peer (explicit session consent required)"
                    .into(),
            ));
        }
        TlsPeerPolicy::VerifyPinnedFingerprint(fp)
            if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            return Err(NearbyError::Security(
                "invalid pinned TLS certificate SHA-256 fingerprint".into(),
            ));
        }
        _ => {}
    }

    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| NearbyError::Timeout(format!("TCP connect to {addr} timed out")))?
        .map_err(|err| NearbyError::Io(format!("TCP connect to {addr} failed: {err}")))?;
    let _ = tcp.set_nodelay(true);

    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|err| NearbyError::Security(format!("OpenSSL client init failed: {err}")))?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|err| NearbyError::Security(format!("OpenSSL min TLS version failed: {err}")))?;
    // Peer certificate is inspected & enforced immediately after handshake against `policy`.
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();
    let cfg = connector
        .configure()
        .map_err(|err| NearbyError::Security(format!("SSL configure failed: {err}")))?
        .verify_hostname(false);
    let ssl = cfg
        .into_ssl("mta-local-peer")
        .map_err(|err| NearbyError::Security(format!("SSL object init failed: {err}")))?;

    let mut stream = SslStream::new(ssl, tcp)
        .map_err(|err| NearbyError::Security(format!("SslStream wrap failed: {err}")))?;
    tokio::time::timeout(CONNECT_TIMEOUT, Pin::new(&mut stream).connect())
        .await
        .map_err(|_| NearbyError::Timeout("TLS handshake timed out".into()))?
        .map_err(|err| NearbyError::Security(format!("TLS handshake failed: {err}")))?;

    let peer_cert = stream.ssl().peer_certificate().ok_or_else(|| {
        NearbyError::Security("peer presented no TLS certificate during handshake".into())
    })?;
    let fingerprint = x509_fingerprint_sha256(&peer_cert)?;

    if let TlsPeerPolicy::VerifyPinnedFingerprint(expected) = policy {
        if !expected.eq_ignore_ascii_case(&fingerprint) {
            return Err(NearbyError::Security(
                "peer TLS certificate fingerprint mismatch".into(),
            ));
        }
    }

    Ok((stream, fingerprint))
}

fn validate_task_id_token(task_id: &str) -> Result<()> {
    if task_id.is_empty()
        || task_id.len() > 128
        || !task_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(NearbyError::Protocol(
            "invalid or unsafe taskId token in MTA frame".into(),
        ));
    }
    Ok(())
}

/// Validates a ZIP archive entry name: rejects traversal (`..`), absolute paths, NUL/control chars,
/// and returns a validated single-segment basename for flat download storage.
pub fn sanitize_zip_entry_name(raw_entry: &str) -> Result<String> {
    if raw_entry.is_empty()
        || raw_entry.contains('\0')
        || raw_entry.contains('\\')
        || raw_entry.starts_with('/')
    {
        return Err(NearbyError::FileSafety(
            "ZIP entry contains disallowed path prefix or separator".into(),
        ));
    }
    let path = Path::new(raw_entry);
    let mut last_normal: Option<String> = None;
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    NearbyError::FileSafety("ZIP entry is not valid UTF-8".into())
                })?;
                last_normal = Some(s.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(NearbyError::FileSafety(
                    "ZIP entry attempted directory traversal".into(),
                ));
            }
        }
    }
    let candidate = last_normal
        .ok_or_else(|| NearbyError::FileSafety("ZIP entry has no filename component".into()))?;
    validate_safe_filename(&candidate)
}

fn make_status_frame(id: u32, task_id: &str, status_type: i32, reason: &str) -> Result<String> {
    let wf = WireFrame {
        kind: "action".into(),
        id,
        name: "status".into(),
        payload: Some(serde_json::json!({
            "taskId": task_id,
            "id": task_id,
            "type": status_type,
            "reason": reason,
        })),
    };
    wf.encode_text()
}

/// Connects to an MTA sender over WSS/HTTPS, negotiates version, asks `on_confirm` for explicit
/// user approval, streams the ZIP download into `opts.dest_dir` with full safety guards, and sends
/// the completion status frame.
pub async fn receive_from_p2p_sender<F>(
    opts: &ReceiveOptions,
    cancel: &CancellationToken,
    mut on_confirm: F,
) -> Result<ReceiveSessionOutcome>
where
    F: FnMut(&IncomingTransferOffer) -> bool,
{
    receive_from_p2p_sender_with_confirmation(opts, cancel, |offer| {
        std::future::ready(on_confirm(offer))
    })
    .await
}

/// Asynchronous confirmation variant for interactive clients.
pub async fn receive_from_p2p_sender_with_confirmation<F, Decision>(
    opts: &ReceiveOptions,
    cancel: &CancellationToken,
    on_confirm: F,
) -> Result<ReceiveSessionOutcome>
where
    F: FnOnce(&IncomingTransferOffer) -> Decision,
    Decision: std::future::Future<Output = bool>,
{
    receive_from_p2p_sender_with_progress(opts, cancel, on_confirm, |_| {}).await
}

/// Reports each chunk of uncompressed file data written to disk. Completion still requires
/// a successful outcome after archive validation and the final status exchange.
pub async fn receive_from_p2p_sender_with_progress<F, Decision>(
    opts: &ReceiveOptions,
    cancel: &CancellationToken,
    on_confirm: F,
    on_chunk: impl FnMut(u64) + Send + 'static,
) -> Result<ReceiveSessionOutcome>
where
    F: FnOnce(&IncomingTransferOffer) -> Decision,
    Decision: std::future::Future<Output = bool>,
{
    let addr = SocketAddr::new(IpAddr::V4(opts.peer_ip), opts.port);
    let (mut ws, offer, peer_fp) = until_cancelled(cancel, negotiate_offer(opts, addr)).await?;
    let decision = until_cancelled(cancel, async { Ok(on_confirm(&offer).await) }).await;
    if !matches!(decision, Ok(true)) {
        let refuse = make_status_frame(99, &offer.task_id, 3, "user refuse")?;
        let _ = tokio::time::timeout(Duration::from_millis(800), async {
            let _ = ws.send(Message::Text(refuse.into())).await;
            let _ = ws.close(None).await;
        })
        .await;
        return Err(NearbyError::Cancelled);
    }

    // Bind the HTTPS download connection strictly to the exact peer TLS certificate observed on WSS!
    let pinned_download_policy = TlsPeerPolicy::VerifyPinnedFingerprint(peer_fp);
    let download_res = download_and_extract_zip(
        addr,
        &offer.task_id,
        opts,
        offer.total_bytes,
        &pinned_download_policy,
        cancel,
        on_chunk,
    )
    .await;

    let (status, reason, result) = match download_res {
        Ok(files) if !files.is_empty() => (1, "ok", Ok(files)),
        Ok(_) => (
            3,
            "empty archive",
            Err(NearbyError::Protocol(
                "sender archive contained no files".into(),
            )),
        ),
        Err(err) => {
            let reason = if matches!(err, NearbyError::Cancelled) {
                "user refuse"
            } else {
                "receive failed"
            };
            (3, reason, Err(err))
        }
    };
    let frame = make_status_frame(99, &offer.task_id, status, reason)?;
    let _ = tokio::time::timeout(Duration::from_millis(800), async {
        let _ = ws.send(Message::Text(frame.into())).await;
        if status == 1 {
            let _ = ws.next().await;
        }
        let _ = ws.close(None).await;
    })
    .await;
    result.map(|files| ReceiveSessionOutcome { offer, files })
}

async fn until_cancelled<T>(
    cancel: &CancellationToken,
    operation: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let mut cancel = cancel.clone();
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(NearbyError::Cancelled),
        result = operation => result,
    }
}

async fn negotiate_offer(
    opts: &ReceiveOptions,
    addr: SocketAddr,
) -> Result<(
    tokio_tungstenite::WebSocketStream<SslStream<TcpStream>>,
    IncomingTransferOffer,
    String,
)> {
    let (tls_ws, peer_fp) = connect_tls_stream(addr, &opts.tls_policy).await?;

    let ws_url = format!("wss://{}:{}/websocket", opts.peer_ip, opts.port);
    let (mut ws, _resp) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_tungstenite::client_async(ws_url, tls_ws),
    )
    .await
    .map_err(|_| NearbyError::Timeout("WebSocket upgrade timed out".into()))?
    .map_err(|err| NearbyError::Protocol(format!("WebSocket upgrade failed: {err}")))?;

    let mut version_negotiated = false;
    let offer: IncomingTransferOffer = loop {
        let next_msg = tokio::time::timeout(CONTROL_TIMEOUT, ws.next())
            .await
            .map_err(|_| {
                NearbyError::Timeout("timed out waiting for sender control frame".into())
            })?;
        let Some(frame_res) = next_msg else {
            return Err(NearbyError::Protocol(
                "sender closed WebSocket before sendRequest".into(),
            ));
        };
        let msg = frame_res
            .map_err(|err| NearbyError::Protocol(format!("WebSocket read error: {err}")))?;
        let text = match msg {
            Message::Text(t) => t,
            Message::Ping(p) => {
                let _ = ws.send(Message::Pong(p)).await;
                continue;
            }
            Message::Close(_) => {
                return Err(NearbyError::Protocol(
                    "sender closed WebSocket before sendRequest".into(),
                ));
            }
            _ => continue,
        };
        let wf = WireFrame::decode_text(&text)?;
        if wf.kind != "action" {
            continue;
        }
        match wf.name.to_ascii_lowercase().as_str() {
            "versionnegotiation" => {
                let in_ver = wf
                    .payload
                    .as_ref()
                    .and_then(|v| v.get("version"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1);
                let negotiated = in_ver.min(1);
                let ack = WireFrame {
                    kind: "ack".into(),
                    id: wf.id,
                    name: wf.name,
                    payload: Some(serde_json::json!({
                        "version": negotiated,
                        "threadLimit": 5,
                    })),
                };
                ws.send(Message::Text(ack.encode_text()?.into()))
                    .await
                    .map_err(|e| NearbyError::Protocol(format!("WS send ack failed: {e}")))?;
                version_negotiated = true;
            }
            "sendrequest" => {
                let payload = wf.payload.as_ref().ok_or_else(|| {
                    NearbyError::Protocol("sendRequest missing JSON payload".into())
                })?;
                let task_id = payload
                    .get("taskId")
                    .or_else(|| payload.get("id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                validate_task_id_token(&task_id)?;
                let sender_name = payload
                    .get("senderName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("MTA Peer")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(64)
                    .collect::<String>();
                let file_name = payload
                    .get("fileName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("files")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(240)
                    .collect::<String>();
                let total_bytes = payload
                    .get("totalSize")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let file_count = payload
                    .get("fileCount")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1)
                    .min(u32::MAX as u64) as u32;
                if file_count == 0 || (file_count as usize) > MAX_FILES_PER_REQUEST {
                    return Err(NearbyError::FileSafety(format!(
                        "sender declared out-of-bounds fileCount {file_count}"
                    )));
                }
                if total_bytes > opts.max_total_bytes {
                    return Err(NearbyError::FileSafety(format!(
                        "sender totalSize {total_bytes} exceeds quota {}",
                        opts.max_total_bytes
                    )));
                }
                let ack = WireFrame {
                    kind: "ack".into(),
                    id: wf.id,
                    name: wf.name,
                    payload: None,
                };
                ws.send(Message::Text(ack.encode_text()?.into()))
                    .await
                    .map_err(|e| NearbyError::Protocol(format!("WS send ack failed: {e}")))?;

                if !version_negotiated {
                    tracing::info!(
                        "peer sent sendRequest without prior versionNegotiation; continuing MTA v1"
                    );
                }
                break IncomingTransferOffer {
                    task_id,
                    sender_name,
                    file_name,
                    total_bytes,
                    file_count,
                    peer_cert_fingerprint: peer_fp.clone(),
                };
            }
            "status" => {
                let reason = wf
                    .payload
                    .as_ref()
                    .and_then(|v| v.get("reason"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("remote cancelled");
                return Err(NearbyError::Protocol(format!(
                    "sender terminated session before transfer: {reason}"
                )));
            }
            _ => {
                let ack = WireFrame {
                    kind: "ack".into(),
                    id: wf.id,
                    name: wf.name,
                    payload: None,
                };
                let _ = ws.send(Message::Text(ack.encode_text()?.into())).await;
            }
        }
    };

    Ok((ws, offer, peer_fp))
}

/// Bounded synchronous `Read` bridge fed by an async producer over `std::sync::mpsc::SyncSender`.
struct ChannelReader {
    rx: std_mpsc::Receiver<io::Result<Vec<u8>>>,
    current: Vec<u8>,
    pos: usize,
}

impl ChannelReader {
    fn new(rx: std_mpsc::Receiver<io::Result<Vec<u8>>>) -> Self {
        Self {
            rx,
            current: Vec::new(),
            pos: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.current.len() {
            match self.rx.recv() {
                Ok(Ok(chunk)) if chunk.is_empty() => continue,
                Ok(Ok(chunk)) => {
                    self.current = chunk;
                    self.pos = 0;
                }
                Ok(Err(err)) => return Err(err),
                Err(_) => return Ok(0),
            }
        }
        let avail = self.current.len() - self.pos;
        let to_copy = avail.min(buf.len());
        buf[..to_copy].copy_from_slice(&self.current[self.pos..self.pos + to_copy]);
        self.pos += to_copy;
        Ok(to_copy)
    }
}

const ZIP_LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
const ZIP_CENTRAL_DIR_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_DATA_DESCRIPTOR_SIG: u32 = 0x0807_4b50;
const ZIP_FLAG_ENCRYPTED: u16 = 1 << 0;
const ZIP_FLAG_DATA_DESCRIPTOR: u16 = 1 << 3;
const ZIP_FLAG_UTF8: u16 = 1 << 11;
const ZIP_METHOD_STORED: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;
const ZIP_MAX_NAME_BYTES: usize = 1024;
const ZIP_MAX_EXTRA_BYTES: usize = 4096;
const ZIP_TASK_BUFFER_BYTES: usize = 128 * 1024;
/// Maximum number of ZIP records (including directories) accepted in one streamed archive.
const ZIP_MAX_ENTRIES: usize = 4096;
/// Extra compressed bytes allowed for ZIP headers/descriptors above the uncompressed quota.
const ZIP_MAX_OVERHEAD_BYTES: u64 = 8 * 1024 * 1024;

fn zip_stream_err(msg: impl Into<String>) -> NearbyError {
    NearbyError::Protocol(format!("ZIP stream parse error: {}", msg.into()))
}

fn read_exact_zip<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<()> {
    reader
        .read_exact(buf)
        .map_err(|e| zip_stream_err(format!("truncated archive: {e}")))
}

fn read_u16_zip<R: Read>(reader: &mut R) -> Result<u16> {
    let mut b = [0u8; 2];
    read_exact_zip(reader, &mut b)?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32_zip<R: Read>(reader: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    read_exact_zip(reader, &mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u32_or_eof<R: Read>(reader: &mut R) -> Result<Option<u32>> {
    let mut b = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        match reader.read(&mut b[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(zip_stream_err("truncated ZIP record signature"));
            }
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(zip_stream_err(format!("read error: {e}"))),
        }
    }
    Ok(Some(u32::from_le_bytes(b)))
}

struct ZipEntryHeader {
    flags: u16,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    raw_name: String,
    is_dir: bool,
}

/// Parses the next ZIP local file header. Returns `Ok(None)` at the central directory / EOCD.
///
/// Supports archive entries produced by Android/Java `ZipOutputStream`, which set general-purpose
/// flag bit 3 (data descriptor) and leave CRC/sizes zero in the local header.
fn read_next_zip_entry_header<R: Read>(reader: &mut R) -> Result<Option<ZipEntryHeader>> {
    let Some(sig) = read_u32_or_eof(reader)? else {
        return Ok(None);
    };
    if sig == ZIP_CENTRAL_DIR_SIG || sig == ZIP_EOCD_SIG {
        return Ok(None);
    }
    if sig != ZIP_LOCAL_HEADER_SIG {
        return Err(zip_stream_err(format!(
            "unexpected record signature 0x{sig:08x}"
        )));
    }
    let _version_needed = read_u16_zip(reader)?;
    let flags = read_u16_zip(reader)?;
    let method = read_u16_zip(reader)?;
    let _mod_time = read_u16_zip(reader)?;
    let _mod_date = read_u16_zip(reader)?;
    let crc32 = read_u32_zip(reader)?;
    let compressed_size = read_u32_zip(reader)?;
    let uncompressed_size = read_u32_zip(reader)?;
    let name_len = read_u16_zip(reader)? as usize;
    let extra_len = read_u16_zip(reader)? as usize;
    if flags & ZIP_FLAG_ENCRYPTED != 0 {
        return Err(zip_stream_err("encrypted entries are not supported"));
    }
    if name_len == 0 || name_len > ZIP_MAX_NAME_BYTES || extra_len > ZIP_MAX_EXTRA_BYTES {
        return Err(zip_stream_err(
            "entry filename or extra-field length out of bounds",
        ));
    }
    if compressed_size == u32::MAX || uncompressed_size == u32::MAX {
        return Err(zip_stream_err("ZIP64 entries are not supported"));
    }
    let mut name_bytes = vec![0u8; name_len];
    read_exact_zip(reader, &mut name_bytes)?;
    let mut extra = vec![0u8; extra_len];
    read_exact_zip(reader, &mut extra)?;
    let raw_name = if flags & ZIP_FLAG_UTF8 != 0 {
        String::from_utf8(name_bytes)
            .map_err(|_| zip_stream_err("entry filename is not valid UTF-8"))?
    } else {
        String::from_utf8_lossy(&name_bytes).into_owned()
    };
    let is_dir = raw_name.ends_with('/');
    Ok(Some(ZipEntryHeader {
        flags,
        method,
        crc32,
        compressed_size,
        uncompressed_size,
        raw_name,
        is_dir,
    }))
}

/// Wraps a decompressed entry stream, computing CRC-32 and total byte count on the fly.
struct Crc32Reader<R> {
    inner: R,
    crc: Crc32,
    bytes: u64,
}

impl<R: Read> Read for Crc32Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.crc.update(&buf[..n]);
            self.bytes = self.bytes.saturating_add(n as u64);
        }
        Ok(n)
    }
}

/// Verifies an entry's CRC-32 (and optional declared uncompressed size), discarding the published
/// file if either does not match.
fn verify_entry_receipt(
    receipt: ReceivedFileReceipt,
    expected_crc: u32,
    actual_crc: u32,
    expected_size: Option<u64>,
) -> Result<ReceivedFileReceipt> {
    let size_ok = expected_size.is_none_or(|s| s == receipt.size_bytes);
    if actual_crc != expected_crc || !size_ok {
        let _ = std::fs::remove_file(&receipt.final_path);
        return Err(NearbyError::FileSafety(
            "ZIP entry CRC-32 or size mismatch; received file discarded".into(),
        ));
    }
    Ok(receipt)
}

fn read_data_descriptor<R: Read>(reader: &mut R) -> Result<(u32, u64, u64)> {
    let first = read_u32_zip(reader)?;
    let (crc, compressed, uncompressed) = if first == ZIP_DATA_DESCRIPTOR_SIG {
        (
            read_u32_zip(reader)?,
            read_u32_zip(reader)?,
            read_u32_zip(reader)?,
        )
    } else {
        (first, read_u32_zip(reader)?, read_u32_zip(reader)?)
    };
    Ok((crc, u64::from(compressed), u64::from(uncompressed)))
}

/// Streaming reader for a STORED ZIP entry carrying a signed data descriptor
/// (`0x08074b50` + CRC-32 + compressed size + uncompressed size), as produced by
/// Android/Java `ZipOutputStream` when an entry is not DEFLATE-compressed.
///
/// The end of the payload is located by scanning for the descriptor signature whose embedded
/// CRC-32 matches every payload byte seen so far and whose two size fields agree.
struct StoredDescriptorReader<R> {
    inner: R,
    pending: Vec<u8>,
    eof: bool,
    crc: Crc32,
    bytes: u64,
    finished: bool,
    descriptor: Option<(u32, u64)>,
}

impl<R: Read> StoredDescriptorReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            eof: false,
            crc: Crc32::new(),
            bytes: 0,
            finished: false,
            descriptor: None,
        }
    }

    fn fill(&mut self) -> io::Result<()> {
        let mut tmp = [0u8; 64 * 1024];
        let n = self.inner.read(&mut tmp)?;
        if n == 0 {
            self.eof = true;
        } else {
            self.pending.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    fn release(&mut self, out: &mut [u8], written: &mut usize, take: usize) {
        let take = take.min(out.len() - *written);
        out[*written..*written + take].copy_from_slice(&self.pending[..take]);
        self.crc.update(&self.pending[..take]);
        self.bytes = self.bytes.saturating_add(take as u64);
        *written += take;
        self.pending.drain(..take);
    }
}

impl<R: Read> Read for StoredDescriptorReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.finished {
            return Ok(0);
        }
        let mut written = 0usize;
        loop {
            if written == out.len() {
                return Ok(written);
            }
            if self.pending.len() < 16 && !self.eof {
                self.fill()?;
                continue;
            }
            if self.pending.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "ZIP data descriptor missing",
                ));
            }
            let sig = ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes();
            let sig_pos = self.pending.windows(4).position(|w| w == sig);
            match sig_pos {
                Some(pos) if pos > 0 => {
                    self.release(out, &mut written, pos);
                }
                Some(_) => {
                    if self.pending.len() < 16 {
                        if self.eof {
                            // Cannot be a complete descriptor; treat one byte as payload.
                            self.release(out, &mut written, 1);
                            continue;
                        }
                        continue;
                    }
                    let d_crc = u32::from_le_bytes([
                        self.pending[4],
                        self.pending[5],
                        self.pending[6],
                        self.pending[7],
                    ]);
                    let d_comp = u32::from_le_bytes([
                        self.pending[8],
                        self.pending[9],
                        self.pending[10],
                        self.pending[11],
                    ]);
                    let d_uncomp = u32::from_le_bytes([
                        self.pending[12],
                        self.pending[13],
                        self.pending[14],
                        self.pending[15],
                    ]);
                    if d_comp == d_uncomp && d_crc == self.crc.finalize() {
                        self.pending.drain(..16);
                        self.finished = true;
                        self.descriptor = Some((d_crc, u64::from(d_uncomp)));
                        return Ok(written);
                    }
                    // False-positive signature inside STORED payload: emit one byte and rescan.
                    self.release(out, &mut written, 1);
                }
                None => {
                    let keep = if self.eof { 0 } else { 15 };
                    if self.pending.len() <= keep {
                        if self.eof {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "ZIP data descriptor missing",
                            ));
                        }
                        continue;
                    }
                    let take = self.pending.len() - keep;
                    self.release(out, &mut written, take);
                }
            }
        }
    }
}

fn stream_zip_entry_body<R: io::BufRead>(
    reader: &mut R,
    header: &ZipEntryHeader,
    dest_dir: &Path,
    max_file_bytes: u64,
    cancel: &CancellationToken,
    on_chunk: &mut impl FnMut(u64),
) -> Result<ReceivedFileReceipt> {
    let safe_name = sanitize_zip_entry_name(&header.raw_name)?;
    let has_descriptor = header.flags & ZIP_FLAG_DATA_DESCRIPTOR != 0;

    if has_descriptor {
        match header.method {
            ZIP_METHOD_DEFLATE => {
                // DEFLATE streams are self-terminating, so the payload can be streamed without
                // sizes in the local header; the signed data descriptor follows the last block.
                let (receipt, actual_crc, actual_comp) = {
                    let decoder = flate2::bufread::DeflateDecoder::new(&mut *reader);
                    let mut crc_reader = Crc32Reader {
                        inner: decoder,
                        crc: Crc32::new(),
                        bytes: 0,
                    };
                    let receipt = receive_unknown_size_stream_atomic(
                        dest_dir,
                        &safe_name,
                        max_file_bytes,
                        cancel,
                        &mut crc_reader,
                        on_chunk,
                    )?;
                    let comp_bytes = crc_reader.inner.total_in();
                    (receipt, crc_reader.crc.finalize(), comp_bytes)
                };
                let (desc_crc, desc_comp, desc_uncomp) = read_data_descriptor(reader)?;
                if actual_comp != desc_comp {
                    let _ = std::fs::remove_file(&receipt.final_path);
                    return Err(NearbyError::FileSafety(
                        "ZIP entry compressed size mismatch; received file discarded".into(),
                    ));
                }
                verify_entry_receipt(receipt, desc_crc, actual_crc, Some(desc_uncomp))
            }
            ZIP_METHOD_STORED => {
                let (receipt, actual_crc, descriptor) = {
                    let mut stored = StoredDescriptorReader::new(&mut *reader);
                    let receipt = receive_unknown_size_stream_atomic(
                        dest_dir,
                        &safe_name,
                        max_file_bytes,
                        cancel,
                        &mut stored,
                        on_chunk,
                    )?;
                    (receipt, stored.crc.finalize(), stored.descriptor)
                };
                let Some((desc_crc, desc_uncomp)) = descriptor else {
                    let _ = std::fs::remove_file(&receipt.final_path);
                    return Err(zip_stream_err("STORED entry ended without data descriptor"));
                };
                verify_entry_receipt(receipt, desc_crc, actual_crc, Some(desc_uncomp))
            }
            other => Err(zip_stream_err(format!(
                "unsupported compression method {other} with data descriptor"
            ))),
        }
    } else {
        match header.method {
            ZIP_METHOD_STORED => {
                let (receipt, actual_crc, leftover) = {
                    let limited = (&mut *reader).take(u64::from(header.compressed_size));
                    let mut crc_reader = Crc32Reader {
                        inner: limited,
                        crc: Crc32::new(),
                        bytes: 0,
                    };
                    let receipt = receive_unknown_size_stream_atomic(
                        dest_dir,
                        &safe_name,
                        max_file_bytes,
                        cancel,
                        &mut crc_reader,
                        on_chunk,
                    )?;
                    let crc = crc_reader.crc.finalize();
                    (receipt, crc, crc_reader.inner.limit())
                };
                if leftover != 0 {
                    let _ = std::fs::remove_file(&receipt.final_path);
                    return Err(zip_stream_err("truncated STORED entry payload"));
                }
                verify_entry_receipt(
                    receipt,
                    header.crc32,
                    actual_crc,
                    Some(u64::from(header.uncompressed_size)),
                )
            }
            ZIP_METHOD_DEFLATE => {
                let (receipt, actual_crc, leftover) = {
                    let limited = (&mut *reader).take(u64::from(header.compressed_size));
                    let decoder = flate2::read::DeflateDecoder::new(limited);
                    let mut crc_reader = Crc32Reader {
                        inner: decoder,
                        crc: Crc32::new(),
                        bytes: 0,
                    };
                    let receipt = receive_unknown_size_stream_atomic(
                        dest_dir,
                        &safe_name,
                        max_file_bytes,
                        cancel,
                        &mut crc_reader,
                        on_chunk,
                    )?;
                    let crc = crc_reader.crc.finalize();
                    let limited = crc_reader.inner.into_inner();
                    (receipt, crc, limited.limit())
                };
                if leftover != 0 {
                    let _ = std::fs::remove_file(&receipt.final_path);
                    return Err(zip_stream_err("truncated DEFLATE entry payload"));
                }
                verify_entry_receipt(
                    receipt,
                    header.crc32,
                    actual_crc,
                    Some(u64::from(header.uncompressed_size)),
                )
            }
            other => Err(zip_stream_err(format!(
                "unsupported ZIP compression method {other}"
            ))),
        }
    }
}

/// Counts total compressed bytes pulled from the underlying HTTP body stream (for expansion-ratio checks).
struct CountingReader<R> {
    inner: R,
    bytes: u64,
    limit: u64,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes = self.bytes.saturating_add(n as u64);
        if self.bytes > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP stream exceeded the bounded compressed-size limit",
            ));
        }
        Ok(n)
    }
}

fn cleanup_published_receipts(receipts: &[ReceivedFileReceipt]) {
    for receipt in receipts {
        if let Err(err) = std::fs::remove_file(&receipt.final_path) {
            if err.kind() != io::ErrorKind::NotFound {
                tracing::warn!(error = %err, "failed to remove partial batch file");
            }
        }
    }
}

fn check_free_disk_space(dest_dir: &Path, required_bytes: u64) -> Result<()> {
    let space = rustix::fs::statvfs(dest_dir)
        .map_err(|err| NearbyError::Io(format!("cannot check free disk space: {err}")))?;
    let block_size = if space.f_frsize > 0 {
        space.f_frsize
    } else {
        space.f_bsize
    };
    if block_size == 0 || space.f_bavail == 0 {
        return Err(NearbyError::FileSafety(
            "insufficient free disk space for transfer".into(),
        ));
    }
    let available = space.f_bavail.saturating_mul(block_size);
    let needed = required_bytes.saturating_add(MIN_FREE_DISK_RESERVE_BYTES);
    if available < needed {
        return Err(NearbyError::FileSafety(format!(
            "insufficient free disk space: need {needed} bytes (including 64 MiB reserve), have {available} bytes"
        )));
    }
    Ok(())
}

fn is_http_200_status(status_line: &str) -> bool {
    let mut parts = status_line.split_whitespace();
    let Some(version) = parts.next() else {
        return false;
    };
    let Some(code) = parts.next() else {
        return false;
    };
    (version == "HTTP/1.1" || version == "HTTP/1.0") && code == "200"
}

/// Synchronous bounded stream extractor for a ZIP byte stream (no seeking, O(64 KiB) RAM per entry).
fn extract_zip_stream<R: Read>(
    reader: R,
    dest_dir: &Path,
    max_total_bytes: u64,
    cancel: &CancellationToken,
    mut on_chunk: impl FnMut(u64),
) -> Result<Vec<ReceivedFileReceipt>> {
    let compressed_limit = max_total_bytes.saturating_add(ZIP_MAX_OVERHEAD_BYTES);
    let counting = CountingReader {
        inner: reader,
        bytes: 0,
        limit: compressed_limit,
    };
    let mut reader = io::BufReader::with_capacity(ZIP_TASK_BUFFER_BYTES, counting);
    let mut receipts = Vec::new();
    let res = (|| -> Result<()> {
        let mut total_uncompressed = 0u64;
        let mut entries_seen = 0usize;

        loop {
            if cancel.is_cancelled() {
                return Err(NearbyError::Cancelled);
            }
            let Some(header) = read_next_zip_entry_header(&mut reader)? else {
                break;
            };
            entries_seen = entries_seen.saturating_add(1);
            if entries_seen > ZIP_MAX_ENTRIES {
                return Err(NearbyError::FileSafety(format!(
                    "archive exceeded the maximum of {ZIP_MAX_ENTRIES} ZIP entries"
                )));
            }
            if header.is_dir {
                if header.flags & ZIP_FLAG_DATA_DESCRIPTOR != 0 {
                    return Err(zip_stream_err(
                        "directory entry with data descriptor is not supported",
                    ));
                }
                let mut skip = (&mut reader).take(u64::from(header.compressed_size));
                io::copy(&mut skip, &mut io::sink())
                    .map_err(|e| zip_stream_err(format!("directory entry skip failed: {e}")))?;
                continue;
            }
            if receipts.len() >= MAX_FILES_PER_REQUEST {
                return Err(NearbyError::FileSafety(format!(
                    "archive exceeded maximum file count {MAX_FILES_PER_REQUEST}"
                )));
            }
            let remaining = max_total_bytes.saturating_sub(total_uncompressed);
            let receipt = stream_zip_entry_body(
                &mut reader,
                &header,
                dest_dir,
                remaining,
                cancel,
                &mut on_chunk,
            )?;
            let size = receipt.size_bytes;
            // Push immediately so any subsequent error (including expansion-ratio check) removes it.
            receipts.push(receipt);
            total_uncompressed = total_uncompressed.saturating_add(size);
            validate_archive_expansion(
                reader.get_ref().bytes,
                total_uncompressed,
                max_total_bytes,
            )?;
        }
        Ok(())
    })();
    if let Err(err) = res {
        cleanup_published_receipts(&receipts);
        return Err(err);
    }
    Ok(receipts)
}

async fn download_and_extract_zip(
    addr: SocketAddr,
    task_id: &str,
    opts: &ReceiveOptions,
    expected_bytes: u64,
    tls_policy: &TlsPeerPolicy,
    cancel: &CancellationToken,
    on_chunk: impl FnMut(u64) + Send + 'static,
) -> Result<Vec<ReceivedFileReceipt>> {
    let dest_dir = &opts.dest_dir;
    let max_total_bytes = opts.max_total_bytes;
    check_free_disk_space(dest_dir, expected_bytes.min(max_total_bytes))?;
    let (mut stream, head_bytes, leftover) = until_cancelled(cancel, async {
    let (mut stream, _) = connect_tls_stream(addr, tls_policy).await?;
    let req = format!(
        "GET /download?taskId={task_id} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nUser-Agent: LinuxToolKit/0.1\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| NearbyError::Io(format!("HTTP GET write failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| NearbyError::Io(format!("HTTP GET flush failed: {e}")))?;

    let (head_bytes, leftover) = read_http_head(&mut stream).await?;
    Ok((stream, head_bytes, leftover))

    }).await?;
    let head_str = std::str::from_utf8(&head_bytes)
        .map_err(|_| NearbyError::Protocol("non-UTF8 HTTP response headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| NearbyError::Protocol("empty HTTP response".into()))?;
    if !is_http_200_status(status_line) {
        return Err(NearbyError::Protocol(format!(
            "download endpoint rejected request: {status_line}"
        )));
    }
    let mut chunked = false;
    let mut content_length: Option<u64> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if key == "content-length" {
                content_length = val.parse::<u64>().ok();
            }
        }
    }
    let required_bytes = expected_bytes
        .max(content_length.unwrap_or(0))
        .min(max_total_bytes);
    check_free_disk_space(dest_dir, required_bytes)?;

    let (tx, rx) = std_mpsc::sync_channel::<io::Result<Vec<u8>>>(PIPE_BOUNDED_CHUNKS);
    let dest_owned = dest_dir.to_path_buf();
    let cancel_zip = cancel.clone();
    let zip_task = tokio::task::spawn_blocking(move || -> Result<Vec<ReceivedFileReceipt>> {
        extract_zip_stream(
            ChannelReader::new(rx),
            &dest_owned,
            max_total_bytes,
            &cancel_zip,
            on_chunk,
        )
    });

    let pump_res = until_cancelled(cancel, async {
        if chunked {
            pump_chunked_body(&mut stream, leftover, &tx, cancel).await
        } else {
            pump_raw_body(&mut stream, leftover, content_length, &tx, cancel).await
        }
    })
    .await;
    drop(tx);

    let zip_res = zip_task
        .await
        .map_err(|e| NearbyError::Io(format!("ZIP extractor task failed: {e}")))?;
    match (pump_res, zip_res) {
        (Err(NearbyError::Cancelled), Ok(receipts)) => {
            cleanup_published_receipts(&receipts);
            Err(NearbyError::Cancelled)
        }
        (Err(NearbyError::Cancelled), Err(_)) => Err(NearbyError::Cancelled),
        (Ok(()), Ok(receipts)) => Ok(receipts),
        (_, Err(zip_err)) => Err(zip_err),
        (Err(pump_err), Ok(receipts)) => {
            cleanup_published_receipts(&receipts);
            Err(pump_err)
        }
    }
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    loop {
        let n = tokio::time::timeout(CONNECT_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| NearbyError::Timeout("HTTP header read timed out".into()))?
            .map_err(|e| NearbyError::Io(format!("HTTP header read error: {e}")))?;
        if n == 0 {
            return Err(NearbyError::Protocol(
                "unexpected EOF while reading HTTP headers".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..idx].to_vec();
            let leftover = buf[idx + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(NearbyError::Protocol(
                "HTTP headers exceeded 16 KiB limit".into(),
            ));
        }
    }
}

async fn pump_raw_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: Vec<u8>,
    content_length: Option<u64>,
    tx: &std_mpsc::SyncSender<io::Result<Vec<u8>>>,
    cancel: &CancellationToken,
) -> Result<()> {
    let mut sent = 0u64;
    if !leftover.is_empty() {
        let slice = match content_length {
            Some(cl) => {
                let take = (cl as usize).min(leftover.len());
                leftover[..take].to_vec()
            }
            None => leftover,
        };
        sent = sent.saturating_add(slice.len() as u64);
        if tx.send(Ok(slice)).is_err() {
            return Ok(());
        }
    }
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        if cancel.is_cancelled() {
            return Err(NearbyError::Cancelled);
        }
        if let Some(cl) = content_length {
            if sent >= cl {
                return Ok(());
            }
        }
        let n = tokio::time::timeout(CONTROL_TIMEOUT, stream.read(&mut buf))
            .await
            .map_err(|_| NearbyError::Timeout("download stream read timed out".into()))?
            .map_err(|e| NearbyError::Io(format!("download read error: {e}")))?;
        if n == 0 {
            return Ok(());
        }
        let take = match content_length {
            Some(cl) => ((cl - sent) as usize).min(n),
            None => n,
        };
        sent = sent.saturating_add(take as u64);
        if tx.send(Ok(buf[..take].to_vec())).is_err() {
            return Ok(());
        }
    }
}

async fn pump_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
    tx: &std_mpsc::SyncSender<io::Result<Vec<u8>>>,
    cancel: &CancellationToken,
) -> Result<()> {
    let mut tmp = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        if cancel.is_cancelled() {
            return Err(NearbyError::Cancelled);
        }
        // Read chunk size line terminated by \r\n.
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 256 {
                return Err(NearbyError::Protocol("malformed HTTP chunk header".into()));
            }
            let n = tokio::time::timeout(CONTROL_TIMEOUT, stream.read(&mut tmp))
                .await
                .map_err(|_| NearbyError::Timeout("chunk header read timed out".into()))?
                .map_err(|e| NearbyError::Io(format!("chunk header read error: {e}")))?;
            if n == 0 {
                return Err(NearbyError::Protocol(
                    "unexpected EOF inside chunked stream".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| NearbyError::Protocol("non-UTF8 chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| NearbyError::Protocol("invalid hex chunk size".into()))?;
        buf.drain(..line_end + 2);
        if chunk_len == 0 {
            return Ok(());
        }

        let mut remaining = chunk_len;
        while remaining > 0 {
            if cancel.is_cancelled() {
                return Err(NearbyError::Cancelled);
            }
            if !buf.is_empty() {
                let take = remaining.min(buf.len());
                let piece: Vec<u8> = buf.drain(..take).collect();
                remaining -= take;
                if tx.send(Ok(piece)).is_err() {
                    return Ok(());
                }
            } else {
                let n = tokio::time::timeout(CONTROL_TIMEOUT, stream.read(&mut tmp))
                    .await
                    .map_err(|_| NearbyError::Timeout("chunk body read timed out".into()))?
                    .map_err(|e| NearbyError::Io(format!("chunk body read error: {e}")))?;
                if n == 0 {
                    return Err(NearbyError::Protocol(
                        "unexpected EOF inside chunk body".into(),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }
        // Consume trailing \r\n after chunk data.
        while buf.len() < 2 {
            let n = tokio::time::timeout(CONTROL_TIMEOUT, stream.read(&mut tmp))
                .await
                .map_err(|_| NearbyError::Timeout("chunk trailer read timed out".into()))?
                .map_err(|e| NearbyError::Io(format!("chunk trailer read error: {e}")))?;
            if n == 0 {
                return Err(NearbyError::Protocol(
                    "unexpected EOF reading chunk CRLF".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[..2] != b"\r\n" {
            return Err(NearbyError::Protocol(
                "missing CRLF after HTTP chunk".into(),
            ));
        }
        buf.drain(..2);
    }
}

/// Async stream replaying already-peeked HTTP head bytes before delegating to the inner TLS stream.
struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = self.prefix.len() - self.pos;
            let take = avail.min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Validated local file staged for sending via [`MtaSenderServer`].
#[derive(Debug, Clone)]
pub struct StagedSendFile {
    /// Local path on disk (opened with `O_NOFOLLOW` when streaming).
    pub path: PathBuf,
    /// Safe single-segment archive filename.
    pub name: String,
    /// Exact size in bytes.
    pub size_bytes: u64,
    identity: SourceIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceIdentity {
    device: u64,
    inode: u64,
    length: u64,
    modified: Option<std::time::SystemTime>,
    changed: (i64, i64),
}

impl From<&std::fs::Metadata> for SourceIdentity {
    fn from(meta: &std::fs::Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            length: meta.len(),
            modified: meta.modified().ok(),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

impl StagedSendFile {
    /// Checks that repeated validation still refers to the selected file.
    pub fn same_source(&self, other: &Self) -> bool {
        self.path == other.path && self.identity == other.identity
    }
}

/// Validates and stages a list of local regular files for MTA sending (rejecting symlinks & directories).
pub fn stage_files_for_send(
    paths: &[PathBuf],
    max_total_bytes: u64,
) -> Result<Vec<StagedSendFile>> {
    if paths.is_empty() || paths.len() > MAX_FILES_PER_REQUEST {
        return Err(NearbyError::FileSafety(format!(
            "send file count {} out of bounds (1..={MAX_FILES_PER_REQUEST})",
            paths.len()
        )));
    }
    let mut staged = Vec::with_capacity(paths.len());
    let mut total = 0u64;
    for path in paths {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| NearbyError::FileSafety(format!("cannot stat send file: {e}")))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(NearbyError::FileSafety(
                "refusing to send symlink or non-regular file".into(),
            ));
        }
        let raw_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| NearbyError::FileSafety("invalid UTF-8 send filename".into()))?;
        let safe_name = validate_safe_filename(raw_name)?;
        let size = meta.len();
        total = total
            .checked_add(size)
            .ok_or_else(|| NearbyError::FileSafety("total send size overflow".into()))?;
        if total > max_total_bytes {
            return Err(NearbyError::FileSafety(format!(
                "total send size {total} exceeds quota {max_total_bytes}"
            )));
        }
        staged.push(StagedSendFile {
            path: path.clone(),
            name: safe_name,
            size_bytes: size,
            identity: SourceIdentity::from(&meta),
        });
    }
    Ok(staged)
}

/// Synchronous `Write` adapter pushing chunks into a bounded `tokio::sync::mpsc::Sender`
/// for HTTP chunked streaming without buffering whole archives in RAM.
struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.tx
            .blocking_send(buf.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "receiver closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Single-session TLS WSS + HTTPS ZIP sender bound strictly to one explicit session IP.
pub struct MtaSenderServer {
    listener: TcpListener,
    acceptor: Arc<SslAcceptor>,
    identity_fingerprint: String,
    local_addr: SocketAddr,
    sender_name: String,
    task_id: String,
    files: Arc<Vec<StagedSendFile>>,
}

impl MtaSenderServer {
    /// Binds a fresh single-session TLS server on `bind_ip` (refusing `0.0.0.0`).
    pub async fn bind(
        bind_ip: Ipv4Addr,
        port: u16,
        sender_name: String,
        task_id: String,
        files: Vec<StagedSendFile>,
    ) -> Result<Self> {
        if bind_ip.is_unspecified() {
            return Err(NearbyError::Security(
                "refusing to bind MTA sender server on 0.0.0.0; explicit session IP required"
                    .into(),
            ));
        }
        validate_task_id_token(&task_id)?;
        if files.is_empty() {
            return Err(NearbyError::Protocol(
                "cannot start sender server without staged files".into(),
            ));
        }
        let identity: EphemeralTlsIdentity = generate_ephemeral_tls_identity()?;
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
            .map_err(|e| NearbyError::Security(format!("SslAcceptor init failed: {e}")))?;
        builder
            .set_private_key(&identity.pkey)
            .and_then(|()| builder.set_certificate(&identity.cert))
            .and_then(|()| builder.check_private_key())
            .map_err(|e| NearbyError::Security(format!("SslAcceptor cert setup failed: {e}")))?;
        let acceptor = Arc::new(builder.build());

        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(bind_ip), port))
            .await
            .map_err(|e| NearbyError::Io(format!("failed to bind MTA sender socket: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| NearbyError::Io(e.to_string()))?;

        Ok(Self {
            listener,
            acceptor,
            identity_fingerprint: identity.fingerprint_sha256,
            local_addr,
            sender_name,
            task_id,
            files: Arc::new(files),
        })
    }

    /// Returns the bound local `SocketAddr`.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns this ephemeral session certificate's lowercase SHA-256 fingerprint.
    pub fn cert_fingerprint_sha256(&self) -> &str {
        &self.identity_fingerprint
    }

    /// Serves one MTA transfer session until completion (`Ok(())`), remote rejection, cancellation, or timeout.
    pub async fn serve_once(
        self,
        session_timeout: Duration,
        cancel: CancellationToken,
    ) -> Result<()> {
        self.serve_once_with_progress(session_timeout, cancel, Arc::new(AtomicU64::new(0)))
            .await
    }

    /// Serves a transfer and records the greatest number of ZIP bytes written on a download stream.
    /// Transport progress does not imply peer acceptance; callers must await the final result.
    pub async fn serve_once_with_progress(
        self,
        session_timeout: Duration,
        mut cancel: CancellationToken,
        progress: Arc<AtomicU64>,
    ) -> Result<()> {
        let mut connections = tokio::task::JoinSet::new();
        let offered = Arc::new(AtomicBool::new(false));
        let (download_activity, _) = watch::channel(());
        let done_notify = Arc::new(Notify::new());
        let outcome: Arc<tokio::sync::Mutex<Option<Result<()>>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let deadline = tokio::time::Instant::now() + session_timeout;

        loop {
            if cancel.is_cancelled() {
                connections.shutdown().await;
                return Err(NearbyError::Cancelled);
            }
            if let Some(res) = outcome.lock().await.take() {
                connections.shutdown().await;
                return res;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                connections.shutdown().await;
                return Err(NearbyError::Timeout(
                    "MTA sender session timed out waiting for peer".into(),
                ));
            }

            tokio::select! {
                _ = cancel.cancelled() => {
                    connections.shutdown().await;
                    return Err(NearbyError::Cancelled);
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
                _ = done_notify.notified() => {
                    if let Some(res) = outcome.lock().await.take() {
                        connections.shutdown().await;
                        return res;
                    }
                }
                _ = tokio::time::sleep(remaining), if connections.len() >= MAX_CONCURRENT_CONNECTIONS => {
                    connections.shutdown().await;
                    return Err(NearbyError::Timeout(
                        "MTA sender session timed out waiting for peer".into(),
                    ));
                }
                accept_res = tokio::time::timeout(remaining, self.listener.accept()), if connections.len() < MAX_CONCURRENT_CONNECTIONS => {
                    let Ok(Ok((tcp, _peer_addr))) = accept_res else {
                        connections.shutdown().await;
                        return Err(NearbyError::Timeout("MTA sender accept timed out".into()));
                    };
                    let _ = tcp.set_nodelay(true);
                    let acceptor = Arc::clone(&self.acceptor);
                    let offered = Arc::clone(&offered);
                    let done_notify = Arc::clone(&done_notify);
                    let outcome = Arc::clone(&outcome);
                    let sender_name = self.sender_name.clone();
                    let task_id = self.task_id.clone();
                    let files = Arc::clone(&self.files);
                    let cancel_conn = cancel.clone();
                    let download_activity = download_activity.clone();
                    let progress = progress.clone();

                    connections.spawn(async move {
                        let Ok(ssl) = Ssl::new(acceptor.context()) else {
                            return;
                        };
                        let Ok(mut tls) = SslStream::new(ssl, tcp) else {
                            return;
                        };
                        if tokio::time::timeout(CONNECT_TIMEOUT, Pin::new(&mut tls).accept())
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .is_none()
                        {
                            return;
                        }
                        let Ok((head, leftover)) = read_http_head(&mut tls).await else {
                            return;
                        };
                        let Ok(head_str) = std::str::from_utf8(&head) else {
                            return;
                        };
                        let req_line = head_str.split("\r\n").next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");

                        if method == "GET" && path.starts_with("/websocket") {
                            let mut prefix = Vec::with_capacity(head.len() + 4 + leftover.len());
                            prefix.extend_from_slice(&head);
                            prefix.extend_from_slice(b"\r\n\r\n");
                            prefix.extend_from_slice(&leftover);
                            let prefixed = PrefixedStream {
                                prefix,
                                pos: 0,
                                inner: tls,
                            };
                            let res = handle_sender_websocket(
                                prefixed,
                                &sender_name,
                                &task_id,
                                &files,
                                &offered,
                                &cancel_conn,
                                download_activity.subscribe(),
                            )
                            .await;
                            let mut guard = outcome.lock().await;
                            if guard.is_none() {
                                *guard = Some(res);
                            }
                            done_notify.notify_one();
                        } else if method == "GET" && path.starts_with("/download") {
                            let req_tid = path
                                .split_once("taskId=")
                                .map(|(_, rest)| rest.split('&').next().unwrap_or(""))
                                .unwrap_or("");
                            if !offered.load(Ordering::SeqCst) || req_tid != task_id {
                                let _ = tls
                                    .write_all(
                                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = tls.shutdown().await;
                                return;
                            }
                            if let Err(error) = stream_zip_http_response(
                                tls, files, cancel_conn, &download_activity, &progress,
                            ).await {
                                tracing::debug!(%error, "MTA sender payload stream stopped");
                            }
                        } else {
                            let _ = tls
                                .write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        }
    }
}

async fn handle_sender_websocket<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    sender_name: &str,
    task_id: &str,
    files: &[StagedSendFile],
    offered: &AtomicBool,
    cancel: &CancellationToken,
    mut download_activity: watch::Receiver<()>,
) -> Result<()> {
    let mut ws = tokio::time::timeout(CONNECT_TIMEOUT, tokio_tungstenite::accept_async(stream))
        .await
        .map_err(|_| NearbyError::Timeout("WS server accept timed out".into()))?
        .map_err(|e| NearbyError::Protocol(format!("WS server accept failed: {e}")))?;

    let ver_frame = WireFrame {
        kind: "action".into(),
        id: 1,
        name: "versionNegotiation".into(),
        payload: Some(serde_json::json!({ "version": 1 })),
    };
    ws.send(Message::Text(ver_frame.encode_text()?.into()))
        .await
        .map_err(|e| NearbyError::Protocol(format!("WS send versionNegotiation failed: {e}")))?;

    // Wait for version ack before offering sendRequest.
    loop {
        if cancel.is_cancelled() {
            return Err(NearbyError::Cancelled);
        }
        let next = tokio::time::timeout(CONTROL_TIMEOUT, ws.next())
            .await
            .map_err(|_| NearbyError::Timeout("timed out waiting for version ack".into()))?;
        let Some(Ok(msg)) = next else {
            return Err(NearbyError::Protocol(
                "receiver disconnected before version ack".into(),
            ));
        };
        if let Message::Text(t) = msg {
            if t.len() > MAX_CONTROL_FRAME_BYTES {
                return Err(NearbyError::Protocol("oversized WS frame".into()));
            }
            let wf = WireFrame::decode_text(&t)?;
            if wf.kind == "ack" && wf.name.eq_ignore_ascii_case("versionNegotiation") {
                break;
            }
        }
    }

    let total_size: u64 = files.iter().map(|f| f.size_bytes).sum();
    let first_name = files.first().map(|f| f.name.as_str()).unwrap_or("files");
    offered.store(true, Ordering::SeqCst);

    let send_req = WireFrame {
        kind: "action".into(),
        id: 2,
        name: "sendRequest".into(),
        payload: Some(serde_json::json!({
            "id": task_id,
            "taskId": task_id,
            "senderName": sender_name,
            "fileName": first_name,
            "totalSize": total_size,
            "fileCount": files.len(),
        })),
    };
    ws.send(Message::Text(send_req.encode_text()?.into()))
        .await
        .map_err(|e| NearbyError::Protocol(format!("WS send sendRequest failed: {e}")))?;

    loop {
        if cancel.is_cancelled() {
            return Err(NearbyError::Cancelled);
        }
        let next = next_while_download_active(&mut ws, &mut download_activity).await?;
        let Some(Ok(msg)) = next else {
            return Err(NearbyError::Protocol(
                "receiver disconnected before final status".into(),
            ));
        };
        match msg {
            Message::Text(t) => {
                let wf = WireFrame::decode_text(&t)?;
                if wf.kind == "action" && wf.name.eq_ignore_ascii_case("status") {
                    let st = wf
                        .payload
                        .as_ref()
                        .and_then(|v| v.get("type"))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(-1);
                    let ack = WireFrame {
                        kind: "ack".into(),
                        id: wf.id,
                        name: wf.name,
                        payload: None,
                    };
                    let _ = ws.send(Message::Text(ack.encode_text()?.into())).await;
                    let _ = ws.close(None).await;
                    return if st == 1 {
                        Ok(())
                    } else if st == 3 {
                        Err(NearbyError::Cancelled)
                    } else {
                        Err(NearbyError::Protocol(format!(
                            "receiver reported transfer failure status {st}"
                        )))
                    };
                }
            }
            Message::Ping(p) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Message::Close(_) => {
                return Err(NearbyError::Protocol(
                    "receiver closed WebSocket without completion status".into(),
                ));
            }
            _ => {}
        }
    }
}

async fn next_while_download_active<S: futures_util::Stream + Unpin>(
    control: &mut S,
    activity: &mut watch::Receiver<()>,
) -> Result<Option<S::Item>> {
    loop {
        tokio::select! {
            frame = control.next() => return Ok(frame),
            activity = activity.changed() => {
                if activity.is_err() {
                    return Err(NearbyError::Cancelled);
                }
            }
            _ = tokio::time::sleep(RECEIVER_IDLE_TIMEOUT) => {
                return Err(NearbyError::Timeout("timed out waiting for receiver status".into()));
            }
        }
    }
}

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = make_crc32_table();

struct Crc32 {
    state: u32,
}

impl Crc32 {
    fn new() -> Self {
        Self { state: 0xffff_ffff }
    }

    fn update(&mut self, data: &[u8]) {
        let mut state = self.state;
        for &byte in data {
            state = (state >> 8) ^ CRC32_TABLE[((state ^ u32::from(byte)) & 0xff) as usize];
        }
        self.state = state;
    }

    fn finalize(&self) -> u32 {
        !self.state
    }
}

struct ZipCdEntry {
    name: Vec<u8>,
    crc32: u32,
    size: u32,
    local_header_offset: u32,
}

/// Pure non-seeking streaming ZIP (STORED + Data Descriptor + UTF-8 flag `0x0808`) writer,
/// matching Android `ZipOutputStream` with O(64 KiB) memory usage regardless of file size.
struct StreamingZipWriter<W: Write> {
    inner: W,
    offset: u64,
    entries: Vec<ZipCdEntry>,
}

impl<W: Write> StreamingZipWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            offset: 0,
            entries: Vec::new(),
        }
    }

    fn write_all_counted(&mut self, data: &[u8]) -> Result<()> {
        self.inner
            .write_all(data)
            .map_err(|e| NearbyError::Io(format!("ZIP stream write failed: {e}")))?;
        self.offset = self.offset.saturating_add(data.len() as u64);
        Ok(())
    }

    fn write_file_entry(
        &mut self,
        name: &str,
        file: &mut File,
        cancel: &CancellationToken,
    ) -> Result<()> {
        use std::io::Seek;

        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| NearbyError::FileSafety("ZIP entry name exceeds 64 KiB".into()))?;
        let local_header_offset = u32::try_from(self.offset)
            .map_err(|_| NearbyError::FileSafety("ZIP archive offset exceeded 4 GiB".into()))?;

        // Pass 1: bounded streaming CRC-32 + exact size (O(64 KiB) RAM, zero buffering).
        let mut crc = Crc32::new();
        let mut entry_size = 0u64;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        loop {
            if cancel.is_cancelled() {
                return Err(NearbyError::Cancelled);
            }
            let n = file
                .read(&mut buf)
                .map_err(|e| NearbyError::Io(format!("read send file failed: {e}")))?;
            if n == 0 {
                break;
            }
            crc.update(&buf[..n]);
            entry_size = entry_size.saturating_add(n as u64);
            if entry_size > u32::MAX as u64 {
                return Err(NearbyError::FileSafety(
                    "single ZIP32 entry exceeded 4 GiB limit".into(),
                ));
            }
        }
        let crc_val = crc.finalize();
        let size32 = entry_size as u32;
        file.seek(io::SeekFrom::Start(0))
            .map_err(|e| NearbyError::Io(format!("rewind send file failed: {e}")))?;

        // Local File Header (30 + name_len), flags = 0x0800 (UTF-8, exact size & CRC in LFH).
        // Compatible with both non-seeking Android ZipInputStream and Rust `read_zipfile_from_stream`.
        let mut lfh = Vec::with_capacity(30 + name_bytes.len());
        lfh.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        lfh.extend_from_slice(&20u16.to_le_bytes());
        lfh.extend_from_slice(&0x0800u16.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes()); // STORED
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(&crc_val.to_le_bytes());
        lfh.extend_from_slice(&size32.to_le_bytes());
        lfh.extend_from_slice(&size32.to_le_bytes());
        lfh.extend_from_slice(&name_len.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(name_bytes);
        self.write_all_counted(&lfh)?;

        // Pass 2: stream exact `entry_size` bytes into the ZIP payload.
        let mut remaining = entry_size;
        while remaining > 0 {
            if cancel.is_cancelled() {
                return Err(NearbyError::Cancelled);
            }
            let to_read = (remaining as usize).min(buf.len());
            let n = file
                .read(&mut buf[..to_read])
                .map_err(|e| NearbyError::Io(format!("read send file failed: {e}")))?;
            if n == 0 {
                return Err(NearbyError::Io(
                    "source file shrank unexpectedly while streaming".into(),
                ));
            }
            self.write_all_counted(&buf[..n])?;
            remaining -= n as u64;
        }

        self.entries.push(ZipCdEntry {
            name: name_bytes.to_vec(),
            crc32: crc_val,
            size: size32,
            local_header_offset,
        });
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        let cd_offset = u32::try_from(self.offset)
            .map_err(|_| NearbyError::FileSafety("ZIP central directory offset > 4 GiB".into()))?;
        let cd_start = self.offset;
        let entries = std::mem::take(&mut self.entries);
        let entry_count = u16::try_from(entries.len())
            .map_err(|_| NearbyError::FileSafety("too many ZIP entries".into()))?;

        for e in &entries {
            let name_len = e.name.len() as u16;
            let mut cd = Vec::with_capacity(46 + e.name.len());
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x0800u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&e.crc32.to_le_bytes());
            cd.extend_from_slice(&e.size.to_le_bytes());
            cd.extend_from_slice(&e.size.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&e.local_header_offset.to_le_bytes());
            cd.extend_from_slice(&e.name);
            self.write_all_counted(&cd)?;
        }

        let cd_size = u32::try_from(self.offset.saturating_sub(cd_start))
            .map_err(|_| NearbyError::FileSafety("ZIP central directory size > 4 GiB".into()))?;

        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(&0x0605_4b50u32.to_le_bytes());
        eocd[8..10].copy_from_slice(&entry_count.to_le_bytes());
        eocd[10..12].copy_from_slice(&entry_count.to_le_bytes());
        eocd[12..16].copy_from_slice(&cd_size.to_le_bytes());
        eocd[16..20].copy_from_slice(&cd_offset.to_le_bytes());
        self.write_all_counted(&eocd)?;
        self.inner
            .flush()
            .map_err(|e| NearbyError::Io(format!("ZIP flush failed: {e}")))?;
        Ok(())
    }
}

async fn stream_zip_http_response<S: AsyncWrite + Unpin>(
    mut stream: S,
    files: Arc<Vec<StagedSendFile>>,
    cancel: CancellationToken,
    activity: &watch::Sender<()>,
    progress: &AtomicU64,
) -> Result<()> {
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await
        .map_err(|e| NearbyError::Io(format!("HTTP 200 write failed: {e}")))?;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(PIPE_BOUNDED_CHUNKS);
    let cancel_zip = cancel.clone();
    let producer = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut zw = StreamingZipWriter::new(ChannelWriter { tx });
        for f in files.iter() {
            if cancel_zip.is_cancelled() {
                return Err(NearbyError::Cancelled);
            }
            let fd = rustix::fs::openat(
                rustix::fs::CWD,
                &f.path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NONBLOCK,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| NearbyError::FileSafety(format!("open send file failed: {errno}")))?;
            let mut file = File::from(fd);
            let meta = file
                .metadata()
                .map_err(|err| NearbyError::Io(err.to_string()))?;
            if !meta.is_file() || SourceIdentity::from(&meta) != f.identity {
                return Err(NearbyError::FileSafety(
                    "send file changed after selection".into(),
                ));
            }
            zw.write_file_entry(&f.name, &mut file, &cancel_zip)?;
        }
        zw.finish()
    });

    let mut body_bytes = 0u64;
    let mut bytes_since_update = TRANSFER_ACTIVITY_INTERVAL_BYTES;
    while let Some(chunk) = rx.recv().await {
        if cancel.is_cancelled() {
            drop(rx);
            let _ = producer.await;
            return Err(NearbyError::Cancelled);
        }
        if chunk.is_empty() {
            continue;
        }
        let header = format!("{:x}\r\n", chunk.len());
        stream
            .write_all(header.as_bytes())
            .await
            .map_err(|e| NearbyError::Io(format!("chunk header write failed: {e}")))?;
        stream
            .write_all(&chunk)
            .await
            .map_err(|e| NearbyError::Io(format!("chunk body write failed: {e}")))?;
        stream
            .write_all(b"\r\n")
            .await
            .map_err(|e| NearbyError::Io(format!("chunk CRLF write failed: {e}")))?;
        body_bytes += chunk.len() as u64;
        bytes_since_update += chunk.len();
        if bytes_since_update >= TRANSFER_ACTIVITY_INTERVAL_BYTES {
            progress.fetch_max(body_bytes, Ordering::Relaxed);
            activity.send_replace(());
            bytes_since_update = 0;
        }
    }
    progress.fetch_max(body_bytes, Ordering::Relaxed);
    let prod_res = producer
        .await
        .map_err(|e| NearbyError::Io(format!("ZIP producer task panicked: {e}")))?;
    prod_res?;

    stream
        .write_all(b"0\r\n\r\n")
        .await
        .map_err(|e| NearbyError::Io(format!("chunk terminator write failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| NearbyError::Io(format!("chunk flush failed: {e}")))?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::hash_file_streaming;
    use ltk_core::{random_hex_id, CancellationSource};

    #[test]
    fn counting_reader_enforces_compressed_byte_limit() {
        let mut reader = CountingReader {
            inner: io::Cursor::new(vec![7_u8; 128]),
            bytes: 0,
            limit: 64,
        };
        let mut sink = [0_u8; 128];
        let err = match reader.read(&mut sink) {
            Ok(_) => panic!("read past the compressed limit must fail"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn extract_zip_stream_rejects_excessive_entry_count() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "ltk-nearby-zip-cap-{}-{}",
            std::process::id(),
            random_hex_id()?
        ));
        std::fs::create_dir_all(&root).map_err(|e| NearbyError::Io(e.to_string()))?;
        let mut archive = Vec::new();
        for index in 0..=ZIP_MAX_ENTRIES {
            let name = format!("d{index}/");
            let name_bytes = name.as_bytes();
            archive.extend_from_slice(&ZIP_LOCAL_HEADER_SIG.to_le_bytes());
            archive.extend_from_slice(&20u16.to_le_bytes());
            archive.extend_from_slice(&ZIP_FLAG_UTF8.to_le_bytes());
            archive.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u32.to_le_bytes());
            archive.extend_from_slice(&0u32.to_le_bytes());
            archive.extend_from_slice(&0u32.to_le_bytes());
            archive.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(name_bytes);
        }
        let (_, cancel) = CancellationSource::new();
        let result = extract_zip_stream(
            io::Cursor::new(archive),
            &root,
            64 * 1024 * 1024,
            &cancel,
            |_| {},
        );
        assert!(matches!(result, Err(NearbyError::FileSafety(_))));
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn sanitizes_zip_entry_names_and_rejects_traversal() {
        assert_eq!(
            sanitize_zip_entry_name("subdir/测试图片_你好.png")
                .ok()
                .as_deref(),
            Some("测试图片_你好.png")
        );
        assert!(sanitize_zip_entry_name("../etc/passwd").is_err());
        assert!(sanitize_zip_entry_name("/abs/path.txt").is_err());
        assert!(sanitize_zip_entry_name("a\\b.txt").is_err());
        assert!(sanitize_zip_entry_name("a\0b.txt").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn ongoing_download_resets_status_idle_deadline() {
        let (activity, mut progress) = watch::channel(());
        let mut control = futures_util::stream::pending::<Message>();
        let started = tokio::time::Instant::now();
        let mut control_wait =
            std::pin::pin!(next_while_download_active(&mut control, &mut progress));
        tokio::select! {
            result = &mut control_wait => panic!("control ended before download activity: {result:?}"),
            _ = tokio::time::sleep(Duration::from_secs(90)) => activity.send_replace(()),
        }
        assert!(matches!(control_wait.await, Err(NearbyError::Timeout(_))));
        assert_eq!(
            started.elapsed(),
            RECEIVER_IDLE_TIMEOUT + Duration::from_secs(90)
        );
    }

    #[tokio::test]
    async fn loopback_tls_wss_https_zip_transfer_and_rejection() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "ltk-nearby-e2e-{}-{}",
            std::process::id(),
            random_hex_id()?
        ));
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        std::fs::create_dir_all(&src_dir).map_err(|e| NearbyError::Io(e.to_string()))?;
        std::fs::create_dir_all(&dst_dir).map_err(|e| NearbyError::Io(e.to_string()))?;

        let f1 = src_dir.join("hello.txt");
        let f2 = src_dir.join("测试图片_你好.png");
        let f3 = src_dir.join("empty.bin");
        std::fs::write(&f1, b"LinuxToolKit multi-vendor MTA payload!")
            .map_err(|e| NearbyError::Io(e.to_string()))?;
        std::fs::write(&f2, vec![0x5au8; 128 * 1024])
            .map_err(|e| NearbyError::Io(e.to_string()))?;
        std::fs::write(&f3, b"").map_err(|e| NearbyError::Io(e.to_string()))?;

        let (_, sha1) = hash_file_streaming(&f1, 10 * 1024 * 1024)?;
        let (_, sha2) = hash_file_streaming(&f2, 10 * 1024 * 1024)?;
        let (_, sha3) = hash_file_streaming(&f3, 10 * 1024 * 1024)?;

        let staged = stage_files_for_send(&[f1.clone(), f2.clone(), f3.clone()], 10 * 1024 * 1024)?;

        // 0.0.0.0 bind is strictly refused.
        assert!(MtaSenderServer::bind(
            Ipv4Addr::UNSPECIFIED,
            0,
            "LinuxToolKit".into(),
            "task-0".into(),
            staged.clone(),
        )
        .await
        .is_err());

        // 1) Happy path with pinned TLS certificate SHA-256 verification.
        let server = MtaSenderServer::bind(
            Ipv4Addr::LOCALHOST,
            0,
            "LinuxToolKit".into(),
            "task-e2e-1".into(),
            staged.clone(),
        )
        .await?;
        let port = server.local_addr().port();
        let fp = server.cert_fingerprint_sha256().to_string();
        let (_s_src, s_cancel) = CancellationSource::new();
        let (_r_src, r_cancel) = CancellationSource::new();

        let srv_handle = tokio::spawn(server.serve_once(Duration::from_secs(15), s_cancel));
        let written = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&written);
        let outcome = receive_from_p2p_sender_with_progress(
            &ReceiveOptions {
                peer_ip: Ipv4Addr::LOCALHOST,
                port,
                dest_dir: dst_dir.clone(),
                max_total_bytes: 10 * 1024 * 1024,
                tls_policy: TlsPeerPolicy::VerifyPinnedFingerprint(fp),
            },
            &r_cancel,
            |offer| {
                std::future::ready(
                    offer.task_id == "task-e2e-1"
                        && offer.file_count == 3
                        && offer.sender_name == "LinuxToolKit",
                )
            },
            move |bytes| {
                counter.fetch_add(bytes, Ordering::Relaxed);
            },
        )
        .await?;
        let srv_res = srv_handle
            .await
            .map_err(|e| NearbyError::Io(e.to_string()))?;
        srv_res?;

        assert_eq!(outcome.files.len(), 3);
        assert_eq!(written.load(Ordering::Relaxed), outcome.offer.total_bytes);
        assert_eq!(outcome.files[0].final_name, "hello.txt");
        assert_eq!(outcome.files[0].sha256, sha1);
        assert_eq!(outcome.files[1].final_name, "测试图片_你好.png");
        assert_eq!(outcome.files[1].sha256, sha2);
        assert_eq!(outcome.files[2].final_name, "empty.bin");
        assert_eq!(outcome.files[2].size_bytes, 0);
        assert_eq!(outcome.files[2].sha256, sha3);

        // 2) Rejection path writes zero extra files and notifies sender cleanly.
        let server2 = MtaSenderServer::bind(
            Ipv4Addr::LOCALHOST,
            0,
            "LinuxToolKit".into(),
            "task-e2e-reject".into(),
            staged.clone(),
        )
        .await?;
        let port2 = server2.local_addr().port();
        let fp2 = server2.cert_fingerprint_sha256().to_string();
        let (_s2_src, s2_cancel) = CancellationSource::new();
        let srv2 = tokio::spawn(server2.serve_once(Duration::from_secs(15), s2_cancel));
        let rx_res = receive_from_p2p_sender(
            &ReceiveOptions {
                peer_ip: Ipv4Addr::LOCALHOST,
                port: port2,
                dest_dir: dst_dir.clone(),
                max_total_bytes: 10 * 1024 * 1024,
                tls_policy: TlsPeerPolicy::VerifyPinnedFingerprint(fp2),
            },
            &r_cancel,
            |_offer| false,
        )
        .await;
        assert!(matches!(rx_res, Err(NearbyError::Cancelled)));
        let srv2_res = srv2.await.map_err(|e| NearbyError::Io(e.to_string()))?;
        assert!(matches!(srv2_res, Err(NearbyError::Cancelled)));
        assert!(!dst_dir.join("hello (1).txt").exists());

        // Cancellation interrupts an outstanding confirmation without downloading anything.
        let pending = MtaSenderServer::bind(
            Ipv4Addr::LOCALHOST,
            0,
            "LinuxToolKit".into(),
            "task-e2e-cancel".into(),
            staged.clone(),
        )
        .await?;
        let (_server_source, server_cancel) = CancellationSource::new();
        let (source, cancel) = CancellationSource::new();
        let opts = ReceiveOptions {
            peer_ip: Ipv4Addr::LOCALHOST,
            port: pending.local_addr().port(),
            dest_dir: dst_dir.clone(),
            max_total_bytes: 10 * 1024 * 1024,
            tls_policy: TlsPeerPolicy::VerifyPinnedFingerprint(
                pending.cert_fingerprint_sha256().to_owned(),
            ),
        };
        let server_task = tokio::spawn(pending.serve_once(Duration::from_secs(15), server_cancel));
        let outcome = tokio::time::timeout(
            Duration::from_secs(3),
            receive_from_p2p_sender_with_confirmation(&opts, &cancel, |_| {
                source.cancel();
                std::future::pending()
            }),
        )
        .await;
        assert!(matches!(outcome, Ok(Err(NearbyError::Cancelled))));
        assert!(matches!(server_task.await, Ok(Err(NearbyError::Cancelled))));
        assert!(!dst_dir.join("hello (1).txt").exists());

        // Cancellation wakes the sender even when nobody connects to its listener.
        let idle = MtaSenderServer::bind(
            Ipv4Addr::LOCALHOST,
            0,
            "LinuxToolKit".into(),
            "task-e2e-idle".into(),
            staged,
        )
        .await?;
        let idle_addr = idle.local_addr();
        let (source, cancel) = CancellationSource::new();
        let (outcome, ()) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(3),
                idle.serve_once(Duration::from_secs(15), cancel)
            ),
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                source.cancel();
            },
        );
        assert!(matches!(outcome, Ok(Err(NearbyError::Cancelled))));
        assert!(TcpStream::connect(idle_addr).await.is_err());

        // 3) Unapproved self-signed TLS policy is refused before opening any socket.
        let unapproved = receive_from_p2p_sender(
            &ReceiveOptions {
                peer_ip: Ipv4Addr::LOCALHOST,
                port: 1,
                dest_dir: dst_dir.clone(),
                max_total_bytes: 1024,
                tls_policy: TlsPeerPolicy::SessionIsolatedSelfSigned {
                    approved_for_session: false,
                },
            },
            &r_cancel,
            |_| true,
        )
        .await;
        assert!(matches!(unapproved, Err(NearbyError::Security(_))));

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    fn crc32_of(data: &[u8]) -> u32 {
        let mut crc = Crc32::new();
        crc.update(data);
        crc.finalize()
    }

    /// Builds an entry exactly like Android/Java `ZipOutputStream`: local header flag bit 3
    /// (data descriptor), zero CRC/sizes, DEFLATE payload, then a signed data descriptor.
    fn append_android_zip_entry(out: &mut Vec<u8>, name: &str, data: &[u8]) -> Result<()> {
        let name_bytes = name.as_bytes();
        out.extend_from_slice(&ZIP_LOCAL_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0808u16.to_le_bytes()); // UTF-8 | data descriptor
        out.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);

        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder
            .write_all(data)
            .map_err(|e| NearbyError::Io(format!("test deflate write: {e}")))?;
        let compressed = encoder
            .finish()
            .map_err(|e| NearbyError::Io(format!("test deflate finish: {e}")))?;
        out.extend_from_slice(&compressed);
        out.extend_from_slice(&ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes());
        out.extend_from_slice(&crc32_of(data).to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        Ok(())
    }

    #[test]
    fn extracts_android_deflate_zip_with_data_descriptors() -> Result<()> {
        let dst_dir = std::env::temp_dir().join(format!(
            "ltk-nearby-zipdd-{}-{}",
            std::process::id(),
            random_hex_id()?
        ));
        std::fs::create_dir_all(&dst_dir).map_err(|e| NearbyError::Io(e.to_string()))?;

        let big: Vec<u8> = (0..200_000u32).map(|i| ((i % 251) as u8) ^ 0x5a).collect();
        let empty: &[u8] = b"";
        let mut archive = Vec::new();
        append_android_zip_entry(&mut archive, "0/测试图片_你好.bin", &big)?;
        append_android_zip_entry(&mut archive, "1/empty.txt", empty)?;
        append_android_zip_entry(&mut archive, "2/empty.dat", empty)?;
        // Trailing central directory signature (reader stops before parsing CD records).
        archive.extend_from_slice(&ZIP_CENTRAL_DIR_SIG.to_le_bytes());
        archive.extend_from_slice(&[0u8; 42]);
        archive.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        archive.extend_from_slice(&[0u8; 18]);

        let (_src, cancel) = CancellationSource::new();
        let receipts =
            extract_zip_stream(&archive[..], &dst_dir, 10 * 1024 * 1024, &cancel, |_| {})?;
        assert_eq!(receipts.len(), 3);
        assert_eq!(receipts[0].final_name, "测试图片_你好.bin");
        assert_eq!(receipts[0].size_bytes, big.len() as u64);
        let rec_big =
            std::fs::read(&receipts[0].final_path).map_err(|e| NearbyError::Io(e.to_string()))?;
        assert_eq!(rec_big, big);
        assert_eq!(receipts[1].final_name, "empty.txt");
        assert_eq!(receipts[1].size_bytes, 0);
        assert_eq!(receipts[2].final_name, "empty.dat");
        assert_eq!(receipts[2].size_bytes, 0);

        // Known CRC-32 test vector for the table-driven implementation.
        assert_eq!(crc32_of(b"123456789"), 0xcbf4_3926);

        // Handle a STORED (uncompressed) entry with a signed data descriptor too.
        let dst_stored = dst_dir.join("stored");
        std::fs::create_dir_all(&dst_stored).map_err(|e| NearbyError::Io(e.to_string()))?;
        let mut stored_data = b"stored-direct-".to_vec();
        // Embed a fake descriptor-looking sequence inside the payload to exercise rescanning.
        stored_data.extend_from_slice(&ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes());
        stored_data.extend_from_slice(&[
            0xde, 0xad, 0xbe, 0xef, 0x08, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
        ]);
        stored_data.extend_from_slice(b"-tail");
        let mut stored_archive = Vec::new();
        {
            let name = b"0/stored.bin";
            stored_archive.extend_from_slice(&ZIP_LOCAL_HEADER_SIG.to_le_bytes());
            stored_archive.extend_from_slice(&20u16.to_le_bytes());
            stored_archive.extend_from_slice(&0x0808u16.to_le_bytes());
            stored_archive.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
            stored_archive.extend_from_slice(&0u16.to_le_bytes());
            stored_archive.extend_from_slice(&0u16.to_le_bytes());
            stored_archive.extend_from_slice(&0u32.to_le_bytes());
            stored_archive.extend_from_slice(&0u32.to_le_bytes());
            stored_archive.extend_from_slice(&0u32.to_le_bytes());
            stored_archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
            stored_archive.extend_from_slice(&0u16.to_le_bytes());
            stored_archive.extend_from_slice(name);
            stored_archive.extend_from_slice(&stored_data);
            stored_archive.extend_from_slice(&ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes());
            stored_archive.extend_from_slice(&crc32_of(&stored_data).to_le_bytes());
            stored_archive.extend_from_slice(&(stored_data.len() as u32).to_le_bytes());
            stored_archive.extend_from_slice(&(stored_data.len() as u32).to_le_bytes());
        }
        let stored_receipts = extract_zip_stream(
            &stored_archive[..],
            &dst_stored,
            1024 * 1024,
            &cancel,
            |_| {},
        )?;
        assert_eq!(stored_receipts.len(), 1);
        assert_eq!(stored_receipts[0].size_bytes, stored_data.len() as u64);
        let back = std::fs::read(&stored_receipts[0].final_path)
            .map_err(|e| NearbyError::Io(e.to_string()))?;
        assert_eq!(back, stored_data);

        // Corrupting the descriptor CRC-32 must fail closed and leave no published file.
        let dst_bad = dst_dir.join("bad");
        std::fs::create_dir_all(&dst_bad).map_err(|e| NearbyError::Io(e.to_string()))?;
        let mut corrupt = Vec::new();
        append_android_zip_entry(&mut corrupt, "0/corrupt.bin", &big)?;
        let sig_pos = corrupt
            .windows(4)
            .rposition(|w| w == ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes())
            .ok_or_else(|| NearbyError::Protocol("missing descriptor in test archive".into()))?;
        corrupt[sig_pos + 4] ^= 0xff;
        let bad_res = extract_zip_stream(&corrupt[..], &dst_bad, 10 * 1024 * 1024, &cancel, |_| {});
        assert!(bad_res.is_err());
        let published: Vec<_> = std::fs::read_dir(&dst_bad)
            .map_err(|e| NearbyError::Io(e.to_string()))?
            .filter_map(|e| e.ok())
            .collect();
        assert!(published.is_empty(), "corrupt entry must not stay on disk");

        let _ = std::fs::remove_dir_all(&dst_dir);
        Ok(())
    }

    #[test]
    fn http_status_line_check_requires_exact_200_token() {
        assert!(is_http_200_status("HTTP/1.1 200 OK"));
        assert!(is_http_200_status("HTTP/1.0 200"));
        assert!(is_http_200_status("HTTP/1.1 200"));
        assert!(!is_http_200_status("HTTP/1.1 404 Not Found 200"));
        assert!(!is_http_200_status("HTTP/1.1 403 200"));
        assert!(!is_http_200_status("HTTP/1.1 2000 OK"));
        assert!(!is_http_200_status("BAD 200 OK"));
        assert!(!is_http_200_status(""));
    }

    #[test]
    fn extract_zip_stream_cleans_partial_batch_without_touching_existing_files() -> Result<()> {
        let dst_dir = std::env::temp_dir().join(format!(
            "ltk-nearby-partial-{}-{}",
            std::process::id(),
            random_hex_id()?
        ));
        std::fs::create_dir_all(&dst_dir).map_err(|e| NearbyError::Io(e.to_string()))?;
        let pre_existing = dst_dir.join("keep.txt");
        std::fs::write(&pre_existing, b"keep-me").map_err(|e| NearbyError::Io(e.to_string()))?;

        let mut archive = Vec::new();
        append_android_zip_entry(&mut archive, "0/first.txt", b"hello")?;
        append_android_zip_entry(&mut archive, "1/second.txt", b"world")?;
        // Corrupt the second entry's descriptor CRC-32 so the batch fails after publishing first.txt.
        let sig_pos = archive
            .windows(4)
            .rposition(|w| w == ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes())
            .ok_or_else(|| NearbyError::Protocol("missing descriptor in test archive".into()))?;
        archive[sig_pos + 4] ^= 0xff;

        let (_src, cancel) = CancellationSource::new();
        assert!(extract_zip_stream(&archive[..], &dst_dir, 1024 * 1024, &cancel, |_| {}).is_err());
        assert!(!dst_dir.join("first.txt").exists());
        assert!(!dst_dir.join("second.txt").exists());
        assert_eq!(
            std::fs::read(&pre_existing).map_err(|e| NearbyError::Io(e.to_string()))?,
            b"keep-me"
        );

        let _ = std::fs::remove_dir_all(&dst_dir);
        Ok(())
    }

    #[test]
    fn extract_zip_stream_rejects_mismatched_descriptor_compressed_size() -> Result<()> {
        let dst_dir = std::env::temp_dir().join(format!(
            "ltk-nearby-compdesc-{}-{}",
            std::process::id(),
            random_hex_id()?
        ));
        std::fs::create_dir_all(&dst_dir).map_err(|e| NearbyError::Io(e.to_string()))?;

        let mut archive = Vec::new();
        append_android_zip_entry(&mut archive, "0/entry.bin", b"payload-data-for-comp-check")?;
        let sig_pos = archive
            .windows(4)
            .rposition(|w| w == ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes())
            .ok_or_else(|| NearbyError::Protocol("missing descriptor in test archive".into()))?;
        // Descriptor layout: sig (4) + crc (4) + compressed_size (4) + uncompressed_size (4).
        archive[sig_pos + 8] ^= 0x01;

        let (_src, cancel) = CancellationSource::new();
        let res = extract_zip_stream(&archive[..], &dst_dir, 1024 * 1024, &cancel, |_| {});
        assert!(matches!(res, Err(NearbyError::FileSafety(_))));
        assert!(!dst_dir.join("entry.bin").exists());

        let _ = std::fs::remove_dir_all(&dst_dir);
        Ok(())
    }
}
