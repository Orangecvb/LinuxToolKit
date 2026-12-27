//! Bounded streaming file receiver/sender with SHA-256 verification and atomic non-overwrite publish.

use crate::error::{NearbyError, Result};
use ltk_core::module::CancellationToken;
use ltk_core::random_hex_id;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

/// Streaming chunk buffer size (64 KiB).
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum permitted archive expansion ratio (anti zip-bomb guard).
pub const MAX_ARCHIVE_EXPANSION_RATIO: u64 = 100;

/// Maximum safe filename length in UTF-8 bytes.
pub const MAX_FILENAME_BYTES: usize = 240;

/// Snapshot of active or completed transfer progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProgress {
    /// Bytes processed so far.
    pub bytes_done: u64,
    /// Total expected bytes.
    pub total_bytes: u64,
    /// Instantaneous/average throughput in bytes per second.
    pub bytes_per_sec: u64,
    /// Estimated remaining seconds when computable.
    pub eta_secs: Option<u64>,
    /// Percentage complete (0..=100).
    pub percent: u8,
}

/// Receipt produced after a file is atomically published into the download directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedFileReceipt {
    /// Final published filename (never contains directory separators).
    pub final_name: String,
    /// Final published path on disk.
    pub final_path: PathBuf,
    /// Exact bytes written.
    pub size_bytes: u64,
    /// Lowercase SHA-256 hex digest computed while streaming.
    pub sha256: String,
    /// Whether the digest matched a sender-declared SHA-256 (when supplied).
    pub checksum_verified: bool,
}

/// Validates and normalizes an incoming filename into a safe single path segment.
///
/// Rejects empty strings, NUL/control characters, `.` / `..`, path separators, absolute paths,
/// and excessive byte lengths. Preserves Unicode / Chinese characters.
pub fn validate_safe_filename(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.len() > MAX_FILENAME_BYTES {
        return Err(NearbyError::FileSafety(format!(
            "incoming filename length {} out of bounds (1..={MAX_FILENAME_BYTES})",
            raw.len()
        )));
    }
    if raw
        .chars()
        .any(|c| c == '\0' || c.is_control() || c == '/' || c == '\\')
    {
        return Err(NearbyError::FileSafety(
            "incoming filename contains disallowed path separator or control character".into(),
        ));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(NearbyError::FileSafety(
            "incoming filename must not be absolute".into(),
        ));
    }
    let mut comps = path.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(raw.to_string()),
        _ => Err(NearbyError::FileSafety(
            "incoming filename must be a single normal path segment".into(),
        )),
    }
}

/// Rejects archive entries that would exceed the configured expansion ratio or total quota.
pub fn validate_archive_expansion(
    compressed_bytes: u64,
    uncompressed_bytes: u64,
    max_total_bytes: u64,
) -> Result<()> {
    if uncompressed_bytes > max_total_bytes {
        return Err(NearbyError::FileSafety(format!(
            "expanded archive size {uncompressed_bytes} exceeds quota {max_total_bytes}"
        )));
    }
    let allowed = compressed_bytes
        .max(1)
        .saturating_mul(MAX_ARCHIVE_EXPANSION_RATIO);
    if uncompressed_bytes > allowed && uncompressed_bytes > 1024 * 1024 {
        return Err(NearbyError::FileSafety(
            "archive expansion ratio exceeds safety limit (possible zip bomb)".into(),
        ));
    }
    Ok(())
}

/// Computes SHA-256 of a local regular file using `O_NOFOLLOW` and bounded streaming reads.
pub fn hash_file_streaming(path: &Path, max_bytes: u64) -> Result<(u64, String)> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| NearbyError::FileSafety(format!("cannot stat file: {err}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(NearbyError::FileSafety(
            "refusing to read symlink or non-regular file".into(),
        ));
    }
    if meta.len() > max_bytes {
        return Err(NearbyError::FileSafety(format!(
            "file size {} exceeds maximum allowed {max_bytes}",
            meta.len()
        )));
    }
    let fd = rustix::fs::openat(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|errno| NearbyError::FileSafety(format!("open failed: {errno}")))?;
    let mut file = File::from(fd);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| NearbyError::Io(format!("read failed: {err}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(NearbyError::FileSafety(
                "file grew past maximum allowed size while reading".into(),
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok((total, hex_digest(hasher.finalize())))
}

/// Parameters controlling an atomic streaming receive operation.
#[derive(Debug, Clone)]
pub struct ReceiveTarget<'a> {
    /// Existing real (non-symlink) download directory.
    pub dest_dir: &'a Path,
    /// Untrusted incoming filename (validated before use).
    pub raw_name: &'a str,
    /// Declared exact byte length.
    pub expected_size: u64,
    /// Configured maximum single-file size quota.
    pub max_file_bytes: u64,
    /// Optional sender-declared SHA-256 hex digest.
    pub expected_sha256: Option<&'a str>,
}

/// Streams `reader` into a private temporary file inside `dest_dir` when exact entry size is not
/// known in advance (such as streaming ZIP entries using data descriptors), while strictly enforcing
/// `max_file_bytes`, cancellation, `0o600` permissions, and race-free non-overwrite publish.
pub fn receive_unknown_size_stream_atomic<R: Read, F: FnMut(u64)>(
    dest_dir: &Path,
    raw_name: &str,
    max_file_bytes: u64,
    cancel: &CancellationToken,
    mut reader: R,
    mut on_chunk: F,
) -> Result<ReceivedFileReceipt> {
    let safe_name = validate_safe_filename(raw_name)?;
    let dir_meta = fs::symlink_metadata(dest_dir)
        .map_err(|err| NearbyError::FileSafety(format!("download dir unavailable: {err}")))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(NearbyError::FileSafety(
            "download destination must be a real directory (not a symlink)".into(),
        ));
    }

    let nonce = random_hex_id()?;
    let tmp_path = dest_dir.join(format!(".ltk-nearby-{nonce}.part"));
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|err| NearbyError::Io(format!("failed to create temp file: {err}")))?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut written = 0u64;

    let stream_res = (|| -> Result<()> {
        loop {
            if cancel.is_cancelled() {
                return Err(NearbyError::Cancelled);
            }
            let n = reader
                .read(&mut buf)
                .map_err(|err| NearbyError::Io(format!("stream read error: {err}")))?;
            if n == 0 {
                break;
            }
            written = written.saturating_add(n as u64);
            if written > max_file_bytes {
                return Err(NearbyError::FileSafety(format!(
                    "incoming stream exceeded maximum file size {max_file_bytes}"
                )));
            }
            tmp_file
                .write_all(&buf[..n])
                .map_err(|err| NearbyError::Io(format!("temp write error: {err}")))?;
            hasher.update(&buf[..n]);
            on_chunk(n as u64);
        }
        tmp_file
            .sync_all()
            .map_err(|err| NearbyError::Io(format!("temp fsync failed: {err}")))?;
        Ok(())
    })();

    drop(tmp_file);
    if let Err(err) = stream_res {
        if let Err(rm_err) = fs::remove_file(&tmp_path) {
            tracing::warn!(error = %rm_err, "failed to remove temporary staging file");
        }
        return Err(err);
    }

    let actual_sha = hex_digest(hasher.finalize());
    let (final_name, final_path) = match publish_no_overwrite(&tmp_path, dest_dir, &safe_name) {
        Ok(pair) => pair,
        Err(err) => {
            if let Err(rm_err) = fs::remove_file(&tmp_path) {
                tracing::warn!(error = %rm_err, "failed to remove temporary staging file");
            }
            return Err(err);
        }
    };
    if let Err(rm_err) = fs::remove_file(&tmp_path) {
        tracing::warn!(error = %rm_err, "failed to remove temporary staging file");
    }
    if let Ok(dir) = File::open(dest_dir) {
        let _ = dir.sync_all();
    }

    Ok(ReceivedFileReceipt {
        final_name,
        final_path,
        size_bytes: written,
        sha256: actual_sha,
        checksum_verified: false,
    })
}

/// Streams `reader` into a private temporary file inside `target.dest_dir`, verifies exact length
/// and optional SHA-256, checks cancellation, and atomically publishes without overwriting existing files.
///
/// Cleans up the temporary file on every error or cancellation path. Received files are created
/// with mode `0o600` (never executable).
pub fn receive_stream_atomic<R: Read, F: FnMut(TransferProgress)>(
    target: &ReceiveTarget<'_>,
    cancel: &CancellationToken,
    mut reader: R,
    mut on_progress: F,
) -> Result<ReceivedFileReceipt> {
    let dest_dir = target.dest_dir;
    let raw_name = target.raw_name;
    let expected_size = target.expected_size;
    let max_file_bytes = target.max_file_bytes;
    let expected_sha256 = target.expected_sha256;
    let safe_name = validate_safe_filename(raw_name)?;
    if expected_size > max_file_bytes {
        return Err(NearbyError::FileSafety(format!(
            "declared file size {expected_size} exceeds limit {max_file_bytes}"
        )));
    }
    let dir_meta = fs::symlink_metadata(dest_dir)
        .map_err(|err| NearbyError::FileSafety(format!("download dir unavailable: {err}")))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(NearbyError::FileSafety(
            "download destination must be a real directory (not a symlink)".into(),
        ));
    }

    let nonce = random_hex_id()?;
    let tmp_path = dest_dir.join(format!(".ltk-nearby-{nonce}.part"));
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|err| NearbyError::Io(format!("failed to create temp file: {err}")))?;

    let started = Instant::now();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut written = 0u64;

    let stream_res = (|| -> Result<()> {
        loop {
            if cancel.is_cancelled() {
                return Err(NearbyError::Cancelled);
            }
            let n = reader
                .read(&mut buf)
                .map_err(|err| NearbyError::Io(format!("stream read error: {err}")))?;
            if n == 0 {
                break;
            }
            written = written.saturating_add(n as u64);
            if written > max_file_bytes || written > expected_size {
                return Err(NearbyError::FileSafety(
                    "incoming stream exceeded declared or maximum file size".into(),
                ));
            }
            tmp_file
                .write_all(&buf[..n])
                .map_err(|err| NearbyError::Io(format!("temp write error: {err}")))?;
            hasher.update(&buf[..n]);

            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            let bps = (written as f64 / elapsed) as u64;
            let eta_secs = if bps > 0 && expected_size >= written {
                Some((expected_size - written) / bps)
            } else {
                None
            };
            let percent = written
                .saturating_mul(100)
                .checked_div(expected_size)
                .unwrap_or(100)
                .min(100) as u8;
            on_progress(TransferProgress {
                bytes_done: written,
                total_bytes: expected_size,
                bytes_per_sec: bps,
                eta_secs,
                percent,
            });
        }
        if written != expected_size {
            return Err(NearbyError::Protocol(format!(
                "truncated incoming file: expected {expected_size} bytes, got {written}"
            )));
        }
        tmp_file
            .sync_all()
            .map_err(|err| NearbyError::Io(format!("temp fsync failed: {err}")))?;
        Ok(())
    })();

    drop(tmp_file);
    if let Err(err) = stream_res {
        if let Err(err) = fs::remove_file(&tmp_path) {
            tracing::warn!(error = %err, "failed to remove temporary hardlink staging file");
        }
        return Err(err);
    }

    let actual_sha = hex_digest(hasher.finalize());
    let mut checksum_verified = false;
    if let Some(expected) = expected_sha256 {
        if !expected.eq_ignore_ascii_case(&actual_sha) {
            if let Err(err) = fs::remove_file(&tmp_path) {
                tracing::warn!(error = %err, "failed to remove temporary hardlink staging file");
            }
            return Err(NearbyError::Security(
                "SHA-256 checksum mismatch on received file".into(),
            ));
        }
        checksum_verified = true;
    }

    // Publish atomically without ever overwriting an existing destination file.
    // `hard_link` fails with EEXIST if the target already exists (race-free non-overwrite).
    let (final_name, final_path) = match publish_no_overwrite(&tmp_path, dest_dir, &safe_name) {
        Ok(pair) => pair,
        Err(err) => {
            if let Err(err) = fs::remove_file(&tmp_path) {
                tracing::warn!(error = %err, "failed to remove temporary hardlink staging file");
            }
            return Err(err);
        }
    };
    if let Err(err) = fs::remove_file(&tmp_path) {
        tracing::warn!(error = %err, "failed to remove temporary hardlink staging file");
    }

    if let Ok(dir) = File::open(dest_dir) {
        let _ = dir.sync_all();
    }

    Ok(ReceivedFileReceipt {
        final_name,
        final_path,
        size_bytes: written,
        sha256: actual_sha,
        checksum_verified,
    })
}

fn publish_no_overwrite(
    tmp_path: &Path,
    dest_dir: &Path,
    safe_name: &str,
) -> Result<(String, PathBuf)> {
    let (stem, ext) = split_stem_ext(safe_name);
    for attempt in 0u32..=999 {
        let candidate_name = if attempt == 0 {
            safe_name.to_string()
        } else if ext.is_empty() {
            format!("{stem} ({attempt})")
        } else {
            format!("{stem} ({attempt}).{ext}")
        };
        let target = dest_dir.join(&candidate_name);
        match fs::hard_link(tmp_path, &target) {
            Ok(()) => return Ok((candidate_name, target)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(NearbyError::Io(format!(
                    "failed to publish received file without overwrite: {err}"
                )));
            }
        }
    }
    Err(NearbyError::FileSafety(
        "too many conflicting filenames in download directory".into(),
    ))
}

fn split_stem_ext(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, ext),
        _ => (name, ""),
    }
}

fn hex_digest(digest: impl AsRef<[u8]>) -> String {
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::CancellationSource;
    use std::io::Cursor;

    #[test]
    fn rejects_traversal_and_handles_unicode_duplicate_and_zero_byte() -> Result<()> {
        assert!(validate_safe_filename("../escape").is_err());
        assert!(validate_safe_filename("/etc/passwd").is_err());
        assert!(validate_safe_filename("a/b.txt").is_err());
        assert!(validate_safe_filename("a\0b").is_err());
        assert_eq!(validate_safe_filename("照片_测试.png")?, "照片_测试.png");
        assert!(validate_archive_expansion(1024, 500 * 1024 * 1024, 1024 * 1024 * 1024).is_err());

        let dir = std::env::temp_dir().join(format!(
            "ltk-nearby-tx-{}-{}",
            std::process::id(),
            random_hex_id()?
        ));
        fs::create_dir_all(&dir).map_err(|e| NearbyError::Io(e.to_string()))?;

        let (_src, cancel) = CancellationSource::new();
        let data = b"hello multi-vendor MTA!";
        let r1 = receive_stream_atomic(
            &ReceiveTarget {
                dest_dir: &dir,
                raw_name: "测试文件.txt",
                expected_size: data.len() as u64,
                max_file_bytes: 1024,
                expected_sha256: None,
            },
            &cancel,
            Cursor::new(data),
            |_| {},
        )?;
        let r2 = receive_stream_atomic(
            &ReceiveTarget {
                dest_dir: &dir,
                raw_name: "测试文件.txt",
                expected_size: data.len() as u64,
                max_file_bytes: 1024,
                expected_sha256: Some(&r1.sha256),
            },
            &cancel,
            Cursor::new(data),
            |_| {},
        )?;
        let r0 = receive_stream_atomic(
            &ReceiveTarget {
                dest_dir: &dir,
                raw_name: "empty.bin",
                expected_size: 0,
                max_file_bytes: 1024,
                expected_sha256: None,
            },
            &cancel,
            Cursor::new(b""),
            |_| {},
        )?;
        assert_eq!(r1.final_name, "测试文件.txt");
        assert_eq!(r2.final_name, "测试文件 (1).txt");
        assert!(r2.checksum_verified);
        assert_eq!(r1.sha256, r2.sha256);
        assert_eq!(r0.size_bytes, 0);

        // Wrong checksum removes temp file and never publishes.
        assert!(receive_stream_atomic(
            &ReceiveTarget {
                dest_dir: &dir,
                raw_name: "bad.bin",
                expected_size: 4,
                max_file_bytes: 1024,
                expected_sha256: Some(&"0".repeat(64)),
            },
            &cancel,
            Cursor::new(b"abcd"),
            |_| {},
        )
        .is_err());
        assert!(!dir.join("bad.bin").exists());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
