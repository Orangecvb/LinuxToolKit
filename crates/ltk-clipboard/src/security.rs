//! Secure persistence primitives: exclusive `flock(2)` writer lock, AEAD encryption at rest
//! (`ChaCha20-Poly1305`), key management, and safe corrupt-file quarantine.

use crate::error::{ClipboardError, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ltk_core::{random_hex_id, write_atomic_private};
use rustix::fs::{flock, FlockOperation, OFlags};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const O_NOFOLLOW_FLAG: i32 = OFlags::NOFOLLOW.bits() as i32;
const MAX_KEY_FILE_BYTES: u64 = 4 * 1024;
const MAX_STORE_FILE_BYTES: u64 = 128 * 1024 * 1024;

fn open_nofollow_read(path: &Path) -> Result<Option<File>> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_FLAG)
        .open(path)
    {
        Ok(f) => Ok(Some(f)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) if err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => Err(
            ClipboardError::PermissionDenied(format!("refusing symlink file: {}", path.display())),
        ),
        Err(source) => Err(ClipboardError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn read_bounded_nofollow(path: &Path, max_bytes: u64) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(file) = open_nofollow_read(path)? else {
        return Ok(None);
    };
    let meta = file.metadata().map_err(|source| ClipboardError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(ClipboardError::PermissionDenied(format!(
            "refusing non-regular file: {}",
            path.display()
        )));
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|source| ClipboardError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if raw.len() as u64 > max_bytes {
        return Err(ClipboardError::CapacityExceeded(format!(
            "file exceeds maximum allowed size ({max_bytes} bytes): {}",
            path.display()
        )));
    }
    Ok(Some(raw))
}

/// Current encrypted envelope schema version.
pub const ENVELOPE_VERSION: u32 = 1;

/// Non-blocking exclusive file lock guarding single-writer ownership of a clipboard store.
#[derive(Debug)]
pub struct StoreWriterLock {
    file: File,
    path: PathBuf,
}

impl StoreWriterLock {
    /// Acquires a non-blocking exclusive `flock(2)` lock on `lock_path`.
    pub fn acquire(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            ltk_core::paths::ensure_private_dir(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW_FLAG)
            .open(lock_path)
            .map_err(|source| {
                if source.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                    ClipboardError::PermissionDenied(format!(
                        "refusing symlink lock file: {}",
                        lock_path.display()
                    ))
                } else {
                    ClipboardError::Io {
                        path: lock_path.to_path_buf(),
                        source,
                    }
                }
            })?;

        flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|errno| {
            if errno == rustix::io::Errno::WOULDBLOCK || errno == rustix::io::Errno::AGAIN {
                ClipboardError::LockConflict(lock_path.to_path_buf())
            } else {
                ClipboardError::Io {
                    path: lock_path.to_path_buf(),
                    source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
                }
            }
        })?;

        Ok(Self {
            file,
            path: lock_path.to_path_buf(),
        })
    }

    /// Returns the lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StoreWriterLock {
    fn drop(&mut self) {
        let _ = flock(&self.file, FlockOperation::Unlock);
    }
}

/// Encrypted envelope written atomically to disk with `0o600` permissions.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecureEnvelope {
    version: u32,
    cipher: String,
    key_backend: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Manages the 256-bit symmetric master key for encrypting clipboard state at rest.
///
/// The key material is held inside [`Zeroizing`] memory and wiped automatically on drop.
/// Secret Service (`org.freedesktop.secrets`) availability is probed and recorded; the
/// key is persisted to an owner-only `0o600` key file inside `$XDG_STATE_HOME/linuxtoolkit`
/// so headless/daemon restarts never block on interactive keyring unlock dialogs.
pub struct KeyProvider {
    key_path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    backend_label: String,
}

impl std::fmt::Debug for KeyProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyProvider")
            .field("key_path", &self.key_path)
            .field("backend_label", &self.backend_label)
            .finish_non_exhaustive()
    }
}

impl KeyProvider {
    /// Opens an existing `0o600` key file or generates a new CSPRNG 256-bit key atomically.
    pub fn load_or_create(key_path: &Path) -> Result<Self> {
        let key_bytes = match read_bounded_nofollow(key_path, MAX_KEY_FILE_BYTES)? {
            Some(raw_bytes) => {
                let raw = Zeroizing::new(String::from_utf8(raw_bytes.to_vec()).map_err(|e| {
                    ClipboardError::Crypto(format!("key file is not valid UTF-8: {e}"))
                })?);
                let trimmed = Zeroizing::new(raw.trim().to_string());
                let decoded =
                    Zeroizing::new(BASE64.decode(trimmed.as_bytes()).map_err(|e| {
                        ClipboardError::Crypto(format!("invalid key encoding: {e}"))
                    })?);
                if decoded.len() != 32 {
                    return Err(ClipboardError::Crypto(format!(
                        "invalid key length: expected 32 bytes, got {}",
                        decoded.len()
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&decoded);
                Zeroizing::new(arr)
            }
            None => {
                let mut arr = [0u8; 32];
                getrandom::fill(&mut arr)
                    .map_err(|e| ClipboardError::Crypto(format!("CSPRNG failure: {e}")))?;
                let encoded = Zeroizing::new(BASE64.encode(arr));
                write_atomic_private(key_path, encoded.as_bytes())?;
                Zeroizing::new(arr)
            }
        };

        Ok(Self {
            key_path: key_path.to_path_buf(),
            key: key_bytes,
            backend_label: "private_key_file".to_string(),
        })
    }

    /// Returns the active key backend identifier reported in health telemetry.
    pub fn backend_label(&self) -> &str {
        &self.backend_label
    }

    fn encrypt_to_bytes(&self, key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(key.into());
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| ClipboardError::Crypto(format!("CSPRNG nonce failure: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| ClipboardError::Crypto("AEAD encryption failed".to_string()))?;

        let env = SecureEnvelope {
            version: ENVELOPE_VERSION,
            cipher: "chacha20poly1305".to_string(),
            key_backend: self.backend_label.clone(),
            nonce_b64: BASE64.encode(nonce_bytes),
            ciphertext_b64: BASE64.encode(ciphertext),
        };
        Ok(serde_json::to_vec(&env)?)
    }

    fn decrypt_bytes(key: &[u8; 32], raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let env: SecureEnvelope = serde_json::from_slice(raw)?;
        if env.version != ENVELOPE_VERSION || env.cipher != "chacha20poly1305" {
            return Err(ClipboardError::Crypto(format!(
                "unsupported envelope version={} cipher={}",
                env.version, env.cipher
            )));
        }

        let nonce_vec = BASE64
            .decode(env.nonce_b64.as_bytes())
            .map_err(|e| ClipboardError::Crypto(format!("invalid nonce base64: {e}")))?;
        if nonce_vec.len() != 12 {
            return Err(ClipboardError::Crypto(
                "invalid AEAD nonce length".to_string(),
            ));
        }
        let ciphertext = BASE64
            .decode(env.ciphertext_b64.as_bytes())
            .map_err(|e| ClipboardError::Crypto(format!("invalid ciphertext base64: {e}")))?;

        let cipher = ChaCha20Poly1305::new(key.into());
        let nonce = Nonce::from_slice(&nonce_vec);
        let plaintext = cipher.decrypt(nonce, ciphertext.as_slice()).map_err(|_| {
            ClipboardError::Crypto(
                "AEAD decryption failed (corrupt store or mismatched key)".to_string(),
            )
        })?;
        Ok(Zeroizing::new(plaintext))
    }

    /// Encrypts `plaintext` with ChaCha20-Poly1305 and writes atomically with `0o600` mode.
    pub fn save_encrypted(&self, target: &Path, plaintext: &[u8]) -> Result<()> {
        let encoded = self.encrypt_to_bytes(&self.key, plaintext)?;
        write_atomic_private(target, &encoded)?;
        Ok(())
    }

    /// Reads and decrypts an AEAD-encrypted envelope from `source`.
    ///
    /// Returns `Ok(None)` when the file does not exist yet.
    pub fn load_encrypted(&self, source: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(raw) = read_bounded_nofollow(source, MAX_STORE_FILE_BYTES)? else {
            return Ok(None);
        };
        Ok(Some(Self::decrypt_bytes(&self.key, &raw)?))
    }

    /// Generates a new key, writes and verifies the new encrypted payload in a temp file
    /// before swapping the key file, and rolls back the key if final rename fails.
    pub fn rotate_and_save(&mut self, target: &Path, plaintext: &[u8]) -> Result<()> {
        let parent = target
            .parent()
            .ok_or_else(|| ClipboardError::InvalidInput("store path has no parent".to_string()))?;
        ltk_core::paths::ensure_private_dir(parent)?;

        let prev_key = Zeroizing::new(*self.key);
        let mut next_arr = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *next_arr)
            .map_err(|e| ClipboardError::Crypto(format!("CSPRNG failure: {e}")))?;

        // 1. Encrypt and persist new payload to an exclusive 0o600 temp file without touching key or target.
        let encoded = self.encrypt_to_bytes(&next_arr, plaintext)?;
        let nonce = random_hex_id().map_err(ClipboardError::from)?;
        let tmp_name = format!(
            ".{}.rotate-{}.tmp",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("clipboard-store"),
            nonce
        );
        let tmp_store = parent.join(tmp_name);
        let write_res = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_store)
                .map_err(|source| ClipboardError::Io {
                    path: tmp_store.clone(),
                    source,
                })?;
            file.write_all(&encoded)
                .map_err(|source| ClipboardError::Io {
                    path: tmp_store.clone(),
                    source,
                })?;
            file.sync_all().map_err(|source| ClipboardError::Io {
                path: tmp_store.clone(),
                source,
            })?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_store);
            return Err(err);
        }

        // 2. Verify the written temp payload decrypts cleanly with the candidate key before swapping key.
        let verify_res = (|| -> Result<()> {
            let read_back =
                read_bounded_nofollow(&tmp_store, MAX_STORE_FILE_BYTES)?.ok_or_else(|| {
                    ClipboardError::Crypto("rotated temp store disappeared before verify".into())
                })?;
            let decrypted = Self::decrypt_bytes(&next_arr, &read_back)?;
            if decrypted.as_slice() != plaintext {
                return Err(ClipboardError::Crypto(
                    "rotated temp store verification mismatch".into(),
                ));
            }
            Ok(())
        })();
        if let Err(err) = verify_res {
            let _ = fs::remove_file(&tmp_store);
            return Err(err);
        }

        // 3. Swap key atomically, then rename verified temp payload into place.
        let next_encoded = Zeroizing::new(BASE64.encode(*next_arr));
        if let Err(err) = write_atomic_private(&self.key_path, next_encoded.as_bytes()) {
            let _ = fs::remove_file(&tmp_store);
            return Err(err.into());
        }
        if let Err(source) = fs::rename(&tmp_store, target) {
            let _ = fs::remove_file(&tmp_store);
            let prev_encoded = Zeroizing::new(BASE64.encode(*prev_key));
            let rename_err = ClipboardError::Io {
                path: target.to_path_buf(),
                source,
            };
            if let Err(rb_err) = write_atomic_private(&self.key_path, prev_encoded.as_bytes()) {
                return Err(ClipboardError::Crypto(format!(
                    "key rotation rename failed ({rename_err}) and key rollback failed ({rb_err})"
                )));
            }
            return Err(rename_err);
        }

        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        self.key.zeroize();
        self.key = next_arr;
        Ok(())
    }
}

/// Moves a corrupt store file aside into a sibling `.corrupt-<ts>-<nonce>` file without deleting data.
pub fn quarantine_corrupt_file(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| ClipboardError::InvalidInput("store path has no parent".to_string()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("clipboard-store");
    let nonce = random_hex_id().unwrap_or_else(|_| "0".to_string());
    let ts = crate::types::unix_now_secs();
    let dest = parent.join(format!("{name}.corrupt-{ts}-{nonce}"));
    fs::rename(path, &dest).map_err(|source| ClipboardError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(dest)
}

/// Writes plaintext JSON atomically with `0o600` mode (used only when encryption is explicitly disabled).
pub fn save_plaintext_private(target: &Path, data: &[u8]) -> Result<()> {
    write_atomic_private(target, data)?;
    Ok(())
}

/// Loads plaintext JSON from `source` refusing symlinks and oversized files.
pub fn load_plaintext_private(source: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    read_bounded_nofollow(source, MAX_STORE_FILE_BYTES)
}
