//! User-level font import (TTF/OTF/TTC/OTC), duplicate detection, manifest, and safe removal.
//!
//! Only fonts copied into the dedicated LinuxToolKit font directory
//! (`$XDG_DATA_HOME/fonts/linuxtoolkit`) and recorded in its manifest are ever removed; system
//! fonts and the user's own fonts outside that directory are never modified.

use crate::error::{FontError, Result};
use crate::exec::{executable_exists, run_with_env};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Default maximum size for a single imported font file (64 MiB).
pub const MAX_FONT_IMPORT_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of fonts tracked in the LinuxToolKit import manifest.
pub const MAX_IMPORTED_FONTS: usize = 512;
/// Maximum manifest size (1 MiB).
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Supported font container extensions.
pub const FONT_EXTENSIONS: &[&str] = &["ttf", "otf", "ttc", "otc"];
/// Path to Fontconfig's cache refresh tool.
pub const FC_CACHE_PATH: &str = "/usr/bin/fc-cache";
const FC_CACHE_TIMEOUT: Duration = Duration::from_secs(30);

/// Record of a font imported by LinuxToolKit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedFont {
    /// File name inside the LinuxToolKit font directory (single path segment).
    pub file: String,
    /// Lowercase SHA-256 of the imported bytes.
    pub sha256: String,
    /// Exact file size in bytes.
    pub size_bytes: u64,
    /// Import timestamp (RFC 3339).
    pub imported_at: String,
}

/// Persistent manifest of LinuxToolKit-imported fonts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportManifest {
    /// Manifest schema version.
    pub schema_version: u32,
    /// Imported fonts in insertion order.
    pub fonts: Vec<ImportedFont>,
}

impl Default for ImportManifest {
    fn default() -> Self {
        Self {
            schema_version: 1,
            fonts: Vec::new(),
        }
    }
}

/// Outcome of one import request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportResult {
    /// Whether a new file was written and recorded.
    pub imported: bool,
    /// Existing file name when the same content was already imported/detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
    /// Record for the imported (or duplicate) font.
    pub font: ImportedFont,
    /// Whether `fc-cache -f <store>` succeeded after the change.
    pub cache_refreshed: bool,
    /// Error message when `fc-cache` failed (absent on success or when not run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_error: Option<String>,
}

/// Outcome of removing one imported font.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveResult {
    /// Removed manifest record.
    pub removed: ImportedFont,
    /// Whether `fc-cache -f <store>` succeeded after removal.
    pub cache_refreshed: bool,
    /// Error message when `fc-cache` failed (absent on success or when not run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_error: Option<String>,
}

/// Dedicated user font store under `$XDG_DATA_HOME/fonts/linuxtoolkit`.
#[derive(Debug, Clone)]
pub struct FontStore {
    root: PathBuf,
    cache_home: Option<PathBuf>,
}

impl FontStore {
    /// Creates a store rooted at an explicit directory (used by tests and portable setups).
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            cache_home: None,
        }
    }

    pub(crate) fn with_cache_home(mut self, cache_home: PathBuf) -> Self {
        self.cache_home = Some(cache_home);
        self
    }

    /// Resolves the per-user Fontconfig-scanned directory (`$XDG_DATA_HOME/fonts/linuxtoolkit`).
    pub fn system() -> Result<Self> {
        let base = match std::env::var_os("XDG_DATA_HOME") {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => {
                let home = std::env::var_os("HOME")
                    .filter(|home| !home.is_empty())
                    .ok_or_else(|| FontError::Io("HOME is not set".into()))?;
                PathBuf::from(home).join(".local").join("share")
            }
        };
        if !base.is_absolute()
            || base.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(FontError::Invalid(
                "XDG_DATA_HOME/HOME must be a normalized absolute path".into(),
            ));
        }
        Ok(Self::new(base.join("fonts").join("linuxtoolkit")))
    }

    /// Returns the store directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the manifest path.
    pub fn manifest_path(&self) -> PathBuf {
        self.root.join(".linuxtoolkit-fonts.json")
    }

    /// Lists imported fonts from the manifest.
    pub fn list(&self) -> Result<Vec<ImportedFont>> {
        Ok(self.load_manifest()?.fonts)
    }

    fn load_manifest(&self) -> Result<ImportManifest> {
        if !self.verify_existing_root()? {
            return Ok(ImportManifest::default());
        }
        let path = self.manifest_path();
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(FontError::Conflict(format!(
                        "font manifest is not a regular file: {}",
                        path.display()
                    )));
                }
                if meta.len() > MAX_MANIFEST_BYTES {
                    return Err(FontError::Conflict(
                        "font manifest exceeds size limit".into(),
                    ));
                }
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                    .open(&path)
                    .map_err(|e| FontError::Io(format!("cannot open font manifest: {e}")))?;
                let mut data = Vec::new();
                file.take(MAX_MANIFEST_BYTES + 1)
                    .read_to_end(&mut data)
                    .map_err(|e| FontError::Io(format!("cannot read font manifest: {e}")))?;
                if data.len() as u64 > MAX_MANIFEST_BYTES {
                    return Err(FontError::Conflict(
                        "font manifest exceeds size limit".into(),
                    ));
                }
                let manifest: ImportManifest = serde_json::from_slice(&data)
                    .map_err(|e| FontError::Conflict(format!("corrupt font manifest: {e}")))?;
                if manifest.schema_version != 1 {
                    return Err(FontError::Conflict(format!(
                        "unsupported font manifest schema {}",
                        manifest.schema_version
                    )));
                }
                if manifest.fonts.len() > MAX_IMPORTED_FONTS {
                    return Err(FontError::Conflict(format!(
                        "font manifest exceeds maximum entry count {MAX_IMPORTED_FONTS}"
                    )));
                }
                let mut seen_files = HashSet::with_capacity(manifest.fonts.len());
                let mut seen_hashes = HashSet::with_capacity(manifest.fonts.len());
                for font in &manifest.fonts {
                    if !is_safe_single_name(&font.file)
                        || sanitize_font_name(&font.file).is_err()
                        || font.file != font.file.trim()
                    {
                        return Err(FontError::Conflict(format!(
                            "font manifest contains unsafe file name {:?}",
                            font.file
                        )));
                    }
                    if !seen_files.insert(font.file.as_str()) {
                        return Err(FontError::Conflict(format!(
                            "font manifest contains duplicate file entry {:?}",
                            font.file
                        )));
                    }
                    if font.sha256.len() != 64
                        || !font
                            .sha256
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err(FontError::Conflict(format!(
                            "font manifest contains invalid SHA-256 entry {}",
                            font.sha256
                        )));
                    }
                    if !seen_hashes.insert(font.sha256.to_ascii_lowercase()) {
                        return Err(FontError::Conflict(format!(
                            "font manifest contains duplicate SHA-256 entry {}",
                            font.sha256
                        )));
                    }
                }
                Ok(manifest)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ImportManifest::default()),
            Err(err) => Err(FontError::Io(format!(
                "cannot inspect font manifest: {err}"
            ))),
        }
    }

    fn save_manifest(&self, manifest: &ImportManifest) -> Result<()> {
        let json = serde_json::to_vec_pretty(manifest)
            .map_err(|e| FontError::Io(format!("cannot encode font manifest: {e}")))?;
        write_atomic(&self.manifest_path(), &json, 0o600)
    }

    fn ensure_root(&self) -> Result<()> {
        if let Some(parent) = self.root.parent() {
            ensure_real_dirs(parent)?;
        }
        match fs::symlink_metadata(&self.root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(FontError::Conflict(format!(
                        "font store is not a real directory: {}",
                        self.root.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&self.root)
                    .map_err(|e| FontError::Io(format!("cannot create font store: {e}")))?;
                let _ = fs::set_permissions(&self.root, fs::Permissions::from_mode(0o755));
            }
            Err(err) => return Err(FontError::Io(format!("cannot inspect font store: {err}"))),
        }
        Ok(())
    }

    /// Verifies that the store root and its parent components are real directories (when present).
    /// Returns `false` when the store directory does not exist yet.
    fn verify_existing_root(&self) -> Result<bool> {
        let mut current = PathBuf::new();
        for comp in self.root.components() {
            current.push(comp.as_os_str());
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(FontError::Conflict(format!(
                            "path component is not a real directory: {}",
                            current.display()
                        )));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(err) => {
                    return Err(FontError::Io(format!(
                        "cannot inspect {}: {err}",
                        current.display()
                    )))
                }
            }
        }
        Ok(true)
    }

    /// Acquires an exclusive advisory lock for manifest read/modify/write operations.
    fn lock_store(&self) -> Result<File> {
        self.ensure_root()?;
        let lock_path = self.root.join(".linuxtoolkit-fonts.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&lock_path)
            .map_err(|e| FontError::Io(format!("cannot open font store lock: {e}")))?;
        let meta = file
            .metadata()
            .map_err(|e| FontError::Io(format!("cannot stat font store lock: {e}")))?;
        if !meta.is_file() {
            return Err(FontError::Conflict(
                "font store lock is not a regular file".into(),
            ));
        }
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
            .map_err(|e| FontError::Io(format!("cannot lock font store: {e}")))?;
        Ok(file)
    }

    /// Imports `source` after validating type/container/size and duplicates; refreshes the cache.
    pub fn import(&self, source: &Path) -> Result<ImportResult> {
        let (file_name, sha256, size_bytes) = validate_source(source)?;
        self.ensure_root()?;
        let _lock = self.lock_store()?;
        let mut manifest = self.load_manifest()?;

        // Duplicate content already recorded in the manifest (only if the recorded file still
        // exists with identical content; a missing/replaced file is re-imported below).
        if let Some(existing) = manifest.fonts.iter().find(|font| font.sha256 == sha256) {
            if !is_safe_single_name(&existing.file) || sanitize_font_name(&existing.file).is_err() {
                return Err(FontError::Conflict(format!(
                    "manifest contains unsafe file name {:?}",
                    existing.file
                )));
            }
            let existing_path = self.root.join(&existing.file);
            let still_matches = fs::symlink_metadata(&existing_path)
                .map(|meta| meta.file_type().is_file() && !meta.file_type().is_symlink())
                .unwrap_or(false)
                && sha256_of_file(&existing_path)
                    .map(|hash| hash == existing.sha256)
                    .unwrap_or(false);
            if still_matches {
                return Ok(ImportResult {
                    imported: false,
                    duplicate_of: Some(existing.file.clone()),
                    font: existing.clone(),
                    cache_refreshed: false,
                    cache_error: None,
                });
            }
        }

        // A pre-existing foreign file with the same name/content inside the store is reported as
        // a duplicate without ever overwriting or claiming it.
        let mut destination = self.root.join(&file_name);
        match fs::symlink_metadata(&destination) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(FontError::Conflict(format!(
                        "destination is not a regular file: {}",
                        destination.display()
                    )));
                }
                if sha256_of_file(&destination)? == sha256 {
                    let font = ImportedFont {
                        file: file_name,
                        sha256,
                        size_bytes,
                        imported_at: Utc::now().to_rfc3339(),
                    };
                    return Ok(ImportResult {
                        imported: false,
                        duplicate_of: Some(font.file.clone()),
                        font,
                        cache_refreshed: false,
                        cache_error: None,
                    });
                }
                let mut candidate = self.root.join(unique_name(&file_name, &sha256));
                let mut counter = 1u32;
                while fs::symlink_metadata(&candidate).is_ok() {
                    let path = Path::new(&file_name);
                    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("font");
                    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("ttf");
                    candidate = self
                        .root
                        .join(format!("{stem}-{}-{counter}.{ext}", &sha256[..8]));
                    counter = counter.saturating_add(1);
                    if counter > 1000 {
                        return Err(FontError::Conflict(
                            "cannot find a unique destination font name".into(),
                        ));
                    }
                }
                destination = candidate;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(FontError::Io(format!("cannot inspect destination: {err}"))),
        }
        let dest_name = destination
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| FontError::Invalid("invalid destination font name".into()))?
            .to_string();

        if manifest.fonts.len() >= MAX_IMPORTED_FONTS {
            return Err(FontError::Conflict(format!(
                "import manifest already holds {MAX_IMPORTED_FONTS} fonts"
            )));
        }

        copy_verified(source, &destination, &sha256)?;
        // A stale manifest entry for the same hash points at a missing/replaced file; replace it.
        manifest.fonts.retain(|font| font.sha256 != sha256);
        manifest.fonts.push(ImportedFont {
            file: dest_name.clone(),
            sha256: sha256.clone(),
            size_bytes,
            imported_at: Utc::now().to_rfc3339(),
        });
        if let Err(err) = self.save_manifest(&manifest) {
            let _ = fs::remove_file(&destination);
            return Err(err);
        }
        let (cache_refreshed, cache_error) = match self.refresh_cache() {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err.to_string())),
        };
        Ok(ImportResult {
            imported: true,
            duplicate_of: None,
            font: manifest
                .fonts
                .last()
                .cloned()
                .ok_or_else(|| FontError::Io("manifest update lost record".into()))?,
            cache_refreshed,
            cache_error,
        })
    }

    /// Removes an imported font selected by exact file name or SHA-256 prefix (>= 8 chars).
    ///
    /// Verifies the recorded SHA-256/size before deletion, refuses files not recorded in the
    /// manifest, and never leaves the dedicated store directory.
    pub fn remove(&self, selector: &str) -> Result<RemoveResult> {
        if !self.verify_existing_root()? {
            return Err(FontError::Conflict(format!(
                "no LinuxToolKit-imported font matches {selector:?}"
            )));
        }
        let _lock = self.lock_store()?;
        let mut manifest = self.load_manifest()?;
        let index = if let Some(exact) =
            manifest.fonts.iter().position(|font| font.file == selector)
        {
            exact
        } else if selector.len() >= 8 && selector.len() <= 64 {
            let prefix = selector.to_ascii_lowercase();
            let matches: Vec<usize> = manifest
                .fonts
                .iter()
                .enumerate()
                .filter(|(_, font)| font.sha256.starts_with(&prefix))
                .map(|(idx, _)| idx)
                .collect();
            match matches.as_slice() {
                [] => {
                    return Err(FontError::Conflict(format!(
                        "no LinuxToolKit-imported font matches {selector:?}"
                    )))
                }
                [only] => *only,
                _ => {
                    return Err(FontError::Conflict(format!(
                        "selector {selector:?} matches {} imported fonts; provide a longer SHA-256 prefix or exact file name",
                        matches.len()
                    )))
                }
            }
        } else {
            return Err(FontError::Conflict(format!(
                "no LinuxToolKit-imported font matches {selector:?}"
            )));
        };
        let record = manifest.fonts[index].clone();
        if !is_safe_single_name(&record.file) || sanitize_font_name(&record.file).is_err() {
            return Err(FontError::Conflict(format!(
                "manifest contains unsafe file name {:?}",
                record.file
            )));
        }
        let path = self.root.join(&record.file);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(FontError::Conflict(format!(
                        "refusing to remove non-regular font path: {}",
                        path.display()
                    )));
                }
                if meta.len() != record.size_bytes {
                    return Err(FontError::Conflict(format!(
                        "font {} no longer matches the import manifest (size changed); refusing to delete it",
                        record.file
                    )));
                }
                if sha256_of_file(&path)? != record.sha256 {
                    return Err(FontError::Conflict(format!(
                        "font {} no longer matches the import manifest (SHA-256 changed); refusing to delete it",
                        record.file
                    )));
                }
                fs::remove_file(&path)
                    .map_err(|e| FontError::Io(format!("cannot remove imported font: {e}")))?;
                if let Ok(dir) = File::open(&self.root) {
                    let _ = dir.sync_all();
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(FontError::Io(format!(
                    "cannot inspect imported font: {err}"
                )))
            }
        }
        manifest.fonts.remove(index);
        self.save_manifest(&manifest)?;
        let (cache_refreshed, cache_error) = match self.refresh_cache() {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err.to_string())),
        };
        Ok(RemoveResult {
            removed: record,
            cache_refreshed,
            cache_error,
        })
    }

    /// Refreshes Fontconfig's cache for this store directory only.
    pub fn refresh_cache(&self) -> Result<()> {
        if !self.root.is_dir() {
            return Err(FontError::Io("font store does not exist".into()));
        }
        let program = if executable_exists(FC_CACHE_PATH) {
            FC_CACHE_PATH
        } else {
            "fc-cache"
        };
        let root = self
            .root
            .to_str()
            .ok_or_else(|| FontError::Invalid("font store path is not UTF-8".into()))?;
        let cache = self
            .cache_home
            .as_ref()
            .map(|home| ("XDG_CACHE_HOME", home.as_os_str()));
        let output = run_with_env(
            program,
            &["-f", root],
            FC_CACHE_TIMEOUT,
            256 * 1024,
            cache.as_slice(),
        )
        .map_err(FontError::Tool)?;
        if output.success {
            Ok(())
        } else {
            Err(FontError::Tool(format!(
                "fc-cache failed: {}",
                output.stderr.trim()
            )))
        }
    }
}

fn validate_source(source: &Path) -> Result<(String, String, u64)> {
    let meta = fs::symlink_metadata(source)
        .map_err(|e| FontError::Io(format!("cannot inspect source font: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(FontError::Invalid(
            "source font must be a regular file (not a symlink)".into(),
        ));
    }
    if meta.len() == 0 || meta.len() > MAX_FONT_IMPORT_BYTES {
        return Err(FontError::Invalid(format!(
            "font size {} bytes outside 1..={MAX_FONT_IMPORT_BYTES}",
            meta.len()
        )));
    }
    let raw_name = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| FontError::Invalid("font filename is not valid UTF-8".into()))?;
    let ext = Path::new(raw_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if !FONT_EXTENSIONS.contains(&ext.as_str()) {
        return Err(FontError::Invalid(format!(
            "unsupported font extension .{ext} (expected ttf/otf/ttc/otc)"
        )));
    }
    let name = sanitize_font_name(raw_name)?;
    validate_font_container(source, &ext, meta.len())?;
    let sha256 = sha256_of_file(source)?;
    Ok((name, sha256, meta.len()))
}

/// Validates basic sfnt/TTC container structure so arbitrary renamed files are rejected.
fn validate_font_container(path: &Path, ext: &str, file_len: u64) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| FontError::Io(format!("cannot open source font: {e}")))?;
    let mut header = [0u8; 12];
    file.read_exact(&mut header)
        .map_err(|_| FontError::Invalid("font file is too small for an sfnt header".into()))?;
    let magic = &header[..4];
    if matches!(ext, "ttc" | "otc") {
        if magic != b"ttcf" {
            return Err(FontError::Invalid(
                "TTC/OTC file does not start with a 'ttcf' collection header".into(),
            ));
        }
        let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if version != 0x0001_0000 && version != 0x0002_0000 {
            return Err(FontError::Invalid(
                "unsupported TTC collection version".into(),
            ));
        }
        let num_fonts = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        if num_fonts == 0 || num_fonts > 4096 {
            return Err(FontError::Invalid(format!(
                "TTC declares invalid face count {num_fonts}"
            )));
        }
        let offsets_len = u64::from(num_fonts) * 4;
        let header_len = 12 + offsets_len + if version == 0x0002_0000 { 12 } else { 0 };
        if header_len > file_len {
            return Err(FontError::Invalid(
                "TTC face offset table exceeds file size".into(),
            ));
        }
        let mut raw = vec![0u8; offsets_len as usize];
        // Offset entries follow the 12-byte prefix. TTC v2's DSIG fields come after them.
        file.read_exact(&mut raw)
            .map_err(|_| FontError::Invalid("cannot read TTC face offsets".into()))?;
        let mut budget: u64 = 16 * 1024 * 1024;
        for chunk in raw.as_chunks::<4>().0 {
            let offset = u64::from(u32::from_be_bytes(*chunk));
            if offset < header_len {
                return Err(FontError::Invalid(
                    "TTC face offset points inside the collection header".into(),
                ));
            }
            validate_sfnt_at(&mut file, offset, file_len, &mut budget)?;
        }
        Ok(())
    } else {
        let mut budget: u64 = 16 * 1024 * 1024;
        validate_sfnt_tables(&mut file, 0, &header, file_len, &mut budget)?;
        Ok(())
    }
}

fn validate_sfnt_at(file: &mut File, offset: u64, file_len: u64, budget: &mut u64) -> Result<()> {
    if offset.checked_add(12).is_none_or(|end| end > file_len) {
        return Err(FontError::Invalid(
            "TTC face offset points beyond file size".into(),
        ));
    }
    let mut header = [0u8; 12];
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut header))
        .map_err(|_| FontError::Invalid("cannot read TTC face header".into()))?;
    validate_sfnt_tables(file, offset, &header, file_len, budget)
}

fn validate_sfnt_tables(
    file: &mut File,
    offset: u64,
    header: &[u8; 12],
    file_len: u64,
    budget: &mut u64,
) -> Result<()> {
    let num_tables = validate_sfnt_header(header, file_len.saturating_sub(offset))?;
    let dir_len = usize::from(num_tables) * 16;
    if (dir_len as u64) > *budget {
        return Err(FontError::Invalid(
            "font collection table directories exceed validation budget".into(),
        ));
    }
    *budget -= dir_len as u64;
    let mut directory = vec![0u8; dir_len];
    file.read_exact(&mut directory)
        .map_err(|_| FontError::Invalid("cannot read font table directory".into()))?;
    for record in directory.as_chunks::<16>().0 {
        // Per OpenType/TTC specification, table offsets are relative to file start.
        let table_offset = u64::from(u32::from_be_bytes([
            record[8], record[9], record[10], record[11],
        ]));
        let table_len = u64::from(u32::from_be_bytes([
            record[12], record[13], record[14], record[15],
        ]));
        let end = table_offset
            .checked_add(table_len)
            .ok_or_else(|| FontError::Invalid("font table entry overflows file bounds".into()))?;
        if end > file_len {
            return Err(FontError::Invalid(
                "font table entry exceeds file size".into(),
            ));
        }
    }
    Ok(())
}

fn validate_sfnt_header(header: &[u8; 12], remaining_len: u64) -> Result<u16> {
    let version = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    const TRUETYPE: u32 = 0x0001_0000;
    const OTTO: u32 = u32::from_be_bytes(*b"OTTO");
    const APPLE_TRUE: u32 = u32::from_be_bytes(*b"true");
    const APPLE_TYP1: u32 = u32::from_be_bytes(*b"typ1");
    if !matches!(version, TRUETYPE | OTTO | APPLE_TRUE | APPLE_TYP1) {
        return Err(FontError::Invalid(
            "file is not a recognized TrueType/OpenType font (bad sfnt version)".into(),
        ));
    }
    let num_tables = u16::from_be_bytes([header[4], header[5]]);
    if num_tables == 0 || num_tables > 4096 {
        return Err(FontError::Invalid(format!(
            "font declares invalid table count {num_tables}"
        )));
    }
    let needed = 12u64.saturating_add(u64::from(num_tables) * 16);
    if needed > remaining_len {
        return Err(FontError::Invalid(
            "font table directory exceeds file size".into(),
        ));
    }
    Ok(num_tables)
}

fn sanitize_font_name(raw: &str) -> Result<String> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 200
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(|c| c.is_control())
        || name.starts_with('.')
    {
        return Err(FontError::Invalid(format!("unsafe font filename {raw:?}")));
    }
    let path = Path::new(name);
    let mut comps = path.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(name.to_string()),
        _ => Err(FontError::Invalid(format!("unsafe font filename {raw:?}"))),
    }
}

fn is_safe_single_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.contains('/')
        && !name.contains('\\')
        && !name.starts_with('.')
        && !name.chars().any(char::is_control)
}

fn unique_name(file_name: &str, sha256: &str) -> String {
    let path = Path::new(file_name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("font");
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("ttf");
    let suffix = &sha256[..sha256.len().min(8)];
    format!("{stem}-{suffix}.{ext}")
}

fn ensure_real_dirs(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for comp in path.components() {
        current.push(comp.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(FontError::Conflict(format!(
                        "path component is not a real directory: {}",
                        current.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|e| {
                    FontError::Io(format!("cannot create {}: {e}", current.display()))
                })?;
            }
            Err(err) => {
                return Err(FontError::Io(format!(
                    "cannot inspect {}: {err}",
                    current.display()
                )))
            }
        }
    }
    Ok(())
}

fn sha256_of_file(path: &Path) -> Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| FontError::Io(format!("cannot open font: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| FontError::Io(format!("cannot read font: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_FONT_IMPORT_BYTES {
            return Err(FontError::Invalid(
                "font file grew beyond the import size limit".into(),
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_digest(&hasher.finalize()))
}

fn copy_verified(source: &Path, destination: &Path, expected_sha256: &str) -> Result<()> {
    let nonce = ltk_core::random_hex_id().map_err(|e| FontError::Io(e.to_string()))?;
    let tmp = destination.with_file_name(format!(".ltk-import-{nonce}.tmp"));
    let result = (|| -> Result<()> {
        let mut input = OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(source)
            .map_err(|e| FontError::Io(format!("cannot open source font: {e}")))?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)
            .map_err(|e| FontError::Io(format!("cannot create staging font: {e}")))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = input
                .read(&mut buf)
                .map_err(|e| FontError::Io(format!("cannot read source font: {e}")))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_FONT_IMPORT_BYTES {
                return Err(FontError::Invalid(
                    "source font grew beyond size limit".into(),
                ));
            }
            hasher.update(&buf[..n]);
            output
                .write_all(&buf[..n])
                .map_err(|e| FontError::Io(format!("cannot write staging font: {e}")))?;
        }
        output
            .sync_all()
            .map_err(|e| FontError::Io(format!("cannot fsync staging font: {e}")))?;
        if hex_digest(&hasher.finalize()) != expected_sha256 {
            return Err(FontError::Conflict(
                "source font changed while importing; aborted".into(),
            ));
        }
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))
            .map_err(|e| FontError::Io(format!("cannot chmod staging font: {e}")))?;
        fs::hard_link(&tmp, destination).map_err(|e| {
            FontError::Conflict(format!(
                "cannot publish imported font without overwrite: {e}"
            ))
        })?;
        let _ = fs::remove_file(&tmp);
        if let Some(parent) = destination.parent() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Atomically writes `bytes` to `path` (temp file + fsync + rename + dir fsync).
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| FontError::Invalid("path has no parent directory".into()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| FontError::Invalid("path filename is not UTF-8".into()))?;
    let nonce = ltk_core::random_hex_id().map_err(|e| FontError::Io(e.to_string()))?;
    let tmp = parent.join(format!(".{file_name}.tmp-{nonce}"));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)
            .map_err(|e| FontError::Io(format!("cannot create temporary file: {e}")))?;
        file.write_all(bytes)
            .map_err(|e| FontError::Io(format!("cannot write temporary file: {e}")))?;
        file.sync_all()
            .map_err(|e| FontError::Io(format!("cannot fsync temporary file: {e}")))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
            .map_err(|e| FontError::Io(format!("cannot chmod temporary file: {e}")))?;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(FontError::Conflict(format!(
                    "refusing to replace non-regular file {}",
                    path.display()
                )));
            }
            _ => {}
        }
        fs::rename(&tmp, path)
            .map_err(|e| FontError::Io(format!("cannot install file {}: {e}", path.display())))?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn hex_digest(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Returns the set of SHA-256 digests currently recorded in a manifest (used by CLI status).
pub fn manifest_hashes(store: &FontStore) -> Result<HashSet<String>> {
    Ok(store.list()?.into_iter().map(|font| font.sha256).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ltk-fonts-import-{tag}-{}-{}",
            std::process::id(),
            ltk_core::random_hex_id().unwrap_or_else(|_| "0".into())
        ));
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("create temp dir failed: {e}");
        }
        dir
    }

    fn minimal_ttf() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&[0u8; 6]);
        bytes.extend_from_slice(b"cmap");
        bytes.extend_from_slice(&[0u8; 12]);
        bytes.extend_from_slice(&[0u8; 16]);
        bytes
    }

    #[test]
    fn reads_ttc_v1_and_v2_offsets_after_the_header_prefix() {
        let dir = temp_dir("ttc-offsets");
        let face = minimal_ttf();
        for (version, dsig_len) in [(0x0001_0000u32, 0u32), (0x0002_0000, 12)] {
            let first = 20 + dsig_len;
            let second = first + face.len() as u32;
            let mut bytes = b"ttcf".to_vec();
            bytes.extend_from_slice(&version.to_be_bytes());
            bytes.extend_from_slice(&2u32.to_be_bytes());
            bytes.extend_from_slice(&first.to_be_bytes());
            bytes.extend_from_slice(&second.to_be_bytes());
            bytes.resize(first as usize, 0);
            bytes.extend_from_slice(&face);
            bytes.extend_from_slice(&face);
            let path = dir.join("collection.ttc");
            assert!(fs::write(&path, &bytes).is_ok());
            assert!(validate_font_container(&path, "ttc", bytes.len() as u64).is_ok());

            // The validator must check the first offset as well as the second.
            bytes[12..16].copy_from_slice(&1u32.to_be_bytes());
            assert!(fs::write(&path, &bytes).is_ok());
            assert!(validate_font_container(&path, "ttc", bytes.len() as u64).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn imports_dedupes_lists_and_removes_only_imported_fonts() {
        let dir = temp_dir("roundtrip");
        let source_dir = dir.join("src");
        let store_dir = dir.join("store");
        if let Err(e) = fs::create_dir_all(&source_dir) {
            panic!("create source dir: {e}");
        }
        let source = source_dir.join("Test Font.ttf");
        let valid_ttf = minimal_ttf();
        if let Err(e) = fs::write(&source, &valid_ttf) {
            panic!("write source: {e}");
        }
        let store = FontStore::new(store_dir);

        let first = match store.import(&source) {
            Ok(result) => result,
            Err(e) => panic!("import failed: {e}"),
        };
        assert!(first.imported);
        assert_eq!(first.font.file, "Test Font.ttf");
        assert_eq!(first.font.size_bytes, valid_ttf.len() as u64);
        // Cache refresh result depends on host fc-cache; either way the import must succeed.
        let _ = first.cache_refreshed;
        assert!(store.root().join("Test Font.ttf").is_file());
        assert_eq!(store.list().map(|f| f.len()).unwrap_or(0), 1);

        let duplicate = match store.import(&source) {
            Ok(result) => result,
            Err(e) => panic!("duplicate import failed: {e}"),
        };
        assert!(!duplicate.imported);
        assert_eq!(duplicate.duplicate_of.as_deref(), Some("Test Font.ttf"));

        // A different file with the same name must not overwrite the existing one.
        let other = source_dir.join("Other.ttf");
        let mut other_bytes = minimal_ttf();
        other_bytes[8] = 0;
        other_bytes[9] = 2;
        other_bytes.resize(44, 0);
        if let Err(e) = fs::write(&other, &other_bytes) {
            panic!("write other: {e}");
        }
        let second = match store.import(&other) {
            Ok(result) => result,
            Err(e) => panic!("second import failed: {e}"),
        };
        assert!(second.imported);
        assert_eq!(second.font.file, "Other.ttf");

        // Foreign file dropped into the store directory is not removable via the manifest.
        let foreign = store.root().join("UserOwned.ttf");
        if let Err(e) = fs::write(&foreign, b"user font") {
            panic!("write foreign: {e}");
        }
        assert!(store.remove("UserOwned.ttf").is_err());
        assert!(foreign.is_file());

        let removed = match store.remove("Test Font.ttf") {
            Ok(result) => result,
            Err(e) => panic!("remove failed: {e}"),
        };
        assert_eq!(removed.removed.file, "Test Font.ttf");
        assert!(!store.root().join("Test Font.ttf").exists());
        assert_eq!(store.list().map(|f| f.len()).unwrap_or(0), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_refuses_replaced_file_and_symlinked_store_root() {
        let dir = temp_dir("removeguard");
        let source = dir.join("Good.ttf");
        if let Err(e) = fs::write(&source, minimal_ttf()) {
            panic!("write: {e}");
        }
        let store = FontStore::new(dir.join("store"));
        if let Err(e) = store.import(&source) {
            panic!("import: {e}");
        }
        // Replacing the imported file must block deletion.
        let stored = store.root().join("Good.ttf");
        let mut other = minimal_ttf();
        other[8] = 0;
        other[9] = 3;
        other.resize(60, 0);
        if let Err(e) = fs::write(&stored, &other) {
            panic!("replace stored: {e}");
        }
        assert!(store.remove("Good.ttf").is_err());
        assert!(stored.is_file());

        // A symlinked store root must never be followed for manifest/removal operations.
        let real = dir.join("real-store");
        if let Err(e) = fs::create_dir_all(&real) {
            panic!("mkdir real: {e}");
        }
        if let Err(e) = fs::write(real.join("victim.ttf"), minimal_ttf()) {
            panic!("write victim: {e}");
        }
        let manifest = ImportManifest {
            schema_version: 1,
            fonts: vec![ImportedFont {
                file: "victim.ttf".into(),
                sha256: "0".repeat(64),
                size_bytes: 44,
                imported_at: "2026-12-27T00:00:00Z".into(),
            }],
        };
        if let Err(e) = fs::write(
            real.join(".linuxtoolkit-fonts.json"),
            serde_json::to_vec(&manifest).unwrap_or_default(),
        ) {
            panic!("write manifest: {e}");
        }
        let link = dir.join("store-link");
        if let Err(e) = std::os::unix::fs::symlink(&real, &link) {
            panic!("symlink: {e}");
        }
        let linked = FontStore::new(link);
        assert!(linked.remove("victim.ttf").is_err());
        assert!(real.join("victim.ttf").is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_unsafe_and_unsupported_sources() {
        let dir = temp_dir("reject");
        let store = FontStore::new(dir.join("store"));
        let symlink = dir.join("link.ttf");
        let target = dir.join("real.ttf");
        if let Err(e) = fs::write(&target, minimal_ttf()) {
            panic!("write target: {e}");
        }
        if let Err(e) = std::os::unix::fs::symlink(&target, &symlink) {
            panic!("symlink: {e}");
        }
        assert!(store.import(&symlink).is_err());
        let weird = dir.join("font.exe");
        if let Err(e) = fs::write(&weird, b"data") {
            panic!("write weird: {e}");
        }
        assert!(store.import(&weird).is_err());
        let empty = dir.join("empty.ttf");
        if let Err(e) = fs::write(&empty, b"") {
            panic!("write empty: {e}");
        }
        assert!(store.import(&empty).is_err());
        let fake = dir.join("fake.ttf");
        if let Err(e) = fs::write(&fake, b"not a real font") {
            panic!("write fake: {e}");
        }
        assert!(store.import(&fake).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_manifest_path_traversal() {
        let dir = temp_dir("manifest-traversal");
        let store_dir = dir.join("store");
        assert!(fs::create_dir_all(&store_dir).is_ok());
        let manifest = ImportManifest {
            schema_version: 1,
            fonts: vec![ImportedFont {
                file: "../../etc/passwd".into(),
                sha256: "a".repeat(64),
                size_bytes: 12,
                imported_at: "2026-12-28T00:00:00Z".into(),
            }],
        };
        assert!(fs::write(
            store_dir.join(".linuxtoolkit-fonts.json"),
            serde_json::to_vec(&manifest).unwrap_or_default(),
        )
        .is_ok());
        let store = FontStore::new(store_dir);
        assert!(matches!(store.list(), Err(FontError::Conflict(_))));
        let source = dir.join("good.ttf");
        assert!(fs::write(&source, minimal_ttf()).is_ok());
        assert!(matches!(store.import(&source), Err(FontError::Conflict(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_ambiguous_sha256_prefix_on_remove() {
        let dir = temp_dir("ambiguous-prefix");
        let store_dir = dir.join("store");
        assert!(fs::create_dir_all(&store_dir).is_ok());
        let shared = "deadbeef0000";
        let manifest = ImportManifest {
            schema_version: 1,
            fonts: vec![
                ImportedFont {
                    file: "A.ttf".into(),
                    sha256: format!("{shared}{}", "1".repeat(64 - shared.len())),
                    size_bytes: 44,
                    imported_at: "2026-12-28T00:00:00Z".into(),
                },
                ImportedFont {
                    file: "B.ttf".into(),
                    sha256: format!("{shared}{}", "2".repeat(64 - shared.len())),
                    size_bytes: 44,
                    imported_at: "2026-12-28T00:00:00Z".into(),
                },
            ],
        };
        assert!(fs::write(
            store_dir.join(".linuxtoolkit-fonts.json"),
            serde_json::to_vec(&manifest).unwrap_or_default(),
        )
        .is_ok());
        let store = FontStore::new(store_dir);
        assert!(matches!(
            store.remove(shared),
            Err(FontError::Conflict(msg)) if msg.contains("matches 2")
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_sfnt_table_offsets_for_ttf_and_ttc() {
        let dir = temp_dir("table-bounds");
        // Single-face TTF with truncated table record.
        let mut bad_ttf = minimal_ttf();
        bad_ttf[20..24].copy_from_slice(&32u32.to_be_bytes());
        bad_ttf[24..28].copy_from_slice(&64u32.to_be_bytes());
        let bad_ttf_path = dir.join("bad.ttf");
        assert!(fs::write(&bad_ttf_path, &bad_ttf).is_ok());
        assert!(validate_font_container(&bad_ttf_path, "ttf", bad_ttf.len() as u64).is_err());

        // Valid TTC where face 2 shares a table located before face 2 (offsets from file start).
        let first_offset: u32 = 20;
        let second_offset: u32 = first_offset + 28;
        let shared_table_offset: u32 = second_offset + 28;
        let shared_table_len: u32 = 16;
        let mut ttc = b"ttcf".to_vec();
        ttc.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        ttc.extend_from_slice(&2u32.to_be_bytes());
        ttc.extend_from_slice(&first_offset.to_be_bytes());
        ttc.extend_from_slice(&second_offset.to_be_bytes());
        for _ in 0..2 {
            ttc.extend_from_slice(&0x0001_0000u32.to_be_bytes());
            ttc.extend_from_slice(&1u16.to_be_bytes());
            ttc.extend_from_slice(&[0u8; 6]);
            ttc.extend_from_slice(b"cmap");
            ttc.extend_from_slice(&0u32.to_be_bytes());
            ttc.extend_from_slice(&shared_table_offset.to_be_bytes());
            ttc.extend_from_slice(&shared_table_len.to_be_bytes());
        }
        ttc.resize(ttc.len() + shared_table_len as usize, 0);
        let ttc_path = dir.join("shared.ttc");
        assert!(fs::write(&ttc_path, &ttc).is_ok());
        assert!(validate_font_container(&ttc_path, "ttc", ttc.len() as u64).is_ok());

        // Truncated table entry inside TTC face must fail.
        let bad_len = shared_table_len + 1;
        let face2_len_pos = second_offset as usize + 24;
        ttc[face2_len_pos..face2_len_pos + 4].copy_from_slice(&bad_len.to_be_bytes());
        assert!(fs::write(&ttc_path, &ttc).is_ok());
        assert!(validate_font_container(&ttc_path, "ttc", ttc.len() as u64).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
