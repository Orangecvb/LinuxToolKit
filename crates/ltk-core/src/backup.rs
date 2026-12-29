//! Versioned configuration backup, conflict-safe restore, and selective data removal.

use crate::config::AppConfig;
use crate::error::{CoreError, Result};
use crate::paths::AppPaths;
use crate::safe_fs::{read_file_bounded_nofollow, sha256_hex, write_atomic_private_file};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

/// Current backup manifest format version.
pub const BACKUP_FORMAT_VERSION: u32 = 1;

/// Maximum size of a single backed-up file (4 MiB).
pub const MAX_BACKUP_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum total size of a serialized backup bundle (16 MiB).
pub const MAX_BACKUP_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of workflow JSON files collected into a backup archive.
const MAX_BACKUP_WORKFLOW_FILES: usize = 64;

/// Logical root category for a backed-up relative path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupRoot {
    /// `$XDG_CONFIG_HOME/linuxtoolkit`
    Config,
    /// `$XDG_DATA_HOME/linuxtoolkit`
    Data,
    /// `$XDG_STATE_HOME/linuxtoolkit`
    State,
}

/// Single file entry embedded in a backup archive with SHA-256 verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFileEntry {
    /// Logical root directory.
    pub root: BackupRoot,
    /// Normalized relative path inside `root` (no `..`, no absolute prefix).
    pub rel_path: String,
    /// Lowercase SHA-256 hex digest of UTF-8 file contents.
    pub sha256: String,
    /// UTF-8 file contents.
    pub content: String,
}

/// Versioned backup bundle containing settings and optional user data files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    /// Format version (currently `1`).
    pub format_version: u32,
    /// `AppConfig::schema_version` at backup time.
    pub config_schema_version: u32,
    /// RFC 3339 creation timestamp (UTC).
    pub created_at: String,
    /// Source application version.
    pub app_version: String,
    /// Embedded files sorted deterministically.
    pub files: Vec<BackupFileEntry>,
    /// Overall SHA-256 checksum across all `(root, rel_path, sha256)` entries.
    pub manifest_sha256: String,
}

/// Strategy used when restoring a file that already exists at the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreConflictPolicy {
    /// Keep existing destination file untouched and skip the backup entry.
    Skip,
    /// Create a pre-restore `.bak` snapshot and replace the existing file atomically.
    Overwrite,
    /// Write the restored file next to the existing one with a `.restored.<hash>` suffix.
    KeepBoth,
    /// Abort before writing any file if any destination already exists.
    Fail,
}

/// Summary returned after restoring a backup archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    /// Relative identifiers written directly to their target paths.
    pub restored: Vec<String>,
    /// Relative identifiers skipped because the destination already existed.
    pub skipped: Vec<String>,
    /// Relative identifiers written under a conflict-safe sibling path (`keep_both`).
    pub kept_both: Vec<String>,
    /// Safety backup paths created prior to overwriting existing files.
    pub safety_backups: Vec<PathBuf>,
}

/// Scope of data removal requested on uninstall or cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataRemovalMode {
    /// Keep all config, data, cache, and state files.
    KeepAll,
    /// Delete only ephemeral cache files (`cache_dir`).
    DeleteCache,
    /// Delete data, cache, and runtime state while preserving configuration (`config_dir`).
    DeleteDataKeepConfig,
    /// Delete all LinuxToolKit-managed XDG directories (config, data, cache, state, runtime).
    DeleteAll,
}

/// Preview or execution plan describing which managed directories will be removed or kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataRemovalPlan {
    /// Selected removal mode.
    pub mode: DataRemovalMode,
    /// Directories targeted for removal.
    pub to_remove: Vec<PathBuf>,
    /// Directories preserved.
    pub to_keep: Vec<PathBuf>,
    /// Estimated total size in bytes of files under `to_remove`.
    pub estimated_bytes: u64,
}

fn is_safe_workflow_rel(rel: &str) -> bool {
    const PREFIX: &str = "automation/workflows/";
    if rel.len() > 128 {
        return false;
    }
    let Some(name) = rel.strip_prefix(PREFIX) else {
        return false;
    };
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    !stem.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name.chars().all(|c| !c.is_control())
}

fn is_allowed_backup_entry(root: BackupRoot, rel: &str) -> bool {
    match (root, rel) {
        (BackupRoot::Config, "config.toml")
        | (BackupRoot::Config, "desktop.json")
        | (BackupRoot::Data, "automation/todos.json")
        | (BackupRoot::Data, "nearby/history.json")
        | (BackupRoot::State, "commands.json")
        | (BackupRoot::State, "bookmarks.json") => true,
        (BackupRoot::Data, rel) => is_safe_workflow_rel(rel),
        _ => false,
    }
}

fn ensure_no_symlink_ancestors(path: &Path) -> Result<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(comp, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::InvalidPath(format!(
                        "refusing symlink path component: {}",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(source) => return Err(CoreError::Io { path: cur, source }),
        }
    }
    Ok(())
}

fn ensure_no_symlink_under(base: &Path, rel: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(base) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::InvalidPath(format!(
                "refusing symlink root directory: {}",
                base.display()
            )));
        }
    }
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::InvalidPath(format!(
                        "refusing symlink path component: {}",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(CoreError::Io { path: cur, source });
            }
        }
    }
    Ok(())
}

fn check_target_not_symlink(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidPath(format!(
                    "refusing to write over symlink: {}",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn validate_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.len() > 240 || rel.contains('\0') {
        return Err(CoreError::InvalidPath(format!(
            "invalid backup relative path: {rel}"
        )));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(CoreError::InvalidPath(format!(
            "backup path must be relative: {rel}"
        )));
    }
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(CoreError::InvalidPath(format!(
                    "backup path contains disallowed component: {rel}"
                )));
            }
        }
    }
    Ok(path.to_path_buf())
}

fn compute_manifest_digest(files: &[BackupFileEntry]) -> String {
    let mut material = String::new();
    for entry in files {
        let root_label = match entry.root {
            BackupRoot::Config => "config",
            BackupRoot::Data => "data",
            BackupRoot::State => "state",
        };
        material.push_str(root_label);
        material.push(':');
        material.push_str(&entry.rel_path);
        material.push(':');
        material.push_str(&entry.sha256);
        material.push('\n');
    }
    sha256_hex(material.as_bytes())
}

// The application-provided root is trusted after opening its directory descriptor.
// Ancestors of that configured root may themselves be legitimate XDG path aliases;
// the root entry, and all subsequent relative components, must not be symlinks.
fn open_backup_root(base: &Path) -> Result<Option<rustix::fd::OwnedFd>> {
    use rustix::fs::{open, Mode, OFlags};
    match open(
        base,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(errno) => Err(CoreError::Io {
            path: base.to_path_buf(),
            source: io::Error::from_raw_os_error(errno.raw_os_error()),
        }),
    }
}

fn read_backup_entry(
    root_fd: &rustix::fd::OwnedFd,
    base: &Path,
    rel: &Path,
) -> Result<Option<Vec<u8>>> {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};

    // App roots may contain deliberately mounted storage. Do not prohibit legitimate
    // mounts here; unlike file search, backup has no separate mount exclusion policy.
    // Resolve relative to the pinned root, never reopen a joined absolute pathname.
    let full = base.join(rel);
    let fd = match openat2(
        root_fd,
        rel,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(errno) => {
            return Err(CoreError::Io {
                path: full,
                source: io::Error::from_raw_os_error(errno.raw_os_error()),
            })
        }
    };
    let file = fs::File::from(fd);
    let metadata = file.metadata().map_err(|source| CoreError::Io {
        path: full.clone(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(CoreError::InvalidPath(format!(
            "refusing to read non-regular backup file: {}",
            full.display()
        )));
    }
    let mut out = Vec::new();
    file.take(MAX_BACKUP_FILE_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|source| CoreError::Io {
            path: full.clone(),
            source,
        })?;
    if out.len() as u64 > MAX_BACKUP_FILE_BYTES {
        return Err(CoreError::InvalidPath(format!(
            "backup file exceeds maximum allowed size: {}",
            full.display()
        )));
    }
    Ok(Some(out))
}

fn collect_entry(
    base: &Path,
    root: BackupRoot,
    rel: &str,
    out: &mut Vec<BackupFileEntry>,
    total_bytes: &mut u64,
) -> Result<()> {
    let rel_buf = validate_rel_path(rel)?;
    let Some(root_fd) = open_backup_root(base)? else {
        return Ok(());
    };
    let Some(bytes) = read_backup_entry(&root_fd, base, &rel_buf)? else {
        return Ok(());
    };
    let next_total = total_bytes.saturating_add(bytes.len() as u64);
    if next_total > MAX_BACKUP_TOTAL_BYTES {
        return Err(CoreError::InvalidPath(
            "backup archive exceeds maximum allowed total size".into(),
        ));
    }
    let content = String::from_utf8(bytes)
        .map_err(|_| CoreError::ConfigParse(format!("non-UTF-8 file in backup source: {rel}")))?;
    let sha256 = sha256_hex(content.as_bytes());
    *total_bytes = next_total;
    out.push(BackupFileEntry {
        root,
        rel_path: rel.to_string(),
        sha256,
        content,
    });
    Ok(())
}

fn collect_workflow_entries(
    data_dir: &Path,
    out: &mut Vec<BackupFileEntry>,
    total_bytes: &mut u64,
) -> Result<()> {
    let rel_dir = Path::new("automation/workflows");
    ensure_no_symlink_under(data_dir, rel_dir)?;
    let workflows_dir = data_dir.join(rel_dir);
    let meta = match fs::symlink_metadata(&workflows_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(CoreError::Io {
                path: workflows_dir,
                source,
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(CoreError::InvalidPath(format!(
            "refusing symlink directory: {}",
            workflows_dir.display()
        )));
    }
    if !meta.file_type().is_dir() {
        return Ok(());
    }
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(&workflows_dir).map_err(|source| CoreError::Io {
        path: workflows_dir.clone(),
        source,
    })? {
        let entry = entry.map_err(|source| CoreError::Io {
            path: workflows_dir.clone(),
            source,
        })?;
        let Ok(file_name) = entry.file_name().into_string() else {
            continue;
        };
        let rel = format!("automation/workflows/{file_name}");
        if !is_safe_workflow_rel(&rel) {
            continue;
        }
        let Ok(entry_meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !entry_meta.file_type().is_file() {
            continue;
        }
        names.insert(rel);
        if names.len() > MAX_BACKUP_WORKFLOW_FILES {
            let _ = names.pop_last();
        }
    }
    for rel in names {
        collect_entry(data_dir, BackupRoot::Data, &rel, out, total_bytes)?;
    }
    Ok(())
}

struct BackupJson(Vec<u8>);

impl Write for BackupJson {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()) as u64 > MAX_BACKUP_TOTAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "serialized backup exceeds the maximum allowed size",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Builds and verifies a backup manifest from `paths` and optionally writes it atomically to `dest`.
pub fn create_backup(
    paths: &AppPaths,
    config: &AppConfig,
    include_data: bool,
    dest: Option<&Path>,
) -> Result<BackupManifest> {
    let mut files = Vec::new();
    let mut total_bytes = 0u64;

    collect_entry(
        &paths.config_dir,
        BackupRoot::Config,
        "config.toml",
        &mut files,
        &mut total_bytes,
    )?;
    collect_entry(
        &paths.config_dir,
        BackupRoot::Config,
        "desktop.json",
        &mut files,
        &mut total_bytes,
    )?;

    if include_data {
        collect_entry(
            &paths.data_dir,
            BackupRoot::Data,
            "automation/todos.json",
            &mut files,
            &mut total_bytes,
        )?;
        collect_entry(
            &paths.data_dir,
            BackupRoot::Data,
            "nearby/history.json",
            &mut files,
            &mut total_bytes,
        )?;
        collect_entry(
            &paths.state_dir,
            BackupRoot::State,
            "commands.json",
            &mut files,
            &mut total_bytes,
        )?;
        collect_entry(
            &paths.state_dir,
            BackupRoot::State,
            "bookmarks.json",
            &mut files,
            &mut total_bytes,
        )?;
        collect_workflow_entries(&paths.data_dir, &mut files, &mut total_bytes)?;
    }

    files.sort_by(|a, b| (a.root, &a.rel_path).cmp(&(b.root, &b.rel_path)));
    let manifest_sha256 = compute_manifest_digest(&files);
    let manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        config_schema_version: config.schema_version,
        created_at: Utc::now().to_rfc3339(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        files,
        manifest_sha256,
    };

    if let Some(target) = dest {
        let mut json = BackupJson(Vec::new());
        serde_json::to_writer_pretty(&mut json, &manifest)
            .map_err(|err| CoreError::ConfigParse(err.to_string()))?;
        write_atomic_private_file(target, &json.0)?;
    }
    Ok(manifest)
}

/// Parses and validates a backup manifest (format version, relative paths, file & manifest SHA-256).
pub fn verify_backup_bytes(raw: &[u8]) -> Result<BackupManifest> {
    if raw.len() as u64 > MAX_BACKUP_TOTAL_BYTES {
        return Err(CoreError::ConfigParse(
            "backup file exceeds maximum allowed size".into(),
        ));
    }
    let manifest: BackupManifest = serde_json::from_slice(raw)
        .map_err(|err| CoreError::ConfigParse(format!("corrupt backup JSON: {err}")))?;
    if manifest.format_version != BACKUP_FORMAT_VERSION {
        return Err(CoreError::UnsupportedConfigVersion {
            found: manifest.format_version,
            supported: BACKUP_FORMAT_VERSION,
        });
    }
    let mut seen = BTreeMap::new();
    let mut total = 0u64;
    for entry in &manifest.files {
        validate_rel_path(&entry.rel_path)?;
        if !is_allowed_backup_entry(entry.root, &entry.rel_path) {
            return Err(CoreError::ConfigParse(format!(
                "disallowed backup entry path: {:?}",
                (entry.root, &entry.rel_path)
            )));
        }
        if entry.content.len() as u64 > MAX_BACKUP_FILE_BYTES {
            return Err(CoreError::ConfigParse(format!(
                "backup entry exceeds size limit: {}",
                entry.rel_path
            )));
        }
        total = total.saturating_add(entry.content.len() as u64);
        if total > MAX_BACKUP_TOTAL_BYTES {
            return Err(CoreError::ConfigParse(
                "backup total expanded size exceeds limit".into(),
            ));
        }
        let key = (entry.root, entry.rel_path.clone());
        if seen.insert(key, ()).is_some() {
            return Err(CoreError::ConfigParse(format!(
                "duplicate backup entry: {}",
                entry.rel_path
            )));
        }
        let actual = sha256_hex(entry.content.as_bytes());
        if actual != entry.sha256 {
            return Err(CoreError::ConfigParse(format!(
                "checksum mismatch for backup entry: {}",
                entry.rel_path
            )));
        }
    }
    let expected_manifest = compute_manifest_digest(&manifest.files);
    if expected_manifest != manifest.manifest_sha256 {
        return Err(CoreError::ConfigParse(
            "backup manifest checksum mismatch".into(),
        ));
    }
    Ok(manifest)
}

/// Restores a verified backup archive into `paths` according to `policy`.
///
/// Rejects corrupt archives, symlinks, and manifest mismatches before touching any live file.
pub fn restore_backup(
    paths: &AppPaths,
    backup_path: &Path,
    policy: RestoreConflictPolicy,
) -> Result<RestoreReport> {
    let raw =
        read_file_bounded_nofollow(backup_path, MAX_BACKUP_TOTAL_BYTES)?.ok_or_else(|| {
            CoreError::Io {
                path: backup_path.to_path_buf(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "backup file not found"),
            }
        })?;
    let manifest = verify_backup_bytes(&raw)?;

    // Pre-validate all target paths (including intermediate directory symlinks) before mutating disk.
    let mut planned = Vec::with_capacity(manifest.files.len());
    for entry in &manifest.files {
        let base = match entry.root {
            BackupRoot::Config => &paths.config_dir,
            BackupRoot::Data => &paths.data_dir,
            BackupRoot::State => &paths.state_dir,
        };
        let rel = validate_rel_path(&entry.rel_path)?;
        ensure_no_symlink_under(base, &rel)?;
        let target = base.join(&rel);
        let exists = check_target_not_symlink(&target)?;
        if exists && policy == RestoreConflictPolicy::Fail {
            return Err(CoreError::InvalidPath(format!(
                "restore conflict at existing file: {}",
                target.display()
            )));
        }
        planned.push((entry, target, exists));
    }

    let mut report = RestoreReport {
        restored: Vec::new(),
        skipped: Vec::new(),
        kept_both: Vec::new(),
        safety_backups: Vec::new(),
    };
    let mut rollback_items: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();

    for (entry, target, exists) in planned {
        let label = format!("{:?}:{}", entry.root, entry.rel_path);
        let step_res: Result<()> = (|| {
            if exists {
                match policy {
                    RestoreConflictPolicy::Skip => {
                        report.skipped.push(label);
                    }
                    RestoreConflictPolicy::KeepBoth => {
                        let short = entry.sha256.chars().take(8).collect::<String>();
                        let file_name = target
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("file");
                        let sibling =
                            target.with_file_name(format!("{file_name}.restored.{short}"));
                        check_target_not_symlink(&sibling)?;
                        let prev = read_file_bounded_nofollow(&sibling, MAX_BACKUP_FILE_BYTES)?;
                        write_atomic_private_file(&sibling, entry.content.as_bytes())?;
                        rollback_items.push((sibling, prev));
                        report.kept_both.push(label);
                    }
                    RestoreConflictPolicy::Overwrite => {
                        let old_bytes = read_file_bounded_nofollow(&target, MAX_BACKUP_FILE_BYTES)?;
                        if let Some(ref bytes) = old_bytes {
                            let old_short = sha256_hex(bytes).chars().take(8).collect::<String>();
                            let file_name = target
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("file");
                            let bak = target
                                .with_file_name(format!("{file_name}.pre-restore.{old_short}.bak"));
                            check_target_not_symlink(&bak)?;
                            write_atomic_private_file(&bak, bytes)?;
                            report.safety_backups.push(bak);
                        }
                        write_atomic_private_file(&target, entry.content.as_bytes())?;
                        rollback_items.push((target, old_bytes));
                        report.restored.push(label);
                    }
                    RestoreConflictPolicy::Fail => {}
                }
            } else {
                write_atomic_private_file(&target, entry.content.as_bytes())?;
                rollback_items.push((target, None));
                report.restored.push(label);
            }
            Ok(())
        })();

        if let Err(err) = step_res {
            let mut rollback_errs = Vec::new();
            for (path, prev_opt) in rollback_items.into_iter().rev() {
                let rb = match prev_opt {
                    Some(prev) => write_atomic_private_file(&path, &prev),
                    None => match fs::remove_file(&path) {
                        Ok(()) => Ok(()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        Err(source) => Err(CoreError::Io {
                            path: path.clone(),
                            source,
                        }),
                    },
                };
                if let Err(rb_err) = rb {
                    rollback_errs.push(format!("{}: {rb_err}", path.display()));
                }
            }
            if !rollback_errs.is_empty() {
                return Err(CoreError::InvalidPath(format!(
                    "restore failed ({err}); rollback errors: {}",
                    rollback_errs.join("; ")
                )));
            }
            return Err(err);
        }
    }

    Ok(report)
}

fn dir_size_bounded(dir: &Path, depth: u8) -> u64 {
    if depth > 8 {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        total = total.saturating_add(dir_size_bounded(&entry.path(), depth + 1));
    }
    total
}

/// Computes which managed XDG directories would be removed or kept for `mode`.
pub fn plan_data_removal(paths: &AppPaths, mode: DataRemovalMode) -> DataRemovalPlan {
    let (to_remove, to_keep) = match mode {
        DataRemovalMode::KeepAll => (
            Vec::new(),
            vec![
                paths.config_dir.clone(),
                paths.data_dir.clone(),
                paths.cache_dir.clone(),
                paths.state_dir.clone(),
                paths.runtime_dir.clone(),
            ],
        ),
        DataRemovalMode::DeleteCache => (
            vec![paths.cache_dir.clone()],
            vec![
                paths.config_dir.clone(),
                paths.data_dir.clone(),
                paths.state_dir.clone(),
                paths.runtime_dir.clone(),
            ],
        ),
        DataRemovalMode::DeleteDataKeepConfig => (
            vec![
                paths.data_dir.clone(),
                paths.cache_dir.clone(),
                paths.state_dir.clone(),
            ],
            vec![paths.config_dir.clone(), paths.runtime_dir.clone()],
        ),
        DataRemovalMode::DeleteAll => (
            vec![
                paths.config_dir.clone(),
                paths.data_dir.clone(),
                paths.cache_dir.clone(),
                paths.state_dir.clone(),
                paths.runtime_dir.clone(),
            ],
            Vec::new(),
        ),
    };
    let estimated_bytes = to_remove.iter().map(|d| dir_size_bounded(d, 0)).sum();
    DataRemovalPlan {
        mode,
        to_remove,
        to_keep,
        estimated_bytes,
    }
}

/// Executes a data removal plan after verifying `confirmed` and ensuring no symlinks are followed.
pub fn execute_data_removal(
    paths: &AppPaths,
    mode: DataRemovalMode,
    confirmed: bool,
) -> Result<DataRemovalPlan> {
    let plan = plan_data_removal(paths, mode);
    if !confirmed {
        return Err(CoreError::InvalidPath(
            "data removal requires explicit confirmation".into(),
        ));
    }
    let home_dir = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    for dir in &plan.to_remove {
        if dir.components().count() < 3 || home_dir.as_deref() == Some(dir.as_path()) {
            return Err(CoreError::InvalidPath(format!(
                "refusing to delete unsafe broad root directory: {}",
                dir.display()
            )));
        }
        ensure_no_symlink_ancestors(dir)?;
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::InvalidPath(format!(
                        "refusing to delete symlink directory: {}",
                        dir.display()
                    )));
                }
                if meta.is_dir() {
                    fs::remove_dir_all(dir).map_err(|source| CoreError::Io {
                        path: dir.clone(),
                        source,
                    })?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CoreError::Io {
                    path: dir.clone(),
                    source,
                });
            }
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safe_fs::random_hex_id;

    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ltk-backup-{label}-{}-{}",
            std::process::id(),
            random_hex_id().unwrap_or_else(|_| "0".into())
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn backup_restore_handles_corrupt_conflict_and_removal() -> Result<()> {
        let src_root = temp_root("src");
        let dst_root = temp_root("dst");
        let src = AppPaths::from_root(&src_root);
        let dst = AppPaths::from_root(&dst_root);
        src.ensure_dirs()?;
        dst.ensure_dirs()?;

        write_atomic_private_file(&src.config_file(), b"schema_version = 3\n")?;
        write_atomic_private_file(
            &src.config_dir.join("desktop.json"),
            b"{\"schema_version\":1}",
        )?;
        let bundle = src_root.join("backup.json");
        let manifest = create_backup(&src, &AppConfig::default(), true, Some(&bundle))?;
        assert_eq!(manifest.files.len(), 2);

        // Corrupt archive rejected without touching dst.
        let corrupt = src_root.join("corrupt.json");
        let mut tampered = manifest.clone();
        tampered.files[0].content = "schema_version = 999\n".into();
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap_or_default();
        write_atomic_private_file(&corrupt, &tampered_bytes)?;
        assert!(restore_backup(&dst, &corrupt, RestoreConflictPolicy::Overwrite).is_err());
        assert!(!dst.config_file().exists());

        // Seed existing config in dst and test Fail / Skip / KeepBoth / Overwrite.
        write_atomic_private_file(&dst.config_file(), b"existing = true\n")?;
        assert!(restore_backup(&dst, &bundle, RestoreConflictPolicy::Fail).is_err());
        assert!(!dst.config_dir.join("desktop.json").exists());

        let skip_rep = restore_backup(&dst, &bundle, RestoreConflictPolicy::Skip)?;
        assert_eq!(skip_rep.skipped.len(), 1);
        assert_eq!(skip_rep.restored.len(), 1);

        let keep_rep = restore_backup(&dst, &bundle, RestoreConflictPolicy::KeepBoth)?;
        assert_eq!(keep_rep.kept_both.len(), 2);

        let ow_rep = restore_backup(&dst, &bundle, RestoreConflictPolicy::Overwrite)?;
        assert_eq!(ow_rep.restored.len(), 2);
        assert_eq!(ow_rep.safety_backups.len(), 2);

        // Selective data removal keeps config.
        write_atomic_private_file(&dst.data_dir.join("item.bin"), b"12345")?;
        write_atomic_private_file(&dst.cache_dir.join("tmp.bin"), b"123")?;
        assert!(execute_data_removal(&dst, DataRemovalMode::DeleteDataKeepConfig, false).is_err());
        let plan = execute_data_removal(&dst, DataRemovalMode::DeleteDataKeepConfig, true)?;
        assert!(plan.estimated_bytes >= 8);
        assert!(dst.config_file().exists());
        assert!(!dst.data_dir.exists());

        // Reject backup containing disallowed relative path (e.g. network_journal.json).
        let crafted = src_root.join("crafted.json");
        let bad_entry = BackupFileEntry {
            root: BackupRoot::Data,
            rel_path: "nearby/network_journal.json".into(),
            sha256: sha256_hex(b"{}"),
            content: "{}".into(),
        };
        let bad_manifest = BackupManifest {
            format_version: BACKUP_FORMAT_VERSION,
            config_schema_version: 3,
            created_at: Utc::now().to_rfc3339(),
            app_version: "0.1.0".into(),
            manifest_sha256: compute_manifest_digest(std::slice::from_ref(&bad_entry)),
            files: vec![bad_entry],
        };
        write_atomic_private_file(
            &crafted,
            &serde_json::to_vec(&bad_manifest).unwrap_or_default(),
        )?;
        assert!(restore_backup(&dst, &crafted, RestoreConflictPolicy::Overwrite).is_err());

        // Reject symlinked intermediate directory during restore.
        let outside = temp_root("outside");
        fs::create_dir_all(&outside).map_err(|source| CoreError::Io {
            path: outside.clone(),
            source,
        })?;
        let data_sub = dst.data_dir.join("automation");
        let _ = fs::remove_dir_all(&data_sub);
        let _ = fs::create_dir_all(&dst.data_dir);
        assert!(std::os::unix::fs::symlink(&outside, &data_sub).is_ok());
        let todo_entry = BackupFileEntry {
            root: BackupRoot::Data,
            rel_path: "automation/todos.json".into(),
            sha256: sha256_hex(b"[]"),
            content: "[]".into(),
        };
        let sym_manifest = BackupManifest {
            format_version: BACKUP_FORMAT_VERSION,
            config_schema_version: 3,
            created_at: Utc::now().to_rfc3339(),
            app_version: "0.1.0".into(),
            manifest_sha256: compute_manifest_digest(std::slice::from_ref(&todo_entry)),
            files: vec![todo_entry],
        };
        let sym_bundle = src_root.join("sym.json");
        write_atomic_private_file(
            &sym_bundle,
            &serde_json::to_vec(&sym_manifest).unwrap_or_default(),
        )?;
        assert!(restore_backup(&dst, &sym_bundle, RestoreConflictPolicy::Overwrite).is_err());
        assert!(!outside.join("todos.json").exists());
        let _ = fs::remove_dir_all(&outside);

        let _ = fs::remove_dir_all(&src_root);
        let _ = fs::remove_dir_all(&dst_root);
        Ok(())
    }

    #[test]
    fn backup_restore_state_and_safe_workflows_only() -> Result<()> {
        let src_root = temp_root("wf-src");
        let dst_root = temp_root("wf-dst");
        let src = AppPaths::from_root(&src_root);
        let dst = AppPaths::from_root(&dst_root);
        src.ensure_dirs()?;
        dst.ensure_dirs()?;

        write_atomic_private_file(&src.state_dir.join("commands.json"), b"{\"commands\":{}}")?;
        write_atomic_private_file(&src.state_dir.join("bookmarks.json"), b"{\"bookmarks\":{}}")?;
        let wf_dir = src.data_dir.join("automation/workflows");
        write_atomic_private_file(&wf_dir.join("demo.json"), b"{\"id\":\"demo\"}")?;
        write_atomic_private_file(&wf_dir.join(".hidden.json"), b"{}")?;
        write_atomic_private_file(&wf_dir.join("sub/nested.json"), b"{}")?;
        let secret = src_root.join("secret.json");
        write_atomic_private_file(&secret, b"{\"secret\":true}")?;
        assert!(std::os::unix::fs::symlink(&secret, wf_dir.join("linked.json")).is_ok());

        let bundle = src_root.join("bundle.json");
        let manifest = create_backup(&src, &AppConfig::default(), true, Some(&bundle))?;
        let keys: Vec<(BackupRoot, &str)> = manifest
            .files
            .iter()
            .map(|e| (e.root, e.rel_path.as_str()))
            .collect();
        assert_eq!(
            keys,
            vec![
                (BackupRoot::Data, "automation/workflows/demo.json"),
                (BackupRoot::State, "bookmarks.json"),
                (BackupRoot::State, "commands.json"),
            ]
        );

        let report = restore_backup(&dst, &bundle, RestoreConflictPolicy::Overwrite)?;
        assert_eq!(report.restored.len(), 3);
        assert_eq!(
            fs::read_to_string(dst.state_dir.join("commands.json"))
                .ok()
                .as_deref(),
            Some("{\"commands\":{}}")
        );
        assert_eq!(
            fs::read_to_string(dst.state_dir.join("bookmarks.json"))
                .ok()
                .as_deref(),
            Some("{\"bookmarks\":{}}")
        );
        assert_eq!(
            fs::read_to_string(dst.data_dir.join("automation/workflows/demo.json"))
                .ok()
                .as_deref(),
            Some("{\"id\":\"demo\"}")
        );

        for (bad_root, bad_rel) in [
            (BackupRoot::Data, "automation/workflows/../secret.json"),
            (BackupRoot::Data, "automation/workflows/sub/a.json"),
            (BackupRoot::Data, "automation/workflows/.hidden.json"),
            (BackupRoot::Data, "automation/workflows/.json"),
            (BackupRoot::State, "automation/runs/run.json"),
        ] {
            let bad_entry = BackupFileEntry {
                root: bad_root,
                rel_path: bad_rel.into(),
                sha256: sha256_hex(b"{}"),
                content: "{}".into(),
            };
            let crafted = BackupManifest {
                format_version: BACKUP_FORMAT_VERSION,
                config_schema_version: 3,
                created_at: Utc::now().to_rfc3339(),
                app_version: "0.1.0".into(),
                manifest_sha256: compute_manifest_digest(std::slice::from_ref(&bad_entry)),
                files: vec![bad_entry],
            };
            let bytes = serde_json::to_vec(&crafted).unwrap_or_default();
            assert!(
                verify_backup_bytes(&bytes).is_err(),
                "expected reject for {bad_rel}"
            );
        }

        // Verify 64-file cap for collected workflow definitions.
        let cap_root = temp_root("wf-cap");
        let cap = AppPaths::from_root(&cap_root);
        cap.ensure_dirs()?;
        let cap_wf = cap.data_dir.join("automation/workflows");
        for i in 0..70 {
            write_atomic_private_file(&cap_wf.join(format!("wf-{i:03}.json")), b"{}")?;
        }
        let cap_manifest = create_backup(&cap, &AppConfig::default(), true, None)?;
        assert_eq!(cap_manifest.files.len(), MAX_BACKUP_WORKFLOW_FILES);

        let _ = fs::remove_dir_all(&cap_root);
        let _ = fs::remove_dir_all(&src_root);
        let _ = fs::remove_dir_all(&dst_root);
        Ok(())
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn backup_reads_only_through_pinned_root_and_refuses_symlinks() -> Result<()> {
        let dir = temp_root("pinned-root");
        let base = dir.join("root");
        let outside = dir.join("outside");
        let moved = dir.join("moved");
        fs::create_dir_all(base.join("sub")).map_err(|source| CoreError::Io {
            path: base.clone(),
            source,
        })?;
        write_atomic_private_file(&base.join("sub/settings.json"), b"original")?;
        write_atomic_private_file(&outside.join("settings.json"), b"outside")?;
        let fd = open_backup_root(&base)?.expect("synthetic root exists");
        assert_eq!(
            read_backup_entry(&fd, &base, Path::new("sub/settings.json"))?,
            Some(b"original".to_vec())
        );
        assert!(read_backup_entry(&fd, &base, Path::new("sub/missing.json"))?.is_none());
        assert!(read_backup_entry(&fd, &base, Path::new("sub")).is_err());
        assert!(std::os::unix::fs::symlink(&outside, base.join("linked")).is_ok());
        assert!(read_backup_entry(&fd, &base, Path::new("linked/settings.json")).is_err());
        assert!(
            std::os::unix::fs::symlink(outside.join("settings.json"), base.join("link.json"))
                .is_ok()
        );
        assert!(read_backup_entry(&fd, &base, Path::new("link.json")).is_err());
        assert!(fs::rename(&base, &moved).is_ok());
        assert!(std::os::unix::fs::symlink(&outside, &base).is_ok());
        assert!(open_backup_root(&base).is_err());
        assert_eq!(
            read_backup_entry(&fd, &base, Path::new("sub/settings.json"))?,
            Some(b"original".to_vec())
        );
        assert!(open_backup_root(&dir.join("missing"))?.is_none());
        drop(fd);
        assert!(fs::remove_dir_all(&dir).is_ok());
        Ok(())
    }

    #[test]
    fn rejects_over_limit_serialized_backup_without_replacing_destination() -> Result<()> {
        let root = temp_root("encoded-cap");
        let paths = AppPaths::from_root(&root);
        paths.ensure_dirs()?;

        // Every NUL uses six bytes when encoded as a JSON string. The raw entry
        // fits both source limits, but its archive representation does not.
        let source = paths.data_dir.join("automation/workflows/large.json");
        write_atomic_private_file(&source, &vec![0; 3 * 1024 * 1024])?;
        let dest = root.join("backup.json");
        write_atomic_private_file(&dest, b"prior backup")?;

        let result = create_backup(&paths, &AppConfig::default(), true, Some(&dest));
        assert!(result.is_err());
        assert_eq!(
            fs::read(&dest).ok().as_deref(),
            Some(b"prior backup".as_slice())
        );
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
