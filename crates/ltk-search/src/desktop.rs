//! XDG `.desktop` entry parser, command registry, bookmark store, and consent-gated launcher.

use crate::error::{Result, SearchError};
use ltk_core::safe_fs::read_file_bounded_nofollow;
use ltk_core::{write_atomic_private, CoreError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_STORE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DESKTOP_FILE_BYTES: u64 = 256 * 1024;
const MAX_DESKTOP_SCAN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DESKTOP_SCAN_ENTRIES: usize = 4096;

fn load_store_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    read_file_bounded_nofollow(path, MAX_STORE_FILE_BYTES).map_err(|err| match err {
        CoreError::Io { path, source } => SearchError::Io { path, source },
        CoreError::InvalidPath(msg) => {
            if msg.contains("symlink") {
                SearchError::SymlinkRejected(path.to_path_buf())
            } else {
                SearchError::CorruptIndex(msg)
            }
        }
        other => SearchError::CorruptIndex(other.to_string()),
    })
}

/// Parsed freedesktop `.desktop` application entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopEntry {
    /// Entry identifier (stem of the `.desktop` filename).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Optional generic name.
    pub generic_name: Option<String>,
    /// Launch command with freedesktop field codes stripped.
    pub exec: String,
    /// Optional icon name or path.
    pub icon: Option<String>,
    /// Search keywords.
    pub keywords: Vec<String>,
    /// Source `.desktop` file path.
    pub source_path: PathBuf,
    /// Always requires explicit caller confirmation before spawning.
    pub requires_confirmation: bool,
}

/// User-defined launcher command (never executed automatically without explicit consent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandItem {
    /// Stable command ID.
    pub id: String,
    /// Display title.
    pub title: String,
    /// Program and arguments (executed directly without invoking a shell).
    pub program: String,
    /// Argument list.
    #[serde(default)]
    pub args: Vec<String>,
    /// Confirmation indicator in the stored format. The launcher always requires consent.
    pub requires_confirmation: bool,
}

impl CommandItem {
    /// Guards execution behind explicit confirmation.
    pub fn ensure_authorized(&self, confirmed: bool) -> Result<()> {
        if !confirmed {
            return Err(SearchError::ConfirmationRequired(self.title.clone()));
        }
        Ok(())
    }
}

/// Saved quick-launch bookmark (URL or local path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkItem {
    /// Stable bookmark ID.
    pub id: String,
    /// Display title.
    pub title: String,
    /// Target URI or filesystem path.
    pub target: String,
    /// Optional tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Persistent JSON-backed store for user commands.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CommandStore {
    /// Stored commands keyed by ID.
    pub commands: BTreeMap<String, CommandItem>,
}

impl CommandStore {
    /// Loads commands from `path` (returns empty store if missing).
    pub fn load(path: &Path) -> Result<Self> {
        let Some(bytes) = load_store_bytes(path)? else {
            return Ok(Self::default());
        };
        let mut store: Self = serde_json::from_slice(&bytes)?;
        for command in store.commands.values_mut() {
            command.requires_confirmation = true;
        }
        Ok(store)
    }

    /// Saves commands atomically with `0o600` exclusive temp file.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic_private(path, &bytes).map_err(|e| SearchError::CorruptIndex(e.to_string()))
    }

    /// Adds or updates a command (forces `requires_confirmation = true`).
    pub fn upsert(&mut self, mut item: CommandItem) {
        item.requires_confirmation = true;
        self.commands.insert(item.id.clone(), item);
    }

    /// Removes a command by ID.
    pub fn remove(&mut self, id: &str) -> Option<CommandItem> {
        self.commands.remove(id)
    }
}

/// Persistent JSON-backed store for quick-launch bookmarks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BookmarkStore {
    /// Stored bookmarks keyed by ID.
    pub bookmarks: BTreeMap<String, BookmarkItem>,
}

impl BookmarkStore {
    /// Loads bookmarks from `path` (returns empty store if missing).
    pub fn load(path: &Path) -> Result<Self> {
        let Some(bytes) = load_store_bytes(path)? else {
            return Ok(Self::default());
        };
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Saves bookmarks atomically with `0o600` exclusive temp file.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic_private(path, &bytes).map_err(|e| SearchError::CorruptIndex(e.to_string()))
    }

    /// Adds or updates a bookmark.
    pub fn upsert(&mut self, item: BookmarkItem) {
        self.bookmarks.insert(item.id.clone(), item);
    }

    /// Removes a bookmark by ID.
    pub fn remove(&mut self, id: &str) -> Option<BookmarkItem> {
        self.bookmarks.remove(id)
    }
}

/// Resolves XDG application directories ordered from lowest to highest precedence
/// so later directories override earlier ones when deduplicating by desktop `id`.
pub fn xdg_application_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let data_dirs = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_string());
    // Reverse XDG_DATA_DIRS so highest-priority system dir wins last.
    for part in data_dirs.split(':').rev() {
        if !part.is_empty() {
            dirs.push(PathBuf::from(part).join("applications"));
        }
    }
    if let Some(xdg_home) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(xdg_home).join("applications"));
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(home).join(".local/share/applications"));
    }
    dirs
}

/// Parses a single `.desktop` file content string. Returns `None` for hidden or non-application entries.
pub fn parse_desktop_entry(path: &Path, content: &str) -> Option<DesktopEntry> {
    let mut in_section = false;
    let mut entry_type: Option<String> = None;
    let mut name: Option<String> = None;
    let mut generic_name: Option<String> = None;
    let mut exec_raw: Option<String> = None;
    let mut icon: Option<String> = None;
    let mut keywords: Vec<String> = Vec::new();
    let mut hidden = false;
    let mut no_display = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == "[Desktop Entry]";
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "Type" => entry_type = Some(val.to_string()),
            "Name" if name.is_none() => name = Some(val.to_string()),
            "GenericName" if generic_name.is_none() => generic_name = Some(val.to_string()),
            "Exec" if exec_raw.is_none() => exec_raw = Some(val.to_string()),
            "Icon" if icon.is_none() => icon = Some(val.to_string()),
            "Keywords" => {
                keywords = val
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
            }
            "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
            "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if hidden || no_display || entry_type.as_deref() != Some("Application") {
        return None;
    }
    let name = name?;
    let exec = strip_field_codes(&exec_raw?);
    if exec.is_empty() {
        return None;
    }
    let id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.clone());

    Some(DesktopEntry {
        id,
        name,
        generic_name,
        exec,
        icon,
        keywords,
        source_path: path.to_path_buf(),
        requires_confirmation: true,
    })
}

fn strip_field_codes(exec: &str) -> String {
    exec.split_whitespace()
        .filter(|tok| {
            !matches!(
                *tok,
                "%f" | "%F"
                    | "%u"
                    | "%U"
                    | "%d"
                    | "%D"
                    | "%n"
                    | "%N"
                    | "%i"
                    | "%c"
                    | "%k"
                    | "%v"
                    | "%m"
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn read_desktop_entry(path: &Path, remaining_bytes: u64) -> Option<(Vec<u8>, bool)> {
    // Exported application entries, including Flatpak launchers, can be regular-file symlinks.
    // Inspect the descriptor as well so a concurrent replacement cannot introduce a special file.
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    let limit = MAX_DESKTOP_FILE_BYTES.min(remaining_bytes);
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    let complete = bytes.len() as u64 <= limit;
    Some((bytes, complete))
}

/// Scans XDG application directories for visible `.desktop` entries with bounded file reads
/// and traversal. Later directories override earlier ones when deduplicating by `id`.
pub fn scan_desktop_entries(dirs: &[PathBuf]) -> Vec<DesktopEntry> {
    let mut by_id = BTreeMap::new();
    let mut visited = 0;
    let mut remaining_bytes = MAX_DESKTOP_SCAN_BYTES;
    'directories: for dir in dirs.iter().rev().take(32) {
        let Ok(read_dir) = fs::read_dir(dir) else {
            continue;
        };
        for item in read_dir {
            if visited >= MAX_DESKTOP_SCAN_ENTRIES || remaining_bytes == 0 {
                break 'directories;
            }
            visited += 1;
            let Ok(item) = item else {
                continue;
            };
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Some((bytes, complete)) = read_desktop_entry(&path, remaining_bytes) else {
                continue;
            };
            remaining_bytes = remaining_bytes.saturating_sub(bytes.len() as u64);
            if !complete {
                continue;
            }
            let Ok(content) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if let Some(entry) = parse_desktop_entry(&path, content) {
                by_id.entry(entry.id.clone()).or_insert(entry);
            }
        }
    }
    let mut entries: Vec<DesktopEntry> = by_id.into_values().collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    entries
}

/// Filters `.desktop` entries matching `query` across name, generic name, ID, and keywords.
pub fn search_desktop_entries<'a>(
    entries: &'a [DesktopEntry],
    query: &str,
    limit: usize,
) -> Vec<&'a DesktopEntry> {
    let q = query.to_lowercase();
    entries
        .iter()
        .filter(|e| {
            q.is_empty()
                || e.name.to_lowercase().contains(&q)
                || e.id.to_lowercase().contains(&q)
                || e.generic_name
                    .as_ref()
                    .is_some_and(|g| g.to_lowercase().contains(&q))
                || e.keywords.iter().any(|k| k.to_lowercase().contains(&q))
        })
        .take(limit.max(1))
        .collect()
}

fn parse_desktop_exec_args(exec: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = exec.chars().peekable();
    let mut quote: Option<char> = None;

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some('"') => match ch {
                '"' => quote = None,
                '\\' => {
                    let Some(esc) = chars.next() else {
                        return Err(SearchError::InvalidQuery(
                            "unterminated escape in desktop Exec line".into(),
                        ));
                    };
                    match esc {
                        '"' | '`' | '$' | '\\' => cur.push(esc),
                        other => {
                            cur.push('\\');
                            cur.push(other);
                        }
                    }
                }
                other => cur.push(other),
            },
            Some(_) => {}
            None => match ch {
                c if c.is_ascii_whitespace() => {
                    if in_token {
                        args.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                '\'' | '"' => {
                    in_token = true;
                    quote = Some(ch);
                }
                '\\' => {
                    in_token = true;
                    let Some(esc) = chars.next() else {
                        return Err(SearchError::InvalidQuery(
                            "unterminated escape in desktop Exec line".into(),
                        ));
                    };
                    cur.push(esc);
                }
                other => {
                    in_token = true;
                    cur.push(other);
                }
            },
        }
    }
    if quote.is_some() {
        return Err(SearchError::InvalidQuery(
            "unclosed quote in desktop Exec line".into(),
        ));
    }
    if in_token {
        args.push(cur);
    }
    Ok(args)
}

/// Launches a desktop entry directly (no shell) only when `confirmed` is `true`.
pub fn launch_desktop_entry(entry: &DesktopEntry, confirmed: bool) -> Result<u32> {
    if entry.requires_confirmation && !confirmed {
        return Err(SearchError::ConfirmationRequired(entry.name.clone()));
    }
    let parts = parse_desktop_exec_args(&entry.exec)?;
    let Some((program, args)) = parts.split_first() else {
        return Err(SearchError::ConfirmationRequired("empty exec line".into()));
    };
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| SearchError::Io {
            path: entry.source_path.clone(),
            source,
        })?;
    Ok(child.id())
}

/// Executes a registered user command directly (no shell) only when `confirmed` is `true`.
pub fn run_command_item(item: &CommandItem, confirmed: bool) -> Result<u32> {
    item.ensure_authorized(confirmed)?;
    let child = Command::new(&item.program)
        .args(&item.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| SearchError::Io {
            path: PathBuf::from(&item.program),
            source,
        })?;
    Ok(child.id())
}

/// Opens a bookmark target using `xdg-open` only when `confirmed` is `true`.
pub fn open_bookmark(item: &BookmarkItem, confirmed: bool) -> Result<u32> {
    if !confirmed {
        return Err(SearchError::ConfirmationRequired(item.title.clone()));
    }
    let child = Command::new("xdg-open")
        .arg(&item.target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| SearchError::Io {
            path: PathBuf::from("xdg-open"),
            source,
        })?;
    Ok(child.id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_desktop_dedups_and_enforces_confirmation() {
        let sample = r#"
[Desktop Entry]
Type=Application
Name=Files
GenericName=File Manager
Exec=nautilus --new-window %U
Icon=org.gnome.Nautilus
Keywords=folder;manager;explore;
"#;
        let parsed = parse_desktop_entry(
            Path::new("/usr/share/applications/nautilus.desktop"),
            sample,
        );
        assert!(parsed.is_some());
        if let Some(e) = parsed {
            assert_eq!(e.name, "Files");
            assert_eq!(e.exec, "nautilus --new-window");
            assert!(matches!(
                launch_desktop_entry(&e, false),
                Err(SearchError::ConfirmationRequired(_))
            ));
        }

        let cmd = CommandItem {
            id: "echo".to_string(),
            title: "Echo Test".to_string(),
            program: "/bin/true".to_string(),
            args: vec![],
            requires_confirmation: true,
        };
        assert!(matches!(
            run_command_item(&cmd, false),
            Err(SearchError::ConfirmationRequired(_))
        ));
        assert!(run_command_item(&cmd, true).is_ok());

        let bm = BookmarkItem {
            id: "docs".to_string(),
            title: "Docs".to_string(),
            target: "https://example.com".to_string(),
            tags: vec!["ref".to_string()],
        };
        assert!(matches!(
            open_bookmark(&bm, false),
            Err(SearchError::ConfirmationRequired(_))
        ));
    }

    #[test]
    fn command_and_bookmark_stores_persist_atomically() {
        let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
        let base = std::env::temp_dir().join(format!("ltk-stores-{nonce}"));
        let cmd_path = base.join("commands.json");
        let bm_path = base.join("bookmarks.json");

        let mut cmds = CommandStore::default();
        cmds.upsert(CommandItem {
            id: "c1".to_string(),
            title: "Test".to_string(),
            program: "/bin/true".to_string(),
            args: vec![],
            requires_confirmation: false, // must be forced back to true!
        });
        assert!(cmds.save(&cmd_path).is_ok());
        let loaded_c = CommandStore::load(&cmd_path);
        assert!(loaded_c.is_ok_and(|s| s
            .commands
            .get("c1")
            .is_some_and(|c| c.requires_confirmation)));

        let mut imported = cmds;
        if let Some(item) = imported.commands.get_mut("c1") {
            item.requires_confirmation = false;
            assert!(matches!(
                item.ensure_authorized(false),
                Err(SearchError::ConfirmationRequired(_))
            ));
        }
        assert!(imported.save(&cmd_path).is_ok());
        assert!(CommandStore::load(&cmd_path).is_ok_and(|s| s
            .commands
            .get("c1")
            .is_some_and(|c| c.requires_confirmation)));

        let mut bms = BookmarkStore::default();
        bms.upsert(BookmarkItem {
            id: "b1".to_string(),
            title: "Home".to_string(),
            target: "/home".to_string(),
            tags: vec![],
        });
        assert!(bms.save(&bm_path).is_ok());
        let loaded_b = BookmarkStore::load(&bm_path);
        assert!(loaded_b.is_ok_and(|s| s.bookmarks.contains_key("b1")));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn deduplicates_desktop_entries_with_user_override() {
        let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
        let base = std::env::temp_dir().join(format!("ltk-desk-dedup-{nonce}"));
        let _ = std::fs::remove_dir_all(&base);
        let sys_dir = base.join("sys");
        let usr_dir = base.join("usr");
        assert!(std::fs::create_dir_all(&sys_dir).is_ok());
        assert!(std::fs::create_dir_all(&usr_dir).is_ok());

        let sys_entry = "[Desktop Entry]\nType=Application\nName=Arke System\nExec=arke\n";
        let usr_entry = "[Desktop Entry]\nType=Application\nName=Arke User\nExec=arke --custom\n";
        assert!(std::fs::write(sys_dir.join("arke.desktop"), sys_entry).is_ok());
        assert!(std::fs::write(usr_dir.join("arke.desktop"), usr_entry).is_ok());

        let exported = base.join("exported.desktop");
        let exported_entry = "[Desktop Entry]\nType=Application\nName=Exported\nExec=exported\n";
        assert!(fs::write(&exported, exported_entry).is_ok());
        assert!(std::os::unix::fs::symlink(&exported, usr_dir.join("exported.desktop")).is_ok());
        assert!(fs::create_dir(usr_dir.join("directory.desktop")).is_ok());
        let mut oversized =
            b"[Desktop Entry]\nType=Application\nName=Oversized\nExec=oversized\n".to_vec();
        oversized.resize(MAX_DESKTOP_FILE_BYTES as usize + 1, b' ');
        assert!(fs::write(usr_dir.join("oversized.desktop"), oversized).is_ok());

        let list = scan_desktop_entries(&[sys_dir, usr_dir]);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "Arke User");
        assert_eq!(list[0].exec, "arke --custom");
        assert_eq!(list[1].id, "exported");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_quoted_desktop_exec_arguments() {
        let parsed =
            parse_desktop_exec_args(r#""/opt/My App/runner" --name="a b" 'c d' "e\"f\\g""#);
        assert!(parsed.is_ok());
        if let Ok(args) = parsed {
            assert_eq!(
                args,
                vec!["/opt/My App/runner", "--name=a b", "c d", r#"e"f\g"#,]
            );
        }
        assert!(parse_desktop_exec_args(r#""/opt/My App/unclosed"#).is_err());
        assert!(parse_desktop_exec_args(r#"app trailing\"#).is_err());
    }
}
