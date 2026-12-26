//! XDG `.desktop` entry parser plus command and bookmark launcher items.

use crate::error::{Result, SearchError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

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
    /// Command template.
    pub command: String,
    /// Always `true` unless explicitly overridden by user policy.
    pub requires_confirmation: bool,
}

impl CommandItem {
    /// Guards execution behind explicit confirmation.
    pub fn ensure_authorized(&self, confirmed: bool) -> Result<()> {
        if self.requires_confirmation && !confirmed {
            return Err(SearchError::ConfirmationRequired(self.title.clone()));
        }
        Ok(())
    }
}

/// Saved quick-launch bookmark (URL or local path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkItem {
    /// Display title.
    pub title: String,
    /// Target URI or filesystem path.
    pub target: String,
    /// Optional tags.
    pub tags: Vec<String>,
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
                "%f" | "%F" | "%u" | "%U" | "%d" | "%D" | "%n" | "%N" | "%i" | "%c" | "%k" | "%v" | "%m"
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Scans XDG application directories for visible `.desktop` entries.
///
/// Deduplicates by desktop `id`; later directories override earlier ones (so
/// user `~/.local/share/applications` overrides `/usr/share/applications`).
pub fn scan_desktop_entries(dirs: &[PathBuf]) -> Vec<DesktopEntry> {
    let mut by_id = std::collections::BTreeMap::new();
    for dir in dirs {
        let Ok(read_dir) = std::fs::read_dir(dir) else {
            continue;
        };
        for item in read_dir.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&path) {
                if let Some(entry) = parse_desktop_entry(&path, &content) {
                    by_id.insert(entry.id.clone(), entry);
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_desktop_entry_and_skips_hidden() {
        let sample = r#"
[Desktop Entry]
Type=Application
Name=Files
GenericName=File Manager
Exec=nautilus --new-window %U
Icon=org.gnome.Nautilus
Keywords=folder;manager;explore;
"#;
        let parsed = parse_desktop_entry(Path::new("/usr/share/applications/nautilus.desktop"), sample);
        assert!(parsed.is_some());
        if let Some(e) = parsed {
            assert_eq!(e.name, "Files");
            assert_eq!(e.exec, "nautilus --new-window");
            assert!(e.requires_confirmation);
            assert_eq!(e.keywords.len(), 3);
        }

        let hidden = "[Desktop Entry]\nType=Application\nName=Hidden\nExec=foo\nNoDisplay=true\n";
        assert!(parse_desktop_entry(Path::new("h.desktop"), hidden).is_none());

        let cmd = CommandItem {
            id: "clean".to_string(),
            title: "Clean temp".to_string(),
            command: "echo hi".to_string(),
            requires_confirmation: true,
        };
        assert!(matches!(
            cmd.ensure_authorized(false),
            Err(SearchError::ConfirmationRequired(_))
        ));
        assert!(cmd.ensure_authorized(true).is_ok());
    }

    #[test]
    fn deduplicates_desktop_entries_with_user_override() {
        let base = std::env::temp_dir().join(format!("ltk-desk-dedup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sys_dir = base.join("sys");
        let usr_dir = base.join("usr");
        assert!(std::fs::create_dir_all(&sys_dir).is_ok());
        assert!(std::fs::create_dir_all(&usr_dir).is_ok());

        let sys_entry = "[Desktop Entry]\nType=Application\nName=Arke System\nExec=arke\n";
        let usr_entry = "[Desktop Entry]\nType=Application\nName=Arke User\nExec=arke --custom\n";
        assert!(std::fs::write(sys_dir.join("arke.desktop"), sys_entry).is_ok());
        assert!(std::fs::write(usr_dir.join("arke.desktop"), usr_entry).is_ok());

        let list = scan_desktop_entries(&[sys_dir, usr_dir]);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Arke User");
        assert_eq!(list[0].exec, "arke --custom");

        let _ = std::fs::remove_dir_all(&base);
    }
}
