//! Shared trust-boundary helpers for the LinuxToolKit keep-network nearby helper.
//!
//! This crate intentionally contains no root-only side effects: it validates that a helper
//! executable is a trusted, root-owned, non-user-writable installation and renders/updates the
//! narrowly scoped polkit rule that allows exactly one user to start that helper without a
//! password prompt. Administrative rule installation lives in the separate `ltk-nearby-admin`
//! binary so that a remembered transfer authorization can never invoke management operations.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Canonical installed path of the restricted transfer helper (whitelisted by the polkit rule).
pub const HELPER_PATH: &str = "/usr/bin/ltk-nearby-helper";
/// Canonical installed path of the administrative helper (never whitelisted by the polkit rule).
pub const ADMIN_PATH: &str = "/usr/bin/ltk-nearby-admin";
/// Legacy fixed polkit rule path (pre-per-user releases). Kept for safe migration/cleanup.
pub const LEGACY_POLKIT_RULE_PATH: &str =
    "/etc/polkit-1/rules.d/50-linuxtoolkit-nearby-helper.rules";
/// Directory containing LinuxToolKit polkit rules.
pub const POLKIT_RULES_DIR: &str = "/etc/polkit-1/rules.d";
/// Prefix shared by every LinuxToolKit-managed polkit rule file.
pub const POLKIT_RULE_PREFIX: &str = "50-linuxtoolkit-nearby-helper";
/// Marker comment that identifies a rule file as LinuxToolKit-managed.
pub const POLKIT_RULE_MARKER: &str = "Managed by LinuxToolKit ltk-nearby-helper";
/// Root-owned directories from which a passwordless-whitelisted helper may be executed.
pub const TRUSTED_HELPER_ROOTS: &[&str] = &["/usr/bin"];
/// Maximum accepted polkit rule size.
pub const MAX_RULE_BYTES: u64 = 64 * 1024;

/// Returns whether `uid`/`mode` describe a root-owned entry that is not group/world writable.
pub fn is_safe_root_entry(uid: u32, mode: u32) -> bool {
    uid == 0 && (mode & 0o022) == 0
}

/// Validates `username` as a conservative Unix account name (safe to embed in a JS string).
pub fn validate_username(username: &str) -> Result<(), String> {
    if username.is_empty()
        || username.len() > 32
        || username.starts_with('-')
        || !username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(format!("unsupported account name: {username:?}"));
    }
    Ok(())
}

/// Resolves a numeric uid to its account name using `/etc/passwd`.
pub fn username_for_uid(uid: u32) -> Result<String, String> {
    let passwd =
        fs::read_to_string("/etc/passwd").map_err(|e| format!("cannot read /etc/passwd: {e}"))?;
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        let _password = fields.next();
        let Some(raw_uid) = fields.next() else {
            continue;
        };
        if raw_uid.parse::<u32>().ok() == Some(uid) {
            validate_username(name)?;
            return Ok(name.to_string());
        }
    }
    Err(format!("uid {uid} has no local /etc/passwd account"))
}

/// Resolves the unprivileged requesting user recorded by `pkexec` or `sudo`.
pub fn resolve_requesting_user() -> Result<String, String> {
    for key in ["PKEXEC_UID", "SUDO_UID"] {
        let Ok(raw) = std::env::var(key) else {
            continue;
        };
        let Ok(uid) = raw.parse::<u32>() else {
            return Err(format!("{key} is not a numeric uid"));
        };
        if uid == 0 {
            return Err(format!(
                "{key} identifies root; refusing to grant a user rule"
            ));
        }
        return username_for_uid(uid);
    }
    Err(
        "cannot determine the requesting user (PKEXEC_UID/SUDO_UID unset); run through pkexec or sudo"
            .into(),
    )
}

/// Returns whether `path` is located directly under one of `roots` (lexically, no resolution).
fn path_under_roots(path: &Path, roots: &[&str]) -> bool {
    if !path.is_absolute() {
        return false;
    }
    for root in roots {
        let root = Path::new(root);
        if path == root {
            continue;
        }
        if path.starts_with(root)
            && path
                .strip_prefix(root)
                .map(|rel| rel.components().count() == 1)
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

/// Walks every component of `path` without following symlinks and verifies that every directory
/// is root-owned and not group/world writable, and that the final entry is a trusted root-owned
/// executable regular file directly inside one of `roots`.
pub fn validate_trusted_executable(path: &Path, roots: &[&str]) -> Result<PathBuf, String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!(
            "helper path must be a normalized absolute path: {}",
            path.display()
        ));
    }
    if !path_under_roots(path, roots) {
        return Err(format!(
            "refusing to trust helper outside trusted system directories ({}): {}",
            roots.join(", "),
            path.display()
        ));
    }
    let mut current = PathBuf::from("/");
    let total = path.components().count();
    for (index, component) in path.components().enumerate() {
        if index == 0 {
            continue;
        }
        current.push(component.as_os_str());
        let meta = fs::symlink_metadata(&current)
            .map_err(|e| format!("cannot inspect {}: {e}", current.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink in helper path: {}",
                current.display()
            ));
        }
        let last = index + 1 == total;
        if !last {
            if !meta.is_dir() {
                return Err(format!(
                    "path component is not a directory: {}",
                    current.display()
                ));
            }
        } else {
            if !meta.is_file() {
                return Err(format!(
                    "helper is not a regular file: {}",
                    current.display()
                ));
            }
            if meta.mode() & 0o111 == 0 {
                return Err(format!("helper is not executable: {}", current.display()));
            }
        }
        if !is_safe_root_entry(meta.uid(), meta.mode()) {
            return Err(format!(
                "refusing non-root-owned or writable helper path component: {} (uid {}, mode {:o})",
                current.display(),
                meta.uid(),
                meta.mode() & 0o7777
            ));
        }
    }
    Ok(path.to_path_buf())
}

/// Verifies that the fixed installed helper executable exists and is trusted.
pub fn validate_installed_helper() -> Result<PathBuf, String> {
    validate_trusted_executable(Path::new(HELPER_PATH), TRUSTED_HELPER_ROOTS)
}

/// Verifies that the currently running executable is exactly `expected` and is a trusted
/// root-owned, non-user-writable installation.
pub fn validate_self_is_trusted(expected: &str) -> Result<PathBuf, String> {
    let exe = fs::read_link("/proc/self/exe")
        .map_err(|e| format!("cannot resolve /proc/self/exe: {e}"))?;
    let exe_str = exe
        .to_str()
        .ok_or_else(|| "executable path is not valid UTF-8".to_string())?;
    if exe_str != expected {
        return Err(format!(
            "refusing to run privileged action from untrusted path (expected {expected}, got {exe_str})"
        ));
    }
    validate_trusted_executable(&exe, TRUSTED_HELPER_ROOTS)
}

/// Verifies that the currently running executable is the fixed trusted transfer helper path.
pub fn validate_self_is_trusted_helper() -> Result<PathBuf, String> {
    validate_self_is_trusted(HELPER_PATH)
}

/// Verifies that the currently running executable is the fixed trusted admin helper path.
pub fn validate_self_is_trusted_admin() -> Result<PathBuf, String> {
    validate_self_is_trusted(ADMIN_PATH)
}

/// Returns the per-user polkit rule path for a validated account name.
pub fn polkit_rule_path_for_user(username: &str) -> Result<PathBuf, String> {
    validate_username(username)?;
    Ok(PathBuf::from(POLKIT_RULES_DIR).join(format!("{POLKIT_RULE_PREFIX}-{username}.rules")))
}

/// Renders the per-user polkit rule that lets only `username` start the fixed helper without a
/// password prompt for a local active session. Management operations use a different binary and
/// are never matched by this rule.
pub fn render_polkit_rule(username: &str) -> Result<String, String> {
    validate_username(username)?;
    Ok(format!(
        r#"// SPDX-License-Identifier: GPL-3.0-only
// {POLKIT_RULE_MARKER}: allows the local active account "{username}" to start the
// fixed transfer helper {HELPER_PATH} through pkexec without an interactive password.
// Management operations (rule install/removal) use {ADMIN_PATH} and still require
// administrator authentication. Remove with:
//   sudo {ADMIN_PATH} remove-polkit-rule
polkit.addRule(function(action, subject) {{
    if (action.id == "org.freedesktop.policykit.exec" &&
        action.lookup("program") == "{HELPER_PATH}" &&
        subject.user == "{username}" &&
        subject.local && subject.active) {{
        return polkit.Result.YES;
    }}
}});
"#
    ))
}

/// Returns whether `content` is a current-generation LinuxToolKit rule that is scoped to one
/// local active user and only the fixed transfer helper path (no sudo-group or extra paths).
pub fn rule_is_current_safe(content: &str) -> bool {
    content.contains(POLKIT_RULE_MARKER)
        && content.contains("action.lookup(\"program\") == \"/usr/bin/ltk-nearby-helper\"")
        && content.contains("subject.local && subject.active")
        && content.contains("subject.user == \"")
        && !content.contains("isInGroup")
        && !content.contains("||")
}

/// Returns whether `content` belongs to LinuxToolKit: either it carries the marker or it matches
/// the historical unmarked template (sudo-group rule for the fixed helper path).
pub fn rule_is_linuxkit_owned(content: &str) -> bool {
    content.contains(POLKIT_RULE_MARKER)
        || (content.contains("org.freedesktop.policykit.exec")
            && content.contains("/usr/bin/ltk-nearby-helper")
            && content.contains("subject.isInGroup(\"sudo\")")
            && content.contains("polkit.addRule"))
}

/// Returns whether an existing LinuxToolKit rule must be migrated (legacy rules granted the whole
/// sudo group and/or embedded an arbitrary helper path from `/proc/self/exe`).
pub fn rule_needs_migration(content: &str) -> bool {
    rule_is_linuxkit_owned(content) && !rule_is_current_safe(content)
}

/// Verifies that the polkit rule directory exists, is a real directory, is root-owned and is not
/// writable by group/other users.
pub fn check_rule_directory(rule_path: &Path) -> Result<(), String> {
    let parent = rule_path
        .parent()
        .ok_or_else(|| "polkit rule path has no parent directory".to_string())?;
    let meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot inspect {}: {e}", parent.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "polkit rule directory is not a real directory: {}",
            parent.display()
        ));
    }
    if !is_safe_root_entry(meta.uid(), meta.mode()) {
        return Err(format!(
            "polkit rule directory is not root-owned/read-only to others: {} (uid {}, mode {:o})",
            parent.display(),
            meta.uid(),
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

fn sync_directory(dir: &Path) -> Result<(), String> {
    fs::File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|e| format!("cannot fsync directory {}: {e}", dir.display()))
}

/// Atomically installs `content` at `rule_path`, refusing symlinks and refusing to overwrite a
/// file that does not carry the LinuxToolKit marker. Returns `true` when an older managed rule
/// was replaced (migration).
pub fn write_rule_file(rule_path: &Path, content: &str) -> Result<bool, String> {
    if !content.contains(POLKIT_RULE_MARKER) {
        return Err("refusing to write a rule without the LinuxToolKit marker".into());
    }
    let parent = rule_path
        .parent()
        .ok_or_else(|| "polkit rule path has no parent directory".to_string())?;
    let mut migrated = false;
    match fs::symlink_metadata(rule_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "refusing to replace non-regular polkit rule file: {}",
                    rule_path.display()
                ));
            }
            let existing = read_bounded(rule_path, MAX_RULE_BYTES)?;
            let existing = String::from_utf8_lossy(&existing);
            if !rule_is_linuxkit_owned(&existing) {
                return Err(format!(
                    "{} was not created by LinuxToolKit; refusing to overwrite it",
                    rule_path.display()
                ));
            }
            migrated = true;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("cannot inspect {}: {err}", rule_path.display())),
    }

    let file_name = rule_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "polkit rule filename is not valid UTF-8".to_string())?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{nonce}", std::process::id()));
    let write_result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("cannot create temporary rule {}: {e}", tmp_path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("cannot write temporary rule: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("cannot fsync temporary rule: {e}"))?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("cannot chmod temporary rule: {e}"))?;
        fs::rename(&tmp_path, rule_path)
            .map_err(|e| format!("cannot install {}: {e}", rule_path.display()))?;
        sync_directory(parent)?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(migrated)
}

/// Removes a LinuxToolKit-managed rule file; refuses symlinks and foreign files.
pub fn remove_rule_file(rule_path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(rule_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "refusing to remove non-regular polkit rule file: {}",
                    rule_path.display()
                ));
            }
            let existing = read_bounded(rule_path, MAX_RULE_BYTES)?;
            if !rule_is_linuxkit_owned(&String::from_utf8_lossy(&existing)) {
                return Err(format!(
                    "{} was not created by LinuxToolKit; refusing to remove it",
                    rule_path.display()
                ));
            }
            fs::remove_file(rule_path)
                .map_err(|e| format!("cannot remove {}: {e}", rule_path.display()))?;
            if let Some(parent) = rule_path.parent() {
                sync_directory(parent)?;
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("cannot inspect {}: {err}", rule_path.display())),
    }
}

/// Reads at most `max_bytes` from a regular file using an exclusive `O_NOFOLLOW` open.
pub fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!("file exceeds size limit: {}", path.display()));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("cannot inspect opened {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    let mut data = Vec::new();
    Read::by_ref(&mut file)
        .take(max_bytes + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if data.len() as u64 > max_bytes {
        return Err(format!("file exceeds size limit: {}", path.display()));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T>(result: Result<T, String>) -> T {
        match result {
            Ok(value) => value,
            Err(err) => panic!("unexpected error: {err}"),
        }
    }

    fn err<T>(result: Result<T, String>) -> String {
        match result {
            Ok(_) => panic!("expected an error"),
            Err(err) => err,
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ltk-helper-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("cannot create temp dir: {e}");
        }
        dir
    }

    #[test]
    fn per_user_rule_paths_are_isolated() {
        let a = ok(polkit_rule_path_for_user("alice"));
        let b = ok(polkit_rule_path_for_user("bob"));
        assert_ne!(a, b);
        assert!(a
            .to_string_lossy()
            .ends_with("50-linuxtoolkit-nearby-helper-alice.rules"));
        assert!(polkit_rule_path_for_user("../evil").is_err());
    }

    #[test]
    fn root_ownership_and_write_bits() {
        assert!(is_safe_root_entry(0, 0o755));
        assert!(is_safe_root_entry(0, 0o644));
        assert!(!is_safe_root_entry(0, 0o775));
        assert!(!is_safe_root_entry(0, 0o757));
        assert!(!is_safe_root_entry(1000, 0o755));
    }

    #[test]
    fn username_validation_rejects_injection() {
        assert!(validate_username("orange").is_ok());
        assert!(validate_username("user.name-1_2").is_ok());
        assert!(validate_username("").is_err());
        assert!(validate_username("-option").is_err());
        assert!(validate_username("a\"b").is_err());
        assert!(validate_username("a\nb").is_err());
        assert!(validate_username(&"a".repeat(33)).is_err());
    }

    #[test]
    fn detects_legacy_unsafe_polkit_rules() {
        let current = match render_polkit_rule("orange") {
            Ok(rule) => rule,
            Err(e) => panic!("render failed: {e}"),
        };
        assert!(rule_is_current_safe(&current));
        assert!(!rule_needs_migration(&current));

        let legacy = "// SPDX-License-Identifier: GPL-3.0-only\n// Managed by LinuxToolKit ltk-nearby-helper\npolkit.addRule(function(action, subject) {\n    if (action.id == \"org.freedesktop.policykit.exec\" &&\n        subject.isInGroup(\"sudo\")) {\n        var program = action.lookup(\"program\");\n        if (program == \"/usr/bin/ltk-nearby-helper\" || program == \"/home/user/target/release/ltk-nearby-helper\") {\n            return polkit.Result.YES;\n        }\n    }\n});\n";
        assert!(!rule_is_current_safe(legacy));
        assert!(rule_needs_migration(legacy));
        assert!(!rule_needs_migration("// someone else's file"));
        assert!(!rule_is_current_safe("// someone else's file"));
        assert!(!rule_is_linuxkit_owned("// someone else's file"));

        // Historical repository template had no marker and granted the sudo group.
        let legacy_template = "// SPDX-License-Identifier: GPL-3.0-only\npolkit.addRule(function(action, subject) {\n    if (action.id == \"org.freedesktop.policykit.exec\" &&\n        action.lookup(\"program\") == \"/usr/bin/ltk-nearby-helper\" &&\n        subject.isInGroup(\"sudo\")) {\n        return polkit.Result.YES;\n    }\n});\n";
        assert!(rule_is_linuxkit_owned(legacy_template));
        assert!(rule_needs_migration(legacy_template));
    }

    #[test]
    fn rule_is_per_user_and_never_sudo_group() {
        let rule = ok(render_polkit_rule("orange"));
        assert!(rule.contains(POLKIT_RULE_MARKER));
        assert!(rule.contains("action.lookup(\"program\") == \"/usr/bin/ltk-nearby-helper\""));
        assert!(rule.contains("subject.user == \"orange\""));
        assert!(rule.contains("subject.local && subject.active"));
        assert!(!rule.contains("isInGroup"));
        assert!(!rule.contains("== \"/usr/bin/ltk-nearby-admin\""));
        assert!(render_polkit_rule("bad\"user").is_err());
    }

    #[test]
    fn trusted_executable_rejects_user_writable_paths() {
        let dir = temp_dir("untrusted");
        let fake = dir.join("ltk-nearby-helper");
        if let Err(e) = fs::write(&fake, b"#!/bin/sh\n") {
            panic!("write fake failed: {e}");
        }
        if let Err(e) = fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)) {
            panic!("chmod fake failed: {e}");
        }
        let message = err(validate_trusted_executable(&fake, TRUSTED_HELPER_ROOTS));
        assert!(message.contains("trusted system directories"));
        let message = err(validate_trusted_executable(&fake, &["/tmp"]));
        assert!(
            message.contains("non-root-owned") || message.contains("trusted system directories")
        );
        assert!(!path_under_roots(
            Path::new("/usr/local/bin/ltk-nearby-helper"),
            &["/usr/bin"]
        ));
        assert!(!path_under_roots(
            Path::new("/usr/bin/sub/ltk-nearby-helper"),
            &["/usr/bin"]
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trusted_executable_accepts_system_binary_in_tests() {
        let candidate = Path::new("/usr/bin/true");
        if candidate.exists() {
            ok(validate_trusted_executable(candidate, TRUSTED_HELPER_ROOTS));
            assert!(validate_trusted_executable(
                Path::new("/usr/bin/../bin/true"),
                TRUSTED_HELPER_ROOTS
            )
            .is_err());
        }
    }

    #[test]
    fn rule_file_roundtrip_and_refusals() {
        let dir = temp_dir("rule");
        let rule_path = dir.join("50-test.rules");
        let content = ok(render_polkit_rule("orange"));

        assert!(!ok(write_rule_file(&rule_path, &content)));
        let stored = match fs::read_to_string(&rule_path) {
            Ok(text) => text,
            Err(e) => panic!("read rule failed: {e}"),
        };
        assert_eq!(stored, content);
        let mode = match fs::metadata(&rule_path) {
            Ok(meta) => meta.permissions().mode() & 0o777,
            Err(e) => panic!("meta failed: {e}"),
        };
        assert_eq!(mode, 0o644);
        // Rewriting a managed rule is reported as migration.
        assert!(ok(write_rule_file(&rule_path, &content)));

        // A foreign file must never be overwritten or removed.
        let foreign = dir.join("foreign.rules");
        if let Err(e) = fs::write(&foreign, b"// someone else's rule\n") {
            panic!("write foreign failed: {e}");
        }
        assert!(write_rule_file(&foreign, &content).is_err());
        assert!(remove_rule_file(&foreign).is_err());
        assert_eq!(
            match fs::read_to_string(&foreign) {
                Ok(text) => text,
                Err(e) => panic!("foreign read failed: {e}"),
            },
            "// someone else's rule\n"
        );

        // Symlinks must be rejected as rule targets.
        let target = dir.join("target.rules");
        if let Err(e) = fs::write(&target, b"sentinel") {
            panic!("write target failed: {e}");
        }
        let link = dir.join("link.rules");
        if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
            panic!("symlink failed: {e}");
        }
        assert!(write_rule_file(&link, &content).is_err());
        assert!(remove_rule_file(&link).is_err());
        assert_eq!(
            match fs::read_to_string(&target) {
                Ok(text) => text,
                Err(e) => panic!("target read failed: {e}"),
            },
            "sentinel"
        );

        assert!(ok(remove_rule_file(&rule_path)));
        assert!(!rule_path.exists());
        assert!(!ok(remove_rule_file(&rule_path)));
        let _ = fs::remove_dir_all(&dir);
    }
}
