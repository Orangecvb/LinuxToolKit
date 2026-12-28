//! Administrative helper for LinuxToolKit keep-network authorisation.
//!
//! This binary is deliberately NOT covered by the passwordless polkit rule: installing or
//! removing authorisation rules always requires explicit administrator authentication through
//! `pkexec`/`sudo`, while the remembered authorisation only allows starting the restricted
//! transfer helper `/usr/bin/ltk-nearby-helper`. It also refuses to run from user-writable
//! build/development paths.

use clap::{Parser, Subcommand};
use ltk_nearby_helper::{
    check_rule_directory, polkit_rule_path_for_user, read_bounded, remove_rule_file,
    render_polkit_rule, resolve_requesting_user, rule_is_current_safe, rule_is_linuxkit_owned,
    rule_needs_migration, validate_installed_helper, validate_self_is_trusted_admin,
    write_rule_file, ADMIN_PATH, HELPER_PATH, LEGACY_POLKIT_RULE_PATH, MAX_RULE_BYTES,
    POLKIT_RULES_DIR, POLKIT_RULE_MARKER, POLKIT_RULE_PREFIX,
};
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "ltk-nearby-admin",
    about = "Manage LinuxToolKit keep-network authorisation (requires administrator authentication)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Installs or migrates the per-user polkit rule for the trusted installed helper.
    InstallPolkitRule,
    /// Removes LinuxToolKit-managed polkit rule(s).
    RemovePolkitRule {
        /// Remove every LinuxToolKit-managed rule (package removal/root maintenance).
        #[arg(long)]
        all: bool,
    },
    /// Prints the current rule and helper trust status without modifying anything.
    Status,
}

fn main() {
    let outcome = match Cli::parse().command {
        Commands::InstallPolkitRule => install_polkit_rule(),
        Commands::RemovePolkitRule { all } => remove_polkit_rule(all),
        Commands::Status => status(),
    };
    if let Err(err) = outcome {
        eprintln!("ltk-nearby-admin: {err}");
        std::process::exit(1);
    }
}

fn running_as_root() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|euid| euid.parse::<u32>().ok())
        .is_some_and(|euid| euid == 0)
}

fn require_trusted_admin() -> Result<(), String> {
    if !running_as_root() {
        return Err(format!(
            "{ADMIN_PATH} must run as root (use pkexec or sudo)"
        ));
    }
    validate_self_is_trusted_admin().map(|_| ())
}

fn install_polkit_rule() -> Result<(), String> {
    require_trusted_admin()?;
    let user = resolve_requesting_user()?;
    let helper = validate_installed_helper()?;
    let rule_path = polkit_rule_path_for_user(&user)?;
    check_rule_directory(&rule_path)?;
    let content = render_polkit_rule(&user)?;
    let migrated = write_rule_file(&rule_path, &content)?;

    // Migrate/remove the legacy shared rule file (old template without marker or v1 helper
    // output) now that the scoped per-user rule is in place.
    let legacy = Path::new(LEGACY_POLKIT_RULE_PATH);
    let legacy_removed = match std::fs::symlink_metadata(legacy) {
        Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
            match read_bounded(legacy, MAX_RULE_BYTES) {
                Ok(existing) if rule_is_linuxkit_owned(&String::from_utf8_lossy(&existing)) => {
                    remove_rule_file(legacy)?;
                    true
                }
                _ => false,
            }
        }
        _ => false,
    };
    println!(
        "{}",
        serde_json::json!({
            "event": "polkit_rule_installed",
            "path": rule_path,
            "program": helper,
            "user": user,
            "migrated": migrated,
            "legacy_rule_removed": legacy_removed,
            "marker": POLKIT_RULE_MARKER,
        })
    );
    Ok(())
}

fn target_user_for_removal(
    all: bool,
    resolved: Result<String, String>,
) -> Result<Option<String>, String> {
    if all {
        Ok(None)
    } else {
        resolved.map(Some)
    }
}

fn remove_polkit_rule(all: bool) -> Result<(), String> {
    require_trusted_admin()?;
    let mut removed = Vec::new();

    // User-initiated removal (via pkexec/sudo) removes that user's rule and fails closed if the
    // requesting uid cannot be determined. Package removal and plain root maintenance pass `--all`
    // so every LinuxToolKit rule is cleaned regardless of SUDO_UID.
    let requested_user = target_user_for_removal(all, resolve_requesting_user())?;
    match requested_user {
        Some(user) => {
            let path = polkit_rule_path_for_user(&user)?;
            if remove_rule_file(&path)? {
                removed.push(path);
            }
        }
        None => {
            let dir = Path::new(POLKIT_RULES_DIR);
            let mut failures = Vec::new();
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let Some(name) = name.to_str() else { continue };
                    if !name.starts_with(POLKIT_RULE_PREFIX) || !name.ends_with(".rules") {
                        continue;
                    }
                    let path: PathBuf = entry.path();
                    let owned = std::fs::symlink_metadata(&path)
                        .map(|meta| meta.file_type().is_file() && !meta.file_type().is_symlink())
                        .unwrap_or(false)
                        && read_bounded(&path, MAX_RULE_BYTES)
                            .map(|content| {
                                rule_is_linuxkit_owned(&String::from_utf8_lossy(&content))
                            })
                            .unwrap_or(false);
                    if !owned {
                        eprintln!(
                            "ltk-nearby-admin: skipping foreign polkit rule {}",
                            path.display()
                        );
                        continue;
                    }
                    match remove_rule_file(&path) {
                        Ok(true) => removed.push(path),
                        Ok(false) => {}
                        Err(err) => failures.push(err),
                    }
                }
            }
            if !failures.is_empty() {
                return Err(failures.join("; "));
            }
        }
    }
    let legacy = Path::new(LEGACY_POLKIT_RULE_PATH);
    match std::fs::symlink_metadata(legacy) {
        Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
            let owned = read_bounded(legacy, MAX_RULE_BYTES)
                .map(|content| rule_is_linuxkit_owned(&String::from_utf8_lossy(&content)))
                .unwrap_or(false);
            if owned && remove_rule_file(legacy)? {
                removed.push(legacy.to_path_buf());
            }
        }
        _ => {}
    }
    println!(
        "{}",
        serde_json::json!({
            "event": "polkit_rule_removed",
            "removed": removed.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        })
    );
    Ok(())
}

fn status() -> Result<(), String> {
    let dir = Path::new(POLKIT_RULES_DIR);
    let mut rules = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with(POLKIT_RULE_PREFIX) || !name.ends_with(".rules") {
                continue;
            }
            let path = entry.path();
            let content = read_bounded(&path, MAX_RULE_BYTES)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_default();
            rules.push(serde_json::json!({
                "path": path.display().to_string(),
                "managed": rule_is_linuxkit_owned(&content),
                "current_safe": rule_is_current_safe(&content),
                "needs_migration": rule_needs_migration(&content),
            }));
        }
    }
    let helper_trusted = validate_installed_helper().is_ok();
    let admin_trusted = validate_self_is_trusted_admin().is_ok();
    println!(
        "{}",
        serde_json::json!({
            "event": "polkit_rule_status",
            "rules": rules,
            "helper_path": HELPER_PATH,
            "helper_trusted": helper_trusted,
            "admin_trusted": admin_trusted,
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_polkit_rule_fails_closed_without_all() {
        assert_eq!(
            target_user_for_removal(true, Err("missing uid".into())),
            Ok(None)
        );
        assert_eq!(
            target_user_for_removal(false, Ok("alice".into())),
            Ok(Some("alice".into()))
        );
        assert!(target_user_for_removal(false, Err("root uid".into())).is_err());
    }
}
