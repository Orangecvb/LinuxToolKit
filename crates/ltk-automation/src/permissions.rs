//! Capability model, dangerous-action authorization, and permission previews.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Discrete capabilities requested by a workflow node or script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Emit redacted log entries.
    Log,
    /// Read and mutate in-memory workflow variables.
    Variables,
    /// Emit local user notification events.
    Notify,
    /// Create local draft/active todo entries.
    TodoWrite,
    /// Evaluate code inside the optional pure-Rust Lua sandbox.
    LuaScript,
    /// Perform outbound network requests (separately authorized, dangerous).
    Network,
    /// Write files to explicitly authorized directories (separately authorized, dangerous).
    FileWrite,
    /// Execute allowlisted external programs without a shell (separately authorized, dangerous).
    CommandExec,
}

impl Capability {
    /// Returns `true` for capabilities that require separate explicit authorization
    /// and caller confirmation before running.
    pub fn is_dangerous(self) -> bool {
        matches!(self, Self::Network | Self::FileWrite | Self::CommandExec)
    }

    /// Short human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Variables => "variables",
            Self::Notify => "notify",
            Self::TodoWrite => "todo_write",
            Self::LuaScript => "lua_script",
            Self::Network => "network",
            Self::FileWrite => "file_write",
            Self::CommandExec => "command_exec",
        }
    }
}

/// Explicit per-run authorization granted by the user.
///
/// All dangerous capabilities default to denied (`false`) and empty allowlists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionGrant {
    /// Allow outbound network requests (restricted to `allowed_hosts`).
    #[serde(default)]
    pub allow_network: bool,
    /// Allowed hostnames (exact or lowercase match) for network requests.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Allow writing files (restricted to `allowed_write_dirs`).
    #[serde(default)]
    pub allow_file_write: bool,
    /// Explicitly allowed directory prefixes for file writes.
    #[serde(default)]
    pub allowed_write_dirs: Vec<PathBuf>,
    /// Allow executing allowlisted programs without a shell.
    #[serde(default)]
    pub allow_exec: bool,
    /// Allowed program names or exact paths (`argv[0]`).
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    /// Explicit confirmation flag required when any dangerous capability is exercised.
    #[serde(default)]
    pub confirm_dangerous: bool,
}

impl PermissionGrant {
    /// Returns `true` if `cap` is authorized by this grant.
    pub fn allows(&self, cap: Capability) -> bool {
        match cap {
            Capability::Network => self.allow_network && self.confirm_dangerous,
            Capability::FileWrite => self.allow_file_write && self.confirm_dangerous,
            Capability::CommandExec => self.allow_exec && self.confirm_dangerous,
            _ => true,
        }
    }

    /// Validates that `host` appears in `allowed_hosts` when network is enabled.
    pub fn is_host_allowed(&self, host: &str) -> bool {
        if !self.allows(Capability::Network) {
            return false;
        }
        let target = host.trim().to_ascii_lowercase();
        !target.is_empty()
            && self
                .allowed_hosts
                .iter()
                .any(|allowed| allowed.trim().to_ascii_lowercase() == target)
    }

    /// Validates that `program` appears in `allowed_commands` when exec is enabled.
    pub fn is_command_allowed(&self, program: &str) -> bool {
        if !self.allows(Capability::CommandExec) {
            return false;
        }
        let p = program.trim();
        !p.is_empty()
            && !p.contains('\0')
            && self
                .allowed_commands
                .iter()
                .any(|allowed| allowed.trim() == p)
    }

    /// Validates that `target` resolves safely within one of `allowed_write_dirs`
    /// and outside `excluded_dirs`.
    pub fn is_write_path_allowed(&self, target: &Path, excluded_dirs: &[String]) -> bool {
        self.resolve_authorized_write_path(target, excluded_dirs)
            .is_some()
    }

    /// Resolves and validates `target`, refusing symlinks at `target`, traversal segments,
    /// excluded sensitive dirs, and paths outside canonicalized `allowed_write_dirs`.
    pub fn resolve_authorized_write_path(
        &self,
        target: &Path,
        excluded_dirs: &[String],
    ) -> Option<PathBuf> {
        if !self.allows(Capability::FileWrite)
            || target.as_os_str().is_empty()
            || !target.is_absolute()
        {
            return None;
        }
        // Reject parent traversal segments up front.
        if target
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        // Refuse symlink target itself BEFORE canonicalization.
        if let Ok(meta) = std::fs::symlink_metadata(target) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return None;
            }
        }
        let parent = target.parent()?;
        let file_name = target.file_name()?;
        let canon_parent = std::fs::canonicalize(parent).ok()?;
        let resolved = canon_parent.join(file_name);

        // Block excluded sensitive directories (with `~` expanded).
        for raw_excluded in excluded_dirs {
            let expanded = expand_tilde(raw_excluded);
            if let Ok(canon_ex) = std::fs::canonicalize(&expanded) {
                if resolved.starts_with(&canon_ex) {
                    return None;
                }
            } else if resolved.starts_with(&expanded) {
                return None;
            }
        }

        let allowed = self.allowed_write_dirs.iter().any(|root| {
            let Ok(canon_root) = std::fs::canonicalize(root) else {
                return false;
            };
            resolved.starts_with(&canon_root)
        });
        allowed.then_some(resolved)
    }
}

/// Risk level computed during permission preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Safe local read/log/variable operations only.
    Low,
    /// Local state changes such as todos, notifications, or sandboxed Lua.
    Medium,
    /// Includes separately authorized network, file write, or command execution.
    High,
}

/// Preview of a single dangerous action before execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DangerousActionPreview {
    /// Node identifier in the workflow graph.
    pub node_id: String,
    /// Required dangerous capability.
    pub capability: Capability,
    /// Human-readable description of the target (path, host, or program).
    pub target: String,
}

/// Full permission and risk preview returned before running a workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionPreview {
    /// Workflow identifier.
    pub workflow_id: String,
    /// Overall computed risk level.
    pub risk: RiskLevel,
    /// All capabilities required by the workflow graph.
    pub required: BTreeSet<Capability>,
    /// Capabilities missing authorization under the supplied grant.
    pub missing: BTreeSet<Capability>,
    /// Enumerated dangerous actions requiring explicit confirmation.
    pub dangerous_actions: Vec<DangerousActionPreview>,
    /// Whether the workflow can execute immediately with the supplied grant.
    pub authorized: bool,
    /// Human-readable warnings (e.g. static Lua hints or missing grants).
    pub warnings: Vec<String>,
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}
