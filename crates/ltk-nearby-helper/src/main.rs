//! Restricted privileged helper for LinuxToolKit's keep-network nearby-send path.
//!
//! The unprivileged `ltk-daemon` cannot start an independent Wi-Fi Direct group owner nor assign
//! an address to the new interface, so `ltk-daemon nearby send --keep-network` starts this helper
//! through `pkexec` (an explicit, interactive polkit prompt, or passwordless for one user when
//! that user previously chose "remember" via the separate `ltk-nearby-admin` binary). The helper
//! accepts only fixed operations and never takes free-form paths, addresses or credentials:
//!
//! 1. verifies it is itself the trusted root-owned installed helper;
//! 2. takes a cross-process session lock and recovers any stale LinuxToolKit-owned transaction;
//! 3. installs a narrowly scoped D-Bus drop-in (with a persistent transaction journal) so that
//!    NetworkManager cannot call `RemoveInterface` on `fi.w1.wpa_supplicant1` while the group
//!    exists;
//! 4. asks the existing wpa_supplicant (through its dedicated P2P-device control socket) to start
//!    a GO with `P2P_GROUP_ADD freq=<fixed 2.4 GHz channel>`;
//! 5. assigns the fixed address 192.168.49.1/24 to the newly created group interface and runs
//!    `dnsmasq` with a fixed DHCP range so the phone obtains a lease;
//! 6. prints one JSON line with the group credentials on stdout and waits until stdin reaches
//!    EOF (daemon closed it or died) or a signal arrives, then reverts everything it created.
//!
//! Only resources proven to belong to LinuxToolKit (recorded in the journal) are ever removed;
//! interfaces with unknown ownership are reported as conflicts instead of being deleted by name.

mod client;
mod nl;

use clap::{Parser, Subcommand};
use ltk_nearby_helper::{
    polkit_rule_path_for_user, read_bounded, rule_is_current_safe, rule_needs_migration,
    username_for_uid, validate_self_is_trusted_helper, LEGACY_POLKIT_RULE_PATH, MAX_RULE_BYTES,
};
use rustix::fs::FlockOperation;
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// D-Bus drop-in installed only for the lifetime of one keep-network session.
const POLICY_PATH: &str = "/etc/dbus-1/system.d/zz-ltk-nearby-keepnet.conf";
/// The exact drop-in content written by this helper version (marker included for ownership proof).
const POLICY_CONTENT: &str = r#"<!-- Managed by LinuxToolKit ltk-nearby-helper keep-network session -->
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <policy user="root">
    <deny send_destination="fi.w1.wpa_supplicant1" send_interface="fi.w1.wpa_supplicant1" send_member="RemoveInterface"/>
  </policy>
  <policy context="default">
    <deny send_destination="fi.w1.wpa_supplicant1" send_interface="fi.w1.wpa_supplicant1" send_member="RemoveInterface"/>
  </policy>
</busconfig>
"#;
/// Exact content written by earlier LinuxToolKit versions (before the marker was added).
const LEGACY_POLICY_CONTENT: &str = r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <policy user="root">
    <deny send_destination="fi.w1.wpa_supplicant1" send_interface="fi.w1.wpa_supplicant1" send_member="RemoveInterface"/>
  </policy>
  <policy context="default">
    <deny send_destination="fi.w1.wpa_supplicant1" send_interface="fi.w1.wpa_supplicant1" send_member="RemoveInterface"/>
  </policy>
</busconfig>
"#;
const WPA_CTRL_DIR: &str = "/run/wpa_supplicant";
const IP_BIN: &str = "/usr/sbin/ip";
const DNSMASQ_BIN: &str = "/usr/sbin/dnsmasq";
const SYSTEMCTL_BIN: &str = "/usr/bin/systemctl";
const GROUP_ADDRESS: &str = "192.168.49.1/24";
const DHCP_RANGE: &str = "192.168.49.10,192.168.49.12,255.255.255.0,2m";
const RUN_DIR: &str = "/run/ltk-nearby-helper";
const JOURNAL_PATH: &str = "/run/ltk-nearby-helper/state.json";
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
const GROUP_START_TIMEOUT: Duration = Duration::from_secs(15);
const GROUP_STOP_TIMEOUT: Duration = Duration::from_secs(4);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_JOURNAL_BYTES: u64 = 64 * 1024;
const MAX_POLICY_BYTES: u64 = 64 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "ltk-nearby-helper",
    about = "Restricted privileged helper for LinuxToolKit nearby sharing (started through pkexec)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Starts an independent Wi-Fi Direct GO without disturbing the active Wi-Fi connection.
    KeepNetwork {
        /// Channel frequency in MHz (2.4 GHz ch 1-13 or non-DFS 5 GHz UNII-1/UNII-3).
        #[arg(long, default_value_t = 2437)]
        frequency_mhz: u32,
        /// Optional opaque transfer session id recorded in the transaction journal.
        #[arg(long)]
        session_id: Option<String>,
        /// Optional wpa_supplicant P2P-device socket filename under /run/wpa_supplicant (multi-NIC).
        #[arg(long)]
        p2p_socket: Option<String>,
        /// Optional channel width hint (`auto`, `20`, `40`, `80`).
        #[arg(long, default_value = "auto")]
        channel_width: String,
    },
    /// Joins a phone's Wi-Fi Direct GO as an independent P2P-client without disconnecting STA.
    KeepNetworkClient {
        /// Optional opaque transfer session id recorded in the transaction journal.
        #[arg(long)]
        session_id: Option<String>,
        /// Optional wpa_supplicant P2P-device socket filename under /run/wpa_supplicant (multi-NIC).
        #[arg(long)]
        p2p_socket: Option<String>,
    },
    /// Recovers LinuxToolKit-owned stale network resources/criteria left by an interrupted session.
    Recover {
        /// Fail (non-zero) when an active session or unowned conflict blocks recovery (package removal).
        #[arg(long)]
        require_clean: bool,
    },
}

#[tokio::main]
async fn main() {
    let outcome = match Cli::parse().command {
        Commands::KeepNetwork {
            frequency_mhz,
            session_id,
            p2p_socket,
            channel_width,
        } => keep_network(frequency_mhz, session_id, p2p_socket, channel_width).await,
        Commands::KeepNetworkClient {
            session_id,
            p2p_socket,
        } => keep_network_client(session_id, p2p_socket).await,
        Commands::Recover { require_clean } => recover_command(require_clean),
    };
    match outcome {
        Ok(()) => {}
        Err(err) => {
            eprintln!("ltk-nearby-helper: {err}");
            std::process::exit(1);
        }
    }
}

fn running_as_root() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|euid| euid.parse::<u32>().ok())
        .is_some_and(|euid| euid == 0)
}

const ALLOWED_2G_FREQS_MHZ: &[u32] = &[
    2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472,
];
const ALLOWED_5G_NON_DFS_FREQS_MHZ: &[u32] =
    &[5180, 5200, 5220, 5240, 5745, 5765, 5785, 5805, 5825];

pub(crate) fn is_allowed_p2p_freq(frequency_mhz: u32) -> bool {
    ALLOWED_2G_FREQS_MHZ.contains(&frequency_mhz)
        || ALLOWED_5G_NON_DFS_FREQS_MHZ.contains(&frequency_mhz)
}

fn validate_frequency(frequency_mhz: u32) -> Result<(), String> {
    if is_allowed_p2p_freq(frequency_mhz) {
        Ok(())
    } else {
        Err(format!(
            "unsupported keep-network frequency {frequency_mhz} MHz (allowed: 2.4 GHz ch 1-13, or non-DFS 5 GHz ch 36-48 / 149-165)"
        ))
    }
}

fn validate_p2p_socket_name(name: &str) -> Result<(), String> {
    if name.starts_with("p2p-dev-")
        && name.len() <= 32
        && !name.contains('/')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Ok(())
    } else {
        Err(format!("invalid --p2p-socket name: {name:?}"))
    }
}

fn validate_channel_width(width: &str) -> Result<&'static str, String> {
    match width.to_ascii_lowercase().as_str() {
        "auto" => Ok("auto"),
        "20" => Ok("20"),
        "40" => Ok("40"),
        "80" => Ok("80"),
        other => Err(format!(
            "unsupported --channel-width {other:?} (expected auto|20|40|80)"
        )),
    }
}

fn current_boot_id() -> Result<String, String> {
    fs::read_to_string(BOOT_ID_PATH)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("cannot read boot id: {e}"))
}

/// Parses field 22 (`starttime`) and the state character from `/proc/<pid>/stat`.
fn proc_state_and_start_time(pid: u32) -> Option<(char, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let start_time = fields.nth(18)?.parse::<u64>().ok()?;
    Some((state, start_time))
}

fn process_alive(pid: u32, start_time: u64) -> bool {
    match proc_state_and_start_time(pid) {
        Some((state, observed)) => state != 'Z' && state != 'X' && observed == start_time,
        None => false,
    }
}

/// Returns the unprivileged requesting uid (from pkexec/sudo) or the real uid when invoked
/// directly as root (e.g. the boot-time recovery unit).
fn caller_uid() -> Result<u32, String> {
    for key in ["PKEXEC_UID", "SUDO_UID"] {
        if let Ok(raw) = std::env::var(key) {
            return raw
                .parse::<u32>()
                .map_err(|_| format!("{key} is not a numeric uid"));
        }
    }
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("cannot read /proc/self/status: {e}"))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|uid| uid.parse::<u32>().ok())
        .ok_or_else(|| "cannot determine caller uid".to_string())
}

fn valid_session_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Ensures `/run/ltk-nearby-helper` exists as a root-owned `0700` directory.
fn ensure_run_dir() -> Result<(), String> {
    match fs::symlink_metadata(RUN_DIR) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!("{RUN_DIR} is not a real directory"));
            }
            if meta.uid() != 0 || meta.mode() & 0o077 != 0 {
                return Err(format!(
                    "{RUN_DIR} has unsafe ownership or permissions (uid {}, mode {:o})",
                    meta.uid(),
                    meta.mode() & 0o7777
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(0o700)
                .create(RUN_DIR)
                .map_err(|e| format!("cannot create {RUN_DIR}: {e}"))?;
            Ok(())
        }
        Err(err) => Err(format!("cannot inspect {RUN_DIR}: {err}")),
    }
}

/// Cross-process exclusive lock serialising keep-network sessions across users.
struct SessionLock {
    _file: File,
}

impl SessionLock {
    fn try_acquire() -> Result<Option<Self>, String> {
        ensure_run_dir()?;
        let path = Path::new(RUN_DIR).join("session.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .map_err(|e| format!("cannot open session lock {}: {e}", path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat session lock: {e}"))?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("session lock has unsafe ownership or permissions".into());
        }
        match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(Self { _file: file })),
            Err(err) if err == rustix::io::Errno::WOULDBLOCK || err == rustix::io::Errno::AGAIN => {
                Ok(None)
            }
            Err(err) => Err(format!("cannot lock session mutex: {err}")),
        }
    }

    fn acquire() -> Result<Self, String> {
        Self::try_acquire()?.ok_or_else(|| {
            "another keep-network session is already active (global session lock held)".into()
        })
    }
}

/// Persistent transaction journal stored in `/run` (tmpfs, cleared on reboot).
fn deserialize_nullable_u32<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<u32>::deserialize(deserializer)?;
    Ok(value.unwrap_or(0))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Journal {
    schema_version: u32,
    #[serde(default)]
    session_id: Option<String>,
    boot_id: String,
    pid: u32,
    start_time: u64,
    #[serde(default, deserialize_with = "deserialize_nullable_u32")]
    caller_uid: u32,
    phase: String,
    policy_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p2p_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pre_ifaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ifname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ifindex: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    go_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dnsmasq_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dnsmasq_start_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer_host_route: Option<String>,
}

impl Journal {
    fn begin(session_id: Option<String>) -> Result<Self, String> {
        if let Some(ref sid) = session_id {
            if !valid_session_id(sid) {
                return Err("invalid --session-id (expected 1..=64 hex/id characters)".into());
            }
        }
        let pid = std::process::id();
        let (_, start_time) = proc_state_and_start_time(pid)
            .ok_or_else(|| "cannot read own process start time".to_string())?;
        let journal = Self {
            schema_version: 3,
            session_id,
            boot_id: current_boot_id()?,
            pid,
            start_time,
            caller_uid: caller_uid()?,
            phase: "planned".into(),
            policy_installed: false,
            p2p_socket: None,
            pre_ifaces: Vec::new(),
            ifname: None,
            ifindex: None,
            ssid: None,
            go_mac: None,
            dnsmasq_pid: None,
            dnsmasq_start_time: None,
            peer_host_route: None,
        };
        journal.save()?;
        Ok(journal)
    }

    fn save(&self) -> Result<(), String> {
        ensure_run_dir()?;
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("cannot serialise journal: {e}"))?;
        let path = Path::new(JOURNAL_PATH);
        let tmp = Path::new(RUN_DIR).join(format!(".state.json.tmp.{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("cannot create journal temp: {e}"))?;
        let write_res = (|| -> Result<(), String> {
            file.write_all(&json)
                .map_err(|e| format!("cannot write journal: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("cannot fsync journal: {e}"))?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot install journal: {err}"));
        }
        sync_dir(RUN_DIR)?;
        Ok(())
    }

    fn load() -> Result<Option<Self>, String> {
        let path = Path::new(JOURNAL_PATH);
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || !meta.is_file()
                    || meta.len() > MAX_JOURNAL_BYTES
                {
                    return Err("journal file has unexpected type or size".into());
                }
                let mut data = Vec::new();
                OpenOptions::new()
                    .read(true)
                    .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                    .open(path)
                    .and_then(|mut f| f.read_to_end(&mut data))
                    .map_err(|e| format!("cannot read journal: {e}"))?;
                let journal: Self = serde_json::from_slice(&data)
                    .map_err(|e| format!("corrupt transaction journal: {e}"))?;
                if !matches!(journal.schema_version, 2 | 3) {
                    return Err(format!(
                        "unsupported transaction journal schema {}",
                        journal.schema_version
                    ));
                }
                Ok(Some(journal))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(format!("cannot inspect journal: {err}")),
        }
    }

    fn remove_file() -> Result<(), String> {
        match fs::remove_file(JOURNAL_PATH) {
            Ok(()) => sync_dir(RUN_DIR),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("cannot remove journal: {err}")),
        }
    }
}

fn sync_dir(dir: impl AsRef<Path>) -> Result<(), String> {
    let dir = dir.as_ref();
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("cannot fsync {}: {e}", dir.display()))
}

fn read_ifindex(ifname: &str) -> Option<u32> {
    fs::read_to_string(Path::new("/sys/class/net").join(ifname).join("ifindex"))
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
}

fn interface_exists(ifname: &str) -> bool {
    Path::new("/sys/class/net").join(ifname).exists()
}

fn policy_is_ours(content: &str) -> bool {
    content == POLICY_CONTENT
        || content == LEGACY_POLICY_CONTENT
        || content.contains("Managed by LinuxToolKit ltk-nearby-helper")
}

/// Runs `program args...` with a cleared environment and a hard timeout, returning stdout.
fn run_checked(program: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_thread = std::thread::spawn(move || read_pipe(stdout));
    let err_thread = std::thread::spawn(move || read_pipe(stderr));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(format!(
                        "{program} {} timed out after {}s",
                        args.join(" "),
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("cannot wait for {program}: {err}"));
            }
        }
    };
    let output = out_thread.join().unwrap_or_default();
    let errors = err_thread.join().unwrap_or_default();
    if status.success() {
        Ok(output)
    } else {
        Err(format!(
            "{program} {} failed: {}",
            args.join(" "),
            errors.trim()
        ))
    }
}

fn read_pipe<R: Read>(pipe: Option<R>) -> String {
    let Some(pipe) = pipe else {
        return String::new();
    };
    let mut data = Vec::new();
    let _ = pipe.take(64 * 1024).read_to_end(&mut data);
    String::from_utf8_lossy(&data).into_owned()
}

fn reload_dbus() -> Result<(), String> {
    let mut last = String::new();
    for attempt in 0..3 {
        match run_checked(SYSTEMCTL_BIN, &["reload", "dbus"], COMMAND_TIMEOUT) {
            Ok(_) => return Ok(()),
            Err(err) => last = err,
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    Err(last)
}

fn check_policy_dir() -> Result<(), String> {
    let parent = Path::new(POLICY_PATH)
        .parent()
        .ok_or_else(|| "policy path has no parent".to_string())?;
    let meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot inspect {}: {e}", parent.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("{} is not a real directory", parent.display()));
    }
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is not root-owned/read-only to others",
            parent.display()
        ));
    }
    Ok(())
}

fn write_policy_file() -> Result<(), String> {
    check_policy_dir()?;
    let path = Path::new(POLICY_PATH);
    match fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(format!(
                "{POLICY_PATH} already exists; refusing to overwrite (run recover first)"
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("cannot inspect {POLICY_PATH}: {err}")),
    }
    let tmp = Path::new(POLICY_PATH).with_extension(format!("ltk-tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)
            .map_err(|e| format!("cannot create temporary dbus policy: {e}"))?;
        file.write_all(POLICY_CONTENT.as_bytes())
            .map_err(|e| format!("cannot write dbus policy: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("cannot fsync dbus policy: {e}"))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("cannot chmod dbus policy: {e}"))?;
        fs::rename(&tmp, path).map_err(|e| format!("cannot install dbus policy: {e}"))?;
        sync_dir(path.parent().unwrap_or(Path::new("/etc/dbus-1/system.d")))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn remove_own_policy_file() -> Result<bool, String> {
    let path = Path::new(POLICY_PATH);
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "{POLICY_PATH} is not a regular file; refusing removal"
                ));
            }
            let existing = read_bounded(path, MAX_POLICY_BYTES)
                .map_err(|e| format!("cannot read {POLICY_PATH}: {e}"))?;
            let existing = String::from_utf8_lossy(&existing);
            if !policy_is_ours(&existing) {
                return Err(format!(
                    "{POLICY_PATH} was not created by LinuxToolKit; refusing removal"
                ));
            }
            fs::remove_file(path).map_err(|e| format!("cannot remove {POLICY_PATH}: {e}"))?;
            if let Some(parent) = path.parent() {
                sync_dir(parent)?;
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("cannot inspect {POLICY_PATH}: {err}")),
    }
}

/// RAII guard for the temporary D-Bus drop-in: installs on creation, removes and reloads on drop.
struct PolicyGuard {
    installed: bool,
}

impl PolicyGuard {
    fn install(journal: &mut Journal) -> Result<Self, String> {
        journal.policy_installed = true;
        journal.phase = "policy_pending".into();
        journal.save()?;
        write_policy_file()?;
        if let Err(err) = reload_dbus() {
            let cleanup = remove_own_policy_file().and_then(|_| reload_dbus());
            match cleanup {
                Ok(()) => {
                    journal.policy_installed = false;
                    let _ = journal.save();
                }
                Err(cleanup_err) => {
                    return Err(format!(
                        "D-Bus reload failed ({err}); cleanup also failed ({cleanup_err}); run recover"
                    ));
                }
            }
            return Err(format!("D-Bus reload failed: {err}"));
        }
        journal.phase = "policy_active".into();
        journal.save()?;
        Ok(Self { installed: true })
    }

    fn remove(&mut self, journal: &mut Journal) -> Result<(), String> {
        if !self.installed {
            return Ok(());
        }
        let removed = remove_own_policy_file()?;
        if removed || journal.policy_installed {
            reload_dbus()?;
        }
        journal.policy_installed = false;
        journal.save()?;
        self.installed = false;
        Ok(())
    }
}

impl Drop for PolicyGuard {
    fn drop(&mut self) {
        if self.installed {
            let _ = remove_own_policy_file().and_then(|_| reload_dbus());
            self.installed = false;
        }
    }
}

fn kill_recorded_dnsmasq(pid: u32, start_time: Option<u64>, ifname: &str) -> Result<(), String> {
    let Some((_, observed_start)) = proc_state_and_start_time(pid) else {
        return Ok(());
    };
    if start_time != Some(observed_start) {
        return Err(format!(
            "recorded dnsmasq pid {pid} start time does not match; refusing to signal it"
        ));
    }
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
        .map_err(|e| format!("cannot inspect recorded dnsmasq pid {pid}: {e}"))?;
    let args: Vec<String> = cmdline
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    let matches_dnsmasq = args.first().map(String::as_str) == Some(DNSMASQ_BIN)
        && args
            .iter()
            .any(|arg| arg == &format!("--interface={ifname}"))
        && args.iter().any(|arg| arg == DHCP_RANGE);
    if !matches_dnsmasq {
        return Err(format!(
            "recorded dnsmasq pid {pid} does not match this session; refusing to signal it"
        ));
    }
    let Some(pid) = rustix::process::Pid::from_raw(pid as i32) else {
        return Err("recorded dnsmasq pid is invalid".into());
    };
    let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if !process_alive(pid.as_raw_pid() as u32, observed_start) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    std::thread::sleep(Duration::from_millis(100));
    if process_alive(pid.as_raw_pid() as u32, observed_start) {
        return Err(format!("recorded dnsmasq pid {pid} did not exit"));
    }
    Ok(())
}

/// Removes a legacy LinuxToolKit polkit rule that granted the whole sudo group or embedded a
/// user-writable helper path. The remembered user preference is kept: the next keep-network send
/// performs one explicit administrator re-authorisation and installs the current per-user rule.
fn migrate_legacy_polkit_rule() -> Result<bool, String> {
    let path = Path::new(LEGACY_POLKIT_RULE_PATH);
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("cannot inspect {LEGACY_POLKIT_RULE_PATH}: {err}")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{LEGACY_POLKIT_RULE_PATH} is not a regular file; refusing migration"
        ));
    }
    let content = read_bounded(path, MAX_RULE_BYTES)
        .map_err(|e| format!("cannot read {LEGACY_POLKIT_RULE_PATH}: {e}"))?;
    let content = String::from_utf8_lossy(&content);
    if !rule_needs_migration(&content) {
        return Ok(false);
    }
    fs::remove_file(path).map_err(|e| format!("cannot remove legacy polkit rule: {e}"))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(true)
}

fn validate_root_socket(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        format!(
            "cannot inspect wpa_supplicant socket {}: {e}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(format!(
            "{} is not a real wpa_supplicant socket",
            path.display()
        ));
    }
    if meta.uid() != 0 || meta.mode() & 0o002 != 0 {
        return Err(format!(
            "{} is not root-owned/non-world-writable; refusing to use it",
            path.display()
        ));
    }
    Ok(())
}

/// Recovers LinuxToolKit-owned leftovers from an interrupted session. Refuses to touch resources
/// whose ownership cannot be proven, and refuses cross-user recovery unless running as root.
fn recover_stale_resources(requester_uid: u32) -> Result<(), String> {
    let current_boot = current_boot_id()?;
    if let Some(mut journal) = Journal::load()? {
        let same_boot = journal.boot_id == current_boot;
        if same_boot && process_alive(journal.pid, journal.start_time) {
            return Err(format!(
                "another keep-network session (pid {}) is still active",
                journal.pid
            ));
        }
        if requester_uid != 0 && journal.caller_uid != requester_uid {
            return Err(format!(
                "unfinished session belongs to uid {}; only that user or root may recover it",
                journal.caller_uid
            ));
        }
        if same_boot {
            if let Some(pid) = journal.dnsmasq_pid {
                if let Some(ifname) = journal.ifname.as_deref() {
                    kill_recorded_dnsmasq(pid, journal.dnsmasq_start_time, ifname)?;
                } else if process_alive(pid, journal.dnsmasq_start_time.unwrap_or(u64::MAX)) {
                    return Err(format!(
                        "recorded dnsmasq pid {pid} is alive without a recorded interface; manual review required"
                    ));
                }
                journal.dnsmasq_pid = None;
                journal.dnsmasq_start_time = None;
                journal.save()?;
            }
            if let Some(ifname) = journal.ifname.clone() {
                if interface_exists(&ifname) {
                    let observed = read_ifindex(&ifname);
                    if observed.is_none() || journal.ifindex != observed {
                        return Err(format!(
                            "interface {ifname} exists but its ifindex does not match the recorded LinuxToolKit session; refusing automatic removal"
                        ));
                    }
                    if let Some(ref peer_cidr) = journal.peer_host_route {
                        let valid_cidr = peer_cidr
                            .strip_suffix("/32")
                            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                            .is_some();
                        if valid_cidr {
                            let _ = Command::new(IP_BIN)
                                .args(["route", "del", peer_cidr, "dev", &ifname])
                                .env_clear()
                                .status();
                        }
                        journal.peer_host_route = None;
                        journal.save()?;
                    }
                    if ifname.starts_with("ltkp2pc") {
                        let _ = Command::new("/usr/sbin/dhcpcd")
                            .args(["-4", "-k", &ifname])
                            .env_clear()
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                        if let Some(idx) = observed {
                            let _ = nl::delete_iface(idx);
                        }
                    } else {
                        let socket = journal.p2p_socket.as_deref().ok_or_else(|| {
                            format!(
                                "interface {ifname} is recorded without its wpa_supplicant socket; refusing automatic removal"
                            )
                        })?;
                        remove_group_interface(&ifname, Path::new(socket))?;
                    }
                }
                journal.peer_host_route = None;
                journal.ifname = None;
                journal.ifindex = None;
                journal.ssid = None;
                journal.go_mac = None;
                journal.phase = "group_removed".into();
                journal.save()?;
            } else if journal.phase == "client_iface_requested" {
                journal.phase = "group_aborted".into();
                journal.save()?;
            } else if journal.phase == "group_requested" {
                let current = list_p2p_group_ifaces();
                let extra = new_p2p_ifaces(&journal.pre_ifaces, &current);
                if !extra.is_empty() {
                    return Err(format!(
                        "unfinished P2P_GROUP_ADD may have created unowned interfaces {extra:?}; refusing automatic removal (inspect with wpa_cli)"
                    ));
                }
                journal.phase = "group_aborted".into();
                journal.save()?;
            }
        } else {
            // Previous boot: kernel interfaces are gone, but a stale policy file may remain in /etc.
            journal.ifname = None;
            journal.ifindex = None;
            journal.dnsmasq_pid = None;
            journal.dnsmasq_start_time = None;
            journal.pre_ifaces.clear();
        }
        if journal.policy_installed {
            // The policy was recorded as installed: make sure the file is gone and reload the bus
            // even if the file was already removed (the in-memory policy may still be active).
            match fs::symlink_metadata(POLICY_PATH) {
                Ok(_) => {
                    let content = read_bounded(Path::new(POLICY_PATH), MAX_POLICY_BYTES)
                        .map_err(|e| format!("cannot inspect {POLICY_PATH}: {e}"))?;
                    if !policy_is_ours(&String::from_utf8_lossy(&content)) {
                        return Err(format!(
                            "{POLICY_PATH} was replaced by a foreign file; refusing recovery"
                        ));
                    }
                    remove_own_policy_file()?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(format!("cannot inspect {POLICY_PATH}: {err}")),
            }
            reload_dbus()?;
            journal.policy_installed = false;
            journal.save()?;
        } else if fs::symlink_metadata(POLICY_PATH).is_ok() {
            let content = read_bounded(Path::new(POLICY_PATH), MAX_POLICY_BYTES)
                .map_err(|e| format!("cannot inspect {POLICY_PATH}: {e}"))?;
            if policy_is_ours(&String::from_utf8_lossy(&content)) {
                remove_own_policy_file()?;
                reload_dbus()?;
            }
        }
        Journal::remove_file()?;
    } else if fs::symlink_metadata(POLICY_PATH).is_ok() {
        // No journal (e.g. after reboot): only remove a policy file that exactly matches ours.
        let content = read_bounded(Path::new(POLICY_PATH), MAX_POLICY_BYTES)
            .map_err(|e| format!("cannot inspect {POLICY_PATH}: {e}"))?;
        if policy_is_ours(&String::from_utf8_lossy(&content)) {
            remove_own_policy_file()?;
            reload_dbus()?;
        }
    }
    migrate_legacy_polkit_rule()?;
    cleanup_stale_sockets();
    Ok(())
}

fn cleanup_stale_sockets() {
    let Ok(entries) = fs::read_dir(RUN_DIR) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(pid_part) = name
            .strip_prefix("sock-")
            .and_then(|rest| rest.split('.').next())
        {
            if let Ok(pid) = pid_part.parse::<u32>() {
                if !Path::new(&format!("/proc/{pid}")).exists() {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn remove_group_interface(ifname: &str, socket: &Path) -> Result<(), String> {
    validate_root_socket(socket)?;
    let pid = std::process::id();
    let ctl_path = Path::new(RUN_DIR).join(format!("sock-{pid}.ctl"));
    let _guard = SocketFiles(vec![ctl_path.clone()]);
    let control = bind_control_socket(&ctl_path, socket)?;
    let reply = wpa_command(&control, &format!("P2P_GROUP_REMOVE {ifname}"))?;
    if reply != "OK" && interface_exists(ifname) {
        return Err(format!(
            "wpa_supplicant rejected P2P_GROUP_REMOVE {ifname}: {reply}"
        ));
    }
    let deadline = Instant::now() + GROUP_STOP_TIMEOUT;
    while interface_exists(ifname) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    if interface_exists(ifname) {
        return Err(format!(
            "interface {ifname} is still present after P2P_GROUP_REMOVE"
        ));
    }
    Ok(())
}

fn bind_control_socket(ctl_path: &Path, target: &Path) -> Result<UnixDatagram, String> {
    let _ = fs::remove_file(ctl_path);
    let control = UnixDatagram::bind(ctl_path)
        .map_err(|e| format!("cannot bind {}: {e}", ctl_path.display()))?;
    let _ = fs::set_permissions(ctl_path, fs::Permissions::from_mode(0o600));
    control
        .connect(target)
        .map_err(|e| format!("cannot connect to {}: {e}", target.display()))?;
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    Ok(control)
}

fn recover_command(require_clean: bool) -> Result<(), String> {
    if !running_as_root() {
        return Err("recover must run as root (system service or pkexec)".into());
    }
    validate_self_is_trusted_helper()?;
    let Some(_lock) = SessionLock::try_acquire()? else {
        if require_clean {
            return Err("an active keep-network session is in progress".into());
        }
        println!("{}", serde_json::json!({"event": "active_session"}));
        return Ok(());
    };
    let uid = if require_clean {
        if std::env::var_os("PKEXEC_UID").is_some() || std::env::var_os("SUDO_UID").is_some() {
            return Err(
                "recover --require-clean is restricted to direct root maintenance (e.g. package removal)"
                    .into(),
            );
        }
        0
    } else {
        caller_uid()?
    };
    let journal = Journal::load()?;
    if let Some(ref j) = journal {
        if j.boot_id == current_boot_id()? && process_alive(j.pid, j.start_time) {
            if require_clean {
                return Err("an active keep-network session is recorded in the journal".into());
            }
            println!("{}", serde_json::json!({"event": "active_session"}));
            return Ok(());
        }
    }
    recover_stale_resources(uid)?;
    println!("{}", serde_json::json!({"event": "recovered"}));
    Ok(())
}

async fn keep_network(
    frequency_mhz: u32,
    session_id: Option<String>,
    p2p_socket_name: Option<String>,
    channel_width: String,
) -> Result<(), String> {
    validate_frequency(frequency_mhz)?;
    let width_hint = validate_channel_width(&channel_width)?;
    if let Some(ref name) = p2p_socket_name {
        validate_p2p_socket_name(name)?;
    }
    if !running_as_root() {
        return Err("keep-network must run as root (started through pkexec)".into());
    }
    validate_self_is_trusted_helper()?;
    let _lock = SessionLock::acquire()?;
    let requester_uid = caller_uid()?;
    recover_stale_resources(requester_uid)?;
    let baseline_default = nl::default_ipv4_route();
    let mut journal = Journal::begin(session_id)?;

    let mut policy = match PolicyGuard::install(&mut journal) {
        Ok(policy) => policy,
        Err(err) => {
            let mut guard = PolicyGuard {
                installed: journal.policy_installed,
            };
            let cleanup = guard.remove(&mut journal);
            match cleanup {
                Ok(()) => {
                    let _ = Journal::remove_file();
                    return Err(err);
                }
                Err(cleanup_err) => {
                    return Err(format!(
                        "{err}; cleanup failed: {cleanup_err}; recovery journal retained"
                    ));
                }
            }
        }
    };
    // Register signal streams before any side effects so SIGINT/SIGTERM during startup never
    // triggers default process termination and leaves D-Bus policy / P2P resources behind.
    let mut interrupt =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
    let mut terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut startup_cancelled = false;
    let socket_opt = p2p_socket_name.clone();
    let width_owned = width_hint.to_string();
    let mut go = match tokio::task::spawn_blocking(move || {
        let mut j = journal;
        let res = GoSession::start(frequency_mhz, socket_opt.as_deref(), &width_owned, &mut j);
        (j, res)
    })
    .await
    {
        Ok((j, go_res)) => {
            journal = j;
            go_res
        }
        Err(join_err) => {
            return Err(format!("group startup task failed: {join_err}"));
        }
    };
    tokio::select! {
        biased;
        _ = recv_signal(&mut interrupt) => { startup_cancelled = true; }
        _ = recv_signal(&mut terminate) => { startup_cancelled = true; }
        () = std::future::ready(()) => {}
    }
    let mut go = match if startup_cancelled {
        let stop_err = go.as_mut().ok().and_then(|g| g.stop(&mut journal).err());
        let policy_err = policy.remove(&mut journal).err();
        if stop_err.is_none()
            && policy_err.is_none()
            && journal.ifname.is_none()
            && journal.phase != "group_requested"
        {
            let _ = Journal::remove_file();
        } else {
            let _ = journal.save();
        }
        let mut parts = vec!["keep-network cancelled during startup".to_string()];
        if let Some(e) = stop_err {
            parts.push(e);
        }
        if let Some(e) = policy_err {
            parts.push(e);
        }
        return Err(parts.join("; "));
    } else {
        go
    } {
        Ok(go) => go,
        Err(start_err) => {
            let policy_err = policy.remove(&mut journal).err();
            if journal.ifname.is_none() && journal.phase != "group_requested" {
                let _ = Journal::remove_file();
            } else {
                let _ = journal.save();
            }
            return Err(match policy_err {
                Some(perr) => format!("{start_err}; additionally: {perr}"),
                None => start_err,
            });
        }
    };
    let announced = go.announce(&mut journal, baseline_default);
    let run_result = if announced.is_ok() {
        wait_for_stop_request(&mut go, &mut interrupt, &mut terminate).await
    } else {
        Ok(())
    };
    let stop_result = go.stop(&mut journal);
    drop(go);
    let policy_result = policy.remove(&mut journal);

    let mut errors = Vec::new();
    if let Err(err) = announced {
        errors.push(err);
    }
    if let Err(err) = run_result {
        errors.push(err);
    }
    if let Err(err) = stop_result {
        errors.push(err);
    }
    if let Err(err) = policy_result {
        errors.push(err);
    }
    if errors.is_empty() {
        journal.phase = "restored".into();
        let _ = journal.save();
        Journal::remove_file()?;
        Ok(())
    } else {
        let _ = journal.save();
        Err(errors.join("; "))
    }
}

/// Blocks until the parent closes stdin (daemon finished, crashed, or was killed) or a
/// termination signal arrives, while monitoring the DHCP server for unexpected exit.
async fn wait_for_stop_request(
    go: &mut GoSession,
    interrupt: &mut Option<tokio::signal::unix::Signal>,
    terminate: &mut Option<tokio::signal::unix::Signal>,
) -> Result<(), String> {
    use tokio::io::AsyncReadExt;

    let mut stdin = tokio::io::stdin();
    let mut buf = [0_u8; 256];
    loop {
        go.check_dnsmasq_alive()?;
        tokio::select! {
            read = stdin.read(&mut buf) => match read {
                Ok(0) | Err(_) => return Ok(()),
                Ok(_) => {}
            },
            _ = recv_signal(interrupt) => return Ok(()),
            _ = recv_signal(terminate) => return Ok(()),
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }
}

async fn recv_signal(signal: &mut Option<tokio::signal::unix::Signal>) {
    match signal {
        Some(stream) => {
            stream.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

struct SocketFiles(Vec<PathBuf>);

impl Drop for SocketFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct GroupStarted {
    ifname: String,
    ssid: String,
    psk: String,
    frequency_mhz: u32,
    go_mac: String,
}

/// Parses a `P2P-GROUP-STARTED <ifname> GO ssid="..." freq=... passphrase="..." go_dev_addr=...` event.
fn parse_group_started(line: &str) -> Option<GroupStarted> {
    let rest = line.split("P2P-GROUP-STARTED ").nth(1)?.trim();
    let mut tokens = rest.split_whitespace();
    let ifname = tokens.next()?.to_string();
    let role = tokens.next()?;
    if role != "GO" {
        return None;
    }
    let mut ssid = None;
    let mut psk = None;
    let mut frequency = None;
    let mut go_mac = None;
    for token in tokens {
        if let Some(value) = token.strip_prefix("ssid=") {
            ssid = Some(value.trim_matches('"').to_string());
        } else if let Some(value) = token.strip_prefix("passphrase=") {
            psk = Some(value.trim_matches('"').to_string());
        } else if let Some(value) = token.strip_prefix("freq=") {
            frequency = value.parse::<u32>().ok();
        } else if let Some(value) = token.strip_prefix("go_dev_addr=") {
            go_mac = Some(value.to_string());
        }
    }
    Some(GroupStarted {
        ifname,
        ssid: ssid?,
        psk: psk?,
        frequency_mhz: frequency?,
        go_mac: go_mac?,
    })
}

fn valid_interface_name(name: &str) -> bool {
    name.starts_with("p2p-")
        && !name.starts_with("p2p-dev-")
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_mac(mac: &str) -> bool {
    mac.split(':').count() == 6
        && mac
            .split(':')
            .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Runs `keep-network-client`: joins a phone's Wi-Fi Direct GO as an independent P2P-client.
async fn keep_network_client(
    session_id: Option<String>,
    p2p_socket_name: Option<String>,
) -> Result<(), String> {
    if let Some(ref name) = p2p_socket_name {
        validate_p2p_socket_name(name)?;
    }
    if !running_as_root() {
        return Err("keep-network-client must run as root (started through pkexec)".into());
    }
    validate_self_is_trusted_helper()?;
    let spec = client::ClientJoinSpec::read_from_stdin()?;
    let _lock = SessionLock::acquire()?;
    let requester_uid = caller_uid()?;
    recover_stale_resources(requester_uid)?;
    let baseline_default = nl::default_ipv4_route();
    let mut journal = Journal::begin(session_id)?;

    let socket_path = find_wpa_p2p_socket(p2p_socket_name.as_deref())?;
    let socket_name = socket_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("p2p-dev-wlan0");
    let wiphy = nl::resolve_wiphy_for_p2p_socket(socket_name)?;
    let ifname = format!("ltkp2pc{}", std::process::id() % 100);

    let mut policy = PolicyGuard::install(&mut journal)?;
    let mut interrupt =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
    let mut terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    journal.p2p_socket = Some(socket_path.to_string_lossy().into_owned());
    journal.pre_ifaces = list_p2p_group_ifaces();
    journal.ifname = Some(ifname.clone());
    journal.phase = "client_iface_requested".into();
    journal.save()?;

    let journal_cell = std::cell::RefCell::new(&mut journal);
    let start_fut = client::start_p2p_client(
        wiphy,
        &ifname,
        &spec,
        |ifindex| {
            let mut j = journal_cell.borrow_mut();
            j.ifindex = Some(ifindex);
            j.phase = "client_iface_created".into();
            j.save()
        },
        |host_cidr| {
            let mut j = journal_cell.borrow_mut();
            j.peer_host_route = Some(host_cidr.to_string());
            j.save()
        },
    );
    let start_res = tokio::select! {
        biased;
        _ = recv_signal(&mut interrupt) => Err("keep-network-client cancelled during startup".to_string()),
        _ = recv_signal(&mut terminate) => Err("keep-network-client cancelled during startup".to_string()),
        res = start_fut => res,
    };
    let mut handle = match start_res {
        Ok(h) => {
            journal.phase = "client_connected".into();
            let _ = journal.save();
            h
        }
        Err(err) => {
            let _ = policy.remove(&mut journal);
            if let Some(expected_idx) = journal.ifindex {
                if interface_exists(&ifname) && read_ifindex(&ifname) == Some(expected_idx) {
                    let _ = Command::new("/usr/sbin/dhcpcd")
                        .args(["-4", "-k", &ifname])
                        .env_clear()
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    let _ = nl::delete_iface(expected_idx);
                }
            }
            if !interface_exists(&ifname) {
                journal.ifname = None;
                journal.ifindex = None;
                journal.peer_host_route = None;
                let _ = Journal::remove_file();
            } else {
                let _ = journal.save();
            }
            return Err(err);
        }
    };
    drop(spec);

    let after_default = nl::default_ipv4_route();
    let route_isolated = baseline_default == after_default;
    let payload = serde_json::json!({
        "local_ip": handle.local_ip.to_string(),
        "peer_go_ip": handle.peer_go_ip.to_string(),
        "group_ifname": handle.ifname,
        "frequency_mhz": handle.frequency_mhz,
        "width_mhz": handle.width_mhz,
        "role": "P2P-client",
        "subnet_collisions": handle.subnet_collisions,
        "host_route_added": handle.host_route_added,
        "route_isolated": route_isolated,
        "polkit_rule_current": rule_current_for_caller(),
    });
    println!("{payload}");
    let _ = std::io::stdout().flush();

    // Wait for daemon stdin EOF or termination signal.
    use tokio::io::AsyncReadExt;
    let mut stdin = tokio::io::stdin();
    let mut buf = [0_u8; 64];
    loop {
        tokio::select! {
            read = stdin.read(&mut buf) => match read {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            },
            _ = recv_signal(&mut interrupt) => break,
            _ = recv_signal(&mut terminate) => break,
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }

    // Also include legacy `ltkp2pc*` check in keep_network_client teardown and clean host route.
    let policy_res = policy.remove(&mut journal);
    let stop_res = handle.stop().await;
    if stop_res.is_ok() && policy_res.is_ok() && !interface_exists(&ifname) {
        journal.peer_host_route = None;
        let _ = Journal::remove_file();
        Ok(())
    } else {
        let _ = journal.save();
        let mut errs = Vec::new();
        if let Err(e) = stop_res {
            errs.push(e);
        }
        if let Err(e) = policy_res {
            errs.push(e);
        }
        Err(errs.join("; "))
    }
}

/// Runs wpa_command against a socket after verifying it is a root-owned socket (not a symlink).
fn find_wpa_p2p_socket(requested: Option<&str>) -> Result<PathBuf, String> {
    if let Some(name) = requested {
        validate_p2p_socket_name(name)?;
        let candidate = Path::new(WPA_CTRL_DIR).join(name);
        validate_root_socket(&candidate)?;
        return Ok(candidate);
    }
    let entries =
        fs::read_dir(WPA_CTRL_DIR).map_err(|e| format!("cannot list {WPA_CTRL_DIR}: {e}"))?;
    let mut p2p_device: Option<PathBuf> = None;
    for entry in entries.flatten() {
        let candidate = entry.path();
        if validate_root_socket(&candidate).is_err() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with("p2p-dev-") {
            let candidate = entry.path();
            if p2p_device
                .as_ref()
                .is_none_or(|current| candidate < *current)
            {
                p2p_device = Some(candidate);
            }
        }
    }
    p2p_device.ok_or_else(|| {
        format!(
            "no root-owned wpa_supplicant P2P-device control socket under {WPA_CTRL_DIR}; is Wi-Fi P2P available?"
        )
    })
}

fn wpa_command(socket: &UnixDatagram, command: &str) -> Result<String, String> {
    socket
        .send(command.as_bytes())
        .map_err(|e| format!("cannot send {command} to wpa_supplicant: {e}"))?;
    let mut buffer = [0_u8; 4096];
    let len = socket
        .recv(&mut buffer)
        .map_err(|e| format!("no reply for {command} from wpa_supplicant: {e}"))?;
    Ok(String::from_utf8_lossy(&buffer[..len]).trim().to_string())
}

/// Lists actual P2P group interfaces (never `p2p-dev-*` device placeholders).
fn list_p2p_group_ifaces() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| name.starts_with("p2p-") && !name.starts_with("p2p-dev-"))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// Returns interfaces that appeared after `before` (candidate group interfaces created by us).
fn new_p2p_ifaces(before: &[String], after: &[String]) -> Vec<String> {
    after
        .iter()
        .filter(|name| !before.contains(name))
        .cloned()
        .collect()
}

/// A running independent P2P group owner plus its interface address and DHCP server.
/// Returns whether the current caller's per-user polkit rule exists and is current-safe.
fn rule_current_for_caller() -> bool {
    let Ok(uid) = caller_uid() else {
        return false;
    };
    let Ok(username) = username_for_uid(uid) else {
        return false;
    };
    let Ok(path) = polkit_rule_path_for_user(&username) else {
        return false;
    };
    let Ok(content) = read_bounded(&path, MAX_RULE_BYTES) else {
        return false;
    };
    let content = String::from_utf8_lossy(&content);
    rule_is_current_safe(&content) && content.contains(&format!("subject.user == \"{username}\""))
}

struct GoSession {
    control: UnixDatagram,
    _files: SocketFiles,
    ifname: String,
    ifindex: Option<u32>,
    ssid: String,
    psk: String,
    go_mac: String,
    frequency_mhz: u32,
    dnsmasq: Option<Child>,
    stopped: bool,
    ownership_conflict: bool,
}

impl GoSession {
    fn check_dnsmasq_alive(&mut self) -> Result<(), String> {
        if let Some(child) = self.dnsmasq.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.dnsmasq = None;
                    return Err(format!("dnsmasq exited unexpectedly: {status}"));
                }
                Ok(None) => {}
                Err(err) => return Err(format!("cannot poll dnsmasq: {err}")),
            }
        }
        Ok(())
    }

    fn start(
        frequency_mhz: u32,
        p2p_socket_name: Option<&str>,
        width_hint: &str,
        journal: &mut Journal,
    ) -> Result<Self, String> {
        ensure_run_dir()?;
        let control_socket = find_wpa_p2p_socket(p2p_socket_name)?;
        validate_root_socket(&control_socket)?;
        let pid = std::process::id();
        let ctl_path = Path::new(RUN_DIR).join(format!("sock-{pid}.ctl"));
        let ev_path = Path::new(RUN_DIR).join(format!("sock-{pid}.ev"));
        let _ = fs::remove_file(&ctl_path);
        let _ = fs::remove_file(&ev_path);
        let control = bind_control_socket(&ctl_path, &control_socket)?;
        let files = SocketFiles(vec![ctl_path, ev_path.clone()]);
        let events = UnixDatagram::bind(&ev_path)
            .map_err(|e| format!("cannot bind {}: {e}", ev_path.display()))?;
        let _ = fs::set_permissions(&ev_path, fs::Permissions::from_mode(0o600));
        events
            .connect(&control_socket)
            .map_err(|e| format!("cannot connect to {}: {e}", control_socket.display()))?;
        events
            .set_read_timeout(Some(Duration::from_millis(500)))
            .map_err(|e| e.to_string())?;

        let attached = wpa_command(&events, "ATTACH")?;
        if attached != "OK" {
            return Err(format!("wpa_supplicant rejected ATTACH: {attached}"));
        }
        let before = list_p2p_group_ifaces();
        journal.p2p_socket = Some(control_socket.to_string_lossy().into_owned());
        journal.pre_ifaces = before.clone();
        journal.phase = "group_requested".into();
        journal.save()?;
        let add_cmd = match width_hint {
            "40" => format!("P2P_GROUP_ADD freq={frequency_mhz} ht40"),
            "80" => format!("P2P_GROUP_ADD freq={frequency_mhz} vht"),
            _ => format!("P2P_GROUP_ADD freq={frequency_mhz}"),
        };
        let reply = wpa_command(&control, &add_cmd)?;
        if reply != "OK" {
            let conflict = abort_group_request(journal, &before).err();
            return Err(match conflict {
                Some(err) => format!("wpa_supplicant rejected P2P_GROUP_ADD: {reply}; {err}"),
                None => format!("wpa_supplicant rejected P2P_GROUP_ADD: {reply}"),
            });
        }

        let deadline = Instant::now() + GROUP_START_TIMEOUT;
        let mut buffer = [0_u8; 4096];
        let mut started: Option<GroupStarted> = None;
        while Instant::now() < deadline && started.is_none() {
            match events.recv(&mut buffer) {
                Ok(len) => {
                    let text = String::from_utf8_lossy(&buffer[..len]).into_owned();
                    for line in text.lines() {
                        if line.contains("P2P-GROUP-FORMATION-FAILURE") {
                            let conflict = abort_group_request(journal, &before).err();
                            return Err(match conflict {
                                Some(err) => {
                                    format!("wpa_supplicant could not form the P2P group; {err}")
                                }
                                None => "wpa_supplicant could not form the P2P group".into(),
                            });
                        }
                        if let Some(group) = parse_group_started(line) {
                            started = Some(group);
                            break;
                        }
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(err) => {
                    let conflict = abort_group_request(journal, &before).err();
                    return Err(match conflict {
                        Some(detail) => {
                            format!("wpa_supplicant event socket failed: {err}; {detail}")
                        }
                        None => format!("wpa_supplicant event socket failed: {err}"),
                    });
                }
            }
        }
        let Some(group) = started else {
            let conflict = abort_group_request(journal, &before).err();
            return Err(match conflict {
                Some(detail) => format!("timed out waiting for P2P-GROUP-STARTED; {detail}"),
                None => "timed out waiting for P2P-GROUP-STARTED".into(),
            });
        };
        let mut created = new_p2p_ifaces(&before, &list_p2p_group_ifaces());
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while valid_interface_name(&group.ifname)
            && !created.iter().any(|name| name == &group.ifname)
            && Instant::now() < wait_deadline
        {
            std::thread::sleep(Duration::from_millis(100));
            created = new_p2p_ifaces(&before, &list_p2p_group_ifaces());
        }
        let event_owned =
            valid_interface_name(&group.ifname) && created.iter().any(|name| name == &group.ifname);
        let credentials_ok = valid_mac(&group.go_mac)
            && group.ssid.starts_with("DIRECT-")
            && group.ssid.len() <= 32
            && (8..=63).contains(&group.psk.len())
            && validate_frequency(group.frequency_mhz).is_ok();
        if !credentials_ok && !event_owned {
            let detail = abort_group_request(journal, &before).err();
            return Err(match detail {
                Some(extra) => format!(
                    "wpa_supplicant announced unexpected group interface or credentials; {extra}"
                ),
                None => "wpa_supplicant announced unexpected group interface or credentials".into(),
            });
        }
        if !event_owned {
            return Err(format!(
                "P2P-GROUP-STARTED reported {} but the interface did not appear; journal retained for recovery",
                group.ifname
            ));
        }
        if !credentials_ok {
            let _ = remove_group_interface(&group.ifname, &control_socket);
            let detail = abort_group_request(journal, &before).err();
            return Err(match detail {
                Some(extra) => format!(
                    "wpa_supplicant announced unexpected group interface or credentials; {extra}"
                ),
                None => "wpa_supplicant announced unexpected group interface or credentials".into(),
            });
        }
        let ifindex = read_ifindex(&group.ifname);
        journal.ifname = Some(group.ifname.clone());
        journal.ifindex = ifindex;
        journal.ssid = Some(group.ssid.clone());
        journal.go_mac = Some(group.go_mac.clone());
        journal.phase = "group_started".into();
        if let Err(err) = journal.save() {
            let cleanup = remove_group_interface(&group.ifname, &control_socket);
            return Err(match cleanup {
                Ok(()) => {
                    journal.ifname = None;
                    journal.ifindex = None;
                    journal.ssid = None;
                    journal.go_mac = None;
                    journal.phase = "group_aborted".into();
                    let _ = journal.save();
                    format!("cannot persist transaction journal: {err}")
                }
                Err(cleanup_err) => format!(
                    "cannot persist transaction journal: {err}; group cleanup failed: {cleanup_err}"
                ),
            });
        }
        if ifindex.is_none() {
            let cleanup = remove_group_interface(&group.ifname, &control_socket);
            return Err(match cleanup {
                Ok(()) => {
                    journal.ifname = None;
                    journal.ifindex = None;
                    journal.ssid = None;
                    journal.go_mac = None;
                    journal.phase = "group_aborted".into();
                    let _ = journal.save();
                    "P2P group interface did not appear under /sys/class/net".into()
                }
                Err(cleanup_err) => format!(
                    "P2P group interface did not appear under /sys/class/net; cleanup failed: {cleanup_err}"
                ),
            });
        }
        Ok(Self {
            control,
            _files: files,
            ifname: group.ifname,
            ifindex,
            ssid: group.ssid,
            psk: group.psk,
            go_mac: group.go_mac,
            frequency_mhz: group.frequency_mhz,
            dnsmasq: None,
            stopped: false,
            ownership_conflict: false,
        })
    }

    /// Configures the interface address, starts the DHCP server and prints the JSON handshake line.
    fn announce(
        &mut self,
        journal: &mut Journal,
        baseline_default: Option<(String, std::net::Ipv4Addr)>,
    ) -> Result<(), String> {
        run_checked(
            IP_BIN,
            &["addr", "add", GROUP_ADDRESS, "dev", self.ifname.as_str()],
            COMMAND_TIMEOUT,
        )?;
        run_checked(
            IP_BIN,
            &["link", "set", "dev", self.ifname.as_str(), "up"],
            COMMAND_TIMEOUT,
        )?;
        let child = Command::new(DNSMASQ_BIN)
            .args([
                "--keep-in-foreground",
                "--conf-file=/dev/null",
                "--port=0",
                "--no-resolv",
                "--no-hosts",
                "--bind-interfaces",
                "--dhcp-range",
                DHCP_RANGE,
                "--dhcp-option=option:router",
                "--dhcp-option=option:dns-server",
                "--leasefile-ro",
            ])
            .arg(format!("--interface={}", self.ifname))
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start {DNSMASQ_BIN}: {e}"))?;
        let pid = child.id();
        let start_time = proc_state_and_start_time(pid).map(|(_, started)| started);
        self.dnsmasq = Some(child);
        journal.dnsmasq_pid = Some(pid);
        journal.dnsmasq_start_time = start_time;
        journal.phase = "dhcp_started".into();
        journal.save()?;
        std::thread::sleep(Duration::from_millis(300));
        if let Err(err) = self.check_dnsmasq_alive() {
            journal.dnsmasq_pid = None;
            journal.dnsmasq_start_time = None;
            let _ = journal.save();
            return Err(err);
        }
        let subnet_collisions = nl::detect_subnet_collisions(
            std::net::Ipv4Addr::new(192, 168, 49, 0),
            24,
            Some(&self.ifname),
        );
        let radio = nl::query_iface_radio(&self.ifname).ok();
        let actual_freq = radio
            .as_ref()
            .and_then(|r| r.frequency_mhz)
            .unwrap_or(self.frequency_mhz);
        let actual_width = radio.as_ref().and_then(|r| r.width_mhz);
        let after_default = nl::default_ipv4_route();
        let route_isolated = baseline_default == after_default;
        let payload = serde_json::json!({
            "bind_ip": GROUP_ADDRESS
                .split('/')
                .next()
                .unwrap_or("192.168.49.1"),
            "ssid": self.ssid,
            "psk": self.psk,
            "mac": self.go_mac,
            "frequency_mhz": actual_freq,
            "requested_frequency_mhz": self.frequency_mhz,
            "width_mhz": actual_width,
            "role": "P2P-GO",
            "group_ifname": self.ifname,
            "subnet_collisions": subnet_collisions,
            "route_isolated": route_isolated,
            "polkit_rule_current": rule_current_for_caller(),
        });
        println!("{payload}");
        std::io::stdout()
            .flush()
            .map_err(|e| format!("cannot flush helper handshake: {e}"))?;
        journal.phase = "announced".into();
        journal.save()?;
        Ok(())
    }

    /// Stops dnsmasq, removes the group and waits for the interface to disappear.
    /// Idempotent and retryable: `stopped` is only set after full success.
    fn stop(&mut self, journal: &mut Journal) -> Result<(), String> {
        if self.stopped {
            return Ok(());
        }
        let mut failure: Option<String> = None;
        if let Some(mut child) = self.dnsmasq.take() {
            let _ = child.kill();
            match child.wait() {
                Ok(_) => {
                    journal.dnsmasq_pid = None;
                    journal.dnsmasq_start_time = None;
                }
                Err(err) => {
                    failure = Some(format!("cannot wait for dnsmasq exit: {err}"));
                }
            }
        } else if journal.dnsmasq_pid.is_some() {
            journal.dnsmasq_pid = None;
            journal.dnsmasq_start_time = None;
        }

        let observed = if interface_exists(&self.ifname) {
            read_ifindex(&self.ifname)
        } else {
            None
        };
        if interface_exists(&self.ifname) && observed != self.ifindex {
            self.ownership_conflict = true;
            failure.get_or_insert(format!(
                "interface {} ifindex changed since creation; refusing to remove it",
                self.ifname
            ));
        } else {
            let mut group_failed = false;
            match wpa_command(&self.control, &format!("P2P_GROUP_REMOVE {}", self.ifname)) {
                Ok(reply) if reply == "OK" => {}
                Ok(reply) if !interface_exists(&self.ifname) => {
                    let _ = reply;
                }
                Ok(reply) => {
                    failure = Some(format!("P2P_GROUP_REMOVE returned {reply}"));
                    group_failed = true;
                }
                Err(err) => {
                    failure = Some(err);
                    group_failed = true;
                }
            }
            let deadline = Instant::now() + GROUP_STOP_TIMEOUT;
            while interface_exists(&self.ifname) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
            if interface_exists(&self.ifname) {
                failure.get_or_insert(format!(
                    "P2P group interface {} is still present after removal",
                    self.ifname
                ));
            } else if !group_failed {
                journal.ifname = None;
                journal.ifindex = None;
                journal.ssid = None;
                journal.go_mac = None;
                journal.phase = "group_removed".into();
            }
        }
        journal.save()?;
        if failure.is_none() {
            self.stopped = true;
            Ok(())
        } else {
            Err(failure.unwrap_or_default())
        }
    }
}

fn should_remove_group_on_drop(
    stopped: bool,
    ownership_conflict: bool,
    exists: bool,
    expected_ifindex: Option<u32>,
    observed_ifindex: Option<u32>,
) -> bool {
    !stopped
        && !ownership_conflict
        && exists
        && expected_ifindex.is_some()
        && observed_ifindex == expected_ifindex
}

impl Drop for GoSession {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        if let Some(mut child) = self.dnsmasq.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if self.ownership_conflict {
            return;
        }
        let exists = interface_exists(&self.ifname);
        let observed = if exists {
            read_ifindex(&self.ifname)
        } else {
            None
        };
        if should_remove_group_on_drop(
            self.stopped,
            self.ownership_conflict,
            exists,
            self.ifindex,
            observed,
        ) {
            let _ = wpa_command(&self.control, &format!("P2P_GROUP_REMOVE {}", self.ifname));
        }
    }
}

/// Called when P2P_GROUP_ADD failed/timed out: only clears the journal when no new P2P interface
/// appeared. Anything else is reported as an ownership conflict without deleting it.
fn abort_group_request(journal: &mut Journal, before: &[String]) -> Result<(), String> {
    let after = list_p2p_group_ifaces();
    let extra = new_p2p_ifaces(before, &after);
    if extra.is_empty() {
        journal.phase = "group_aborted".into();
        let _ = journal.save();
        Ok(())
    } else {
        Err(format!(
            "unfinished P2P_GROUP_ADD may have created unowned interfaces {extra:?}; refusing automatic removal"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_group_started_event() {
        let line = "P2P-GROUP-STARTED p2p-wlp0s20-7 GO ssid=\"DIRECT-Q7\" freq=2437 \
                    passphrase=\"yQN49SYC\" go_dev_addr=6c:f6:da:45:b3:6c";
        assert_eq!(
            parse_group_started(line),
            Some(GroupStarted {
                ifname: "p2p-wlp0s20-7".to_string(),
                ssid: "DIRECT-Q7".to_string(),
                psk: "yQN49SYC".to_string(),
                frequency_mhz: 2437,
                go_mac: "6c:f6:da:45:b3:6c".to_string(),
            })
        );
    }

    #[test]
    fn rejects_non_go_role_and_garbage() {
        let client = "P2P-GROUP-STARTED p2p-wlan0-0 client ssid=\"DIRECT-x\" freq=2437 \
                      passphrase=\"12345678\" go_dev_addr=6c:f6:da:45:b3:6c";
        assert!(parse_group_started(client).is_none());
        assert!(parse_group_started("nonsense").is_none());
        assert!(parse_group_started("P2P-GROUP-STARTED p2p-x-0 GO ssid=\"DIRECT-x\"").is_none());
    }

    #[test]
    fn frequency_validation_allows_2g_and_non_dfs_5g_only() {
        assert!(validate_frequency(2437).is_ok());
        assert!(validate_frequency(2412).is_ok());
        assert!(validate_frequency(5180).is_ok());
        assert!(validate_frequency(5200).is_ok());
        assert!(validate_frequency(5745).is_ok());
        assert!(validate_frequency(5825).is_ok());
        assert!(validate_frequency(5260).is_err()); // DFS
        assert!(validate_frequency(5500).is_err()); // DFS
        assert!(validate_frequency(2484).is_err()); // ch 14
        assert!(validate_frequency(2413).is_err()); // off-grid
        assert!(validate_frequency(0).is_err());
        assert!(validate_p2p_socket_name("p2p-dev-wlp0s20").is_ok());
        assert!(validate_p2p_socket_name("../evil").is_err());
        assert!(validate_p2p_socket_name("wlp0s20f3").is_err());
    }

    #[test]
    fn interface_and_mac_validation() {
        assert!(valid_interface_name("p2p-wlp0s20-7"));
        assert!(!valid_interface_name("p2p-dev-wlp0s20f3"));
        assert!(!valid_interface_name("wlp0s20f3"));
        assert!(!valid_interface_name(""));
        assert!(!valid_interface_name("p2p wlp0s20"));
        assert!(valid_mac("6c:f6:da:45:b3:6c"));
        assert!(!valid_mac("6c:f6:da:45:b3"));
        assert!(!valid_mac("6c:f6:da:45:b3:zz"));
    }

    #[test]
    fn policy_content_is_valid_xml_with_marker() {
        assert!(POLICY_CONTENT.starts_with("<!-- "));
        assert!(POLICY_CONTENT.contains("-->\n<!DOCTYPE busconfig"));
        assert!(!POLICY_CONTENT
            .lines()
            .next()
            .unwrap_or("")
            .starts_with("//"));
        assert!(POLICY_CONTENT.trim_end().ends_with("</busconfig>"));
        assert!(POLICY_CONTENT.contains("Managed by LinuxToolKit ltk-nearby-helper"));
        assert!(policy_is_ours(POLICY_CONTENT));
        assert!(policy_is_ours(LEGACY_POLICY_CONTENT));
    }

    #[test]
    fn policy_content_mentions_both_scopes_and_marker() {
        assert!(POLICY_CONTENT.contains("Managed by LinuxToolKit ltk-nearby-helper"));
        assert!(POLICY_CONTENT.contains("<policy user=\"root\">"));
        assert!(POLICY_CONTENT.contains("context=\"default\""));
        assert!(POLICY_CONTENT.contains("RemoveInterface"));
        assert!(policy_is_ours(POLICY_CONTENT));
        assert!(policy_is_ours(LEGACY_POLICY_CONTENT));
        assert!(!policy_is_ours("<busconfig>someone else</busconfig>"));
    }

    #[test]
    fn journal_schema_2_is_accepted_with_defaults() {
        let legacy = r#"{
            "schema_version": 2,
            "boot_id": "b",
            "pid": 1,
            "start_time": 2,
            "caller_uid": null,
            "phase": "planned",
            "policy_installed": false,
            "ifname": null,
            "ifindex": null,
            "dnsmasq_pid": null,
            "peer_host_route": null
        }"#;
        let journal: Journal = match serde_json::from_str(legacy) {
            Ok(journal) => journal,
            Err(err) => panic!("schema 2 journal must deserialize: {err}"),
        };
        assert_eq!(journal.caller_uid, 0);
        assert!(journal.session_id.is_none());
        assert!(journal.pre_ifaces.is_empty());
        assert!(journal.p2p_socket.is_none());
    }

    #[test]
    fn new_interface_diff_only_reports_new_entries() {
        let before = vec!["p2p-wlan0-0".to_string()];
        let after = vec!["p2p-wlan0-0".to_string(), "p2p-wlp0s20-7".to_string()];
        assert_eq!(
            new_p2p_ifaces(&before, &after),
            vec!["p2p-wlp0s20-7".to_string()]
        );
        assert!(new_p2p_ifaces(&after, &after).is_empty());
    }

    #[test]
    fn drop_refuses_group_removal_on_ownership_or_ifindex_mismatch() {
        assert!(should_remove_group_on_drop(
            false,
            false,
            true,
            Some(7),
            Some(7)
        ));
        assert!(!should_remove_group_on_drop(
            true,
            false,
            true,
            Some(7),
            Some(7)
        ));
        assert!(!should_remove_group_on_drop(
            false,
            true,
            true,
            Some(7),
            Some(7)
        ));
        assert!(!should_remove_group_on_drop(
            false,
            false,
            false,
            Some(7),
            None
        ));
        assert!(!should_remove_group_on_drop(
            false,
            false,
            true,
            Some(7),
            Some(8)
        ));
        assert!(!should_remove_group_on_drop(false, false, true, None, None));
    }
}
