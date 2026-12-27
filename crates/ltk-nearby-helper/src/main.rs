//! Restricted privileged helper for LinuxToolKit's keep-network nearby-send path.
//!
//! The unprivileged `ltk-daemon` cannot start an independent Wi-Fi Direct group owner nor assign
//! an address to the new interface, so `ltk-daemon nearby send --keep-network` starts this helper
//! through `pkexec` (an explicit, interactive polkit prompt). The helper accepts exactly one
//! fixed operation and never takes free-form paths, addresses or credentials from the caller:
//!
//! 1. installs a narrowly scoped D-Bus rule so NetworkManager cannot call `RemoveInterface` on
//!    `fi.w1.wpa_supplicant1` while the group exists (NM otherwise tears the GO down within one
//!    millisecond of `GroupStarted` because its `NMDeviceWifiP2P` is not activating);
//! 2. asks the existing wpa_supplicant (through its dedicated P2P-device control socket) to
//!    start a GO with `P2P_GROUP_ADD freq=<fixed 2.4 GHz channel>`;
//! 3. assigns the fixed address 192.168.49.1/24 to the new group interface and runs `dnsmasq`
//!    with a fixed DHCP range so the phone obtains a lease;
//! 4. prints one JSON line with the group credentials on stdout and then waits until its stdin
//!    reaches EOF (the daemon closes it when the session ends, or dies), a signal arrives, after
//!    which everything is reverted: dnsmasq stopped, `P2P_GROUP_REMOVE`, D-Bus rule removed and
//!    the bus reloaded.

use clap::{Parser, Subcommand};
use std::io::Write;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// D-Bus drop-in installed only for the lifetime of one keep-network session.
const POLICY_PATH: &str = "/etc/dbus-1/system.d/zz-ltk-nearby-keepnet.conf";
/// The exact drop-in content. Both `user="root"` and the default context must deny: the root
/// policy allow rules from `wpa_supplicant.conf` otherwise take precedence over a default deny.
const POLICY_CONTENT: &str = r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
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
const POLKIT_RULE_PATH: &str = "/etc/polkit-1/rules.d/50-linuxtoolkit-nearby-helper.rules";
const POLKIT_RULE_MARKER: &str = "Managed by LinuxToolKit ltk-nearby-helper";
const GROUP_START_TIMEOUT: Duration = Duration::from_secs(15);
const GROUP_STOP_TIMEOUT: Duration = Duration::from_secs(4);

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
        /// Channel frequency in MHz (2.4 GHz channel 6 = 2437 by default).
        #[arg(long, default_value_t = 2437)]
        frequency_mhz: u32,
    },
    /// Installs a polkit rule so pkexec may run this exact helper binary without a password.
    InstallPolkitRule,
    /// Removes the polkit rule installed by `install-polkit-rule`.
    RemovePolkitRule,
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cli = Cli::parse();
    if !running_as_root() {
        eprintln!("ltk-nearby-helper: must run as root (start it through pkexec)");
        std::process::exit(1);
    }
    let outcome = match cli.command {
        Commands::KeepNetwork { frequency_mhz } => keep_network(frequency_mhz).await,
        Commands::InstallPolkitRule => install_polkit_rule(),
        Commands::RemovePolkitRule => remove_polkit_rule(),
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

fn validate_frequency(frequency_mhz: u32) -> Result<(), String> {
    if matches!(frequency_mhz, 2412..=2472) {
        Ok(())
    } else {
        Err(format!(
            "unsupported keep-network frequency {frequency_mhz} MHz (2.4 GHz channels 1-13 only)"
        ))
    }
}

/// Renders the polkit rule body for the given helper binary path.
fn render_polkit_rule(exe: &str) -> String {
    format!(
        r#"// SPDX-License-Identifier: GPL-3.0-only
// {POLKIT_RULE_MARKER}: allows members of the sudo group to run this exact helper
// through pkexec without an interactive password. Remove with:
//   sudo rm {POLKIT_RULE_PATH}
polkit.addRule(function(action, subject) {{
    if (action.id == "org.freedesktop.policykit.exec" &&
        subject.isInGroup("sudo")) {{
        var program = action.lookup("program");
        if (program == "/usr/bin/ltk-nearby-helper" || program == "{exe}") {{
            return polkit.Result.YES;
        }}
    }}
}});
"#
    )
}

/// Writes a polkit rule that lets members of the `sudo` group run this exact helper binary
/// through pkexec without an interactive password. Only the path of the currently running
/// helper (read from /proc/self/exe) is embedded.
fn install_polkit_rule() -> Result<(), String> {
    let exe = std::fs::read_link("/proc/self/exe")
        .map_err(|e| format!("cannot resolve /proc/self/exe: {e}"))?;
    let exe = exe
        .to_str()
        .ok_or_else(|| "helper path is not valid UTF-8".to_string())?;
    if exe.is_empty()
        || !exe
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
    {
        return Err("helper path contains unsupported characters".into());
    }
    let content = render_polkit_rule(exe);
    std::fs::write(POLKIT_RULE_PATH, content)
        .map_err(|e| format!("cannot write {POLKIT_RULE_PATH}: {e}"))?;
    let _ = std::fs::set_permissions(POLKIT_RULE_PATH, std::fs::Permissions::from_mode(0o644));
    println!(
        "{}",
        serde_json::json!({
            "event": "polkit_rule_installed",
            "path": POLKIT_RULE_PATH,
            "program": exe,
        })
    );
    Ok(())
}

fn remove_polkit_rule() -> Result<(), String> {
    match std::fs::read_to_string(POLKIT_RULE_PATH) {
        Ok(existing) if existing.contains(POLKIT_RULE_MARKER) => {
            std::fs::remove_file(POLKIT_RULE_PATH)
                .map_err(|e| format!("cannot remove {POLKIT_RULE_PATH}: {e}"))?;
        }
        Ok(_) => {
            return Err(format!(
                "{POLKIT_RULE_PATH} was not created by LinuxToolKit; refusing to remove it"
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("cannot inspect {POLKIT_RULE_PATH}: {err}")),
    }
    println!(
        "{}",
        serde_json::json!({
            "event": "polkit_rule_removed",
            "path": POLKIT_RULE_PATH,
        })
    );
    Ok(())
}

async fn keep_network(frequency_mhz: u32) -> Result<(), String> {
    validate_frequency(frequency_mhz)?;
    let policy = PolicyGuard::install()?;
    let mut go = GoSession::start(frequency_mhz)?;
    let announced = go.announce();
    if announced.is_ok() {
        wait_for_stop_request().await;
    }
    let stopped = go.stop();
    drop(policy);
    match (announced, stopped) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(err)) => Err(err),
        (Err(err), _) => Err(err),
    }
}

/// Blocks until the parent closes stdin (daemon finished, crashed, or was killed) or a
/// termination signal arrives.
async fn wait_for_stop_request() {
    use tokio::io::AsyncReadExt;
    use tokio::signal::unix::{signal, SignalKind};

    let mut interrupt = signal(SignalKind::interrupt()).ok();
    let mut terminate = signal(SignalKind::terminate()).ok();
    let mut stdin = tokio::io::stdin();
    let mut buf = [0_u8; 256];
    loop {
        tokio::select! {
            read = stdin.read(&mut buf) => match read {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            },
            _ = recv_signal(&mut interrupt) => break,
            _ = recv_signal(&mut terminate) => break,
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

/// RAII guard for the temporary D-Bus drop-in: installs on creation, removes and reloads on drop.
struct PolicyGuard {
    active: bool,
}

impl PolicyGuard {
    fn install() -> Result<Self, String> {
        match std::fs::read_to_string(POLICY_PATH) {
            Ok(existing) if existing == POLICY_CONTENT => {}
            Ok(_) => {
                return Err(format!(
                    "{POLICY_PATH} already exists with unexpected content; refusing to overwrite"
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::write(POLICY_PATH, POLICY_CONTENT)
                    .map_err(|e| format!("cannot write {POLICY_PATH}: {e}"))?;
                let _ = std::fs::set_permissions(POLICY_PATH, std::fs::Permissions::from_mode(0o644));
            }
            Err(err) => return Err(format!("cannot inspect {POLICY_PATH}: {err}")),
        }
        reload_dbus()?;
        std::thread::sleep(Duration::from_millis(400));
        Ok(Self { active: true })
    }
}

impl Drop for PolicyGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(POLICY_PATH);
            let _ = reload_dbus();
            self.active = false;
        }
    }
}

fn reload_dbus() -> Result<(), String> {
    let output = Command::new(SYSTEMCTL_BIN)
        .args(["reload", "dbus"])
        .output()
        .map_err(|e| format!("cannot run systemctl reload dbus: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "systemctl reload dbus failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

struct SocketFiles(Vec<PathBuf>);

impl Drop for SocketFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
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
    !name.is_empty()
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

/// A running independent P2P group owner plus its interface address and DHCP server.
struct GoSession {
    control: UnixDatagram,
    _files: SocketFiles,
    ifname: String,
    ssid: String,
    psk: String,
    go_mac: String,
    frequency_mhz: u32,
    dnsmasq: Option<Child>,
    stopped: bool,
}

impl GoSession {
    fn start(frequency_mhz: u32) -> Result<Self, String> {
        let control_socket = find_wpa_p2p_socket()?;
        let pid = std::process::id();
        let ctl_path = PathBuf::from(format!("/run/ltk-nearby-helper-{pid}.ctl"));
        let ev_path = PathBuf::from(format!("/run/ltk-nearby-helper-{pid}.ev"));
        let control = UnixDatagram::bind(&ctl_path)
            .map_err(|e| format!("cannot bind {}: {e}", ctl_path.display()))?;
        let files = SocketFiles(vec![ctl_path, ev_path.clone()]);
        let events = UnixDatagram::bind(&ev_path)
            .map_err(|e| format!("cannot bind {}: {e}", ev_path.display()))?;
        control
            .connect(&control_socket)
            .map_err(|e| format!("cannot connect to {}: {e}", control_socket.display()))?;
        events
            .connect(&control_socket)
            .map_err(|e| format!("cannot connect to {}: {e}", control_socket.display()))?;
        control
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        events
            .set_read_timeout(Some(Duration::from_millis(500)))
            .map_err(|e| e.to_string())?;

        let attached = wpa_command(&events, "ATTACH")?;
        if attached != "OK" {
            return Err(format!("wpa_supplicant rejected ATTACH: {attached}"));
        }
        // Remove stale group interfaces left behind by an earlier interrupted session.
        for leftover in list_p2p_ifaces() {
            if valid_interface_name(&leftover) {
                let _ = wpa_command(&control, &format!("P2P_GROUP_REMOVE {leftover}"));
            }
        }
        let stale_deadline = Instant::now() + GROUP_STOP_TIMEOUT;
        while !list_p2p_ifaces().is_empty() && Instant::now() < stale_deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        let reply = wpa_command(&control, &format!("P2P_GROUP_ADD freq={frequency_mhz}"))?;
        if reply != "OK" {
            return Err(format!("wpa_supplicant rejected P2P_GROUP_ADD: {reply}"));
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
                            return Err("wpa_supplicant could not form the P2P group".into());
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
                Err(err) => return Err(format!("wpa_supplicant event socket failed: {err}")),
            }
        }
        let Some(group) = started else {
            // The group may still have been created even though we missed the event: clean it up.
            for created in list_p2p_ifaces() {
                if valid_interface_name(&created) {
                    let _ = wpa_command(&control, &format!("P2P_GROUP_REMOVE {created}"));
                }
            }
            return Err("timed out waiting for P2P-GROUP-STARTED".into());
        };
        if !valid_interface_name(&group.ifname) || !valid_mac(&group.go_mac) {
            return Err("wpa_supplicant announced an invalid group interface or MAC".into());
        }
        if !group.ssid.starts_with("DIRECT-")
            || group.ssid.len() > 32
            || !(8..=63).contains(&group.psk.len())
            || !matches!(group.frequency_mhz, 2412..=2472)
        {
            return Err("wpa_supplicant announced unexpected group credentials".into());
        }
        Ok(Self {
            control,
            _files: files,
            ifname: group.ifname,
            ssid: group.ssid,
            psk: group.psk,
            go_mac: group.go_mac,
            frequency_mhz: group.frequency_mhz,
            dnsmasq: None,
            stopped: false,
        })
    }

    /// Configures the interface address, starts the DHCP server and prints the JSON handshake line.
    fn announce(&mut self) -> Result<(), String> {
        run_checked(
            IP_BIN,
            &["addr", "add", GROUP_ADDRESS, "dev", self.ifname.as_str()],
        )?;
        let _ = run_checked(IP_BIN, &["link", "set", "dev", self.ifname.as_str(), "up"]);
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
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start {DNSMASQ_BIN}: {e}"))?;
        self.dnsmasq = Some(child);
        std::thread::sleep(Duration::from_millis(300));
        if let Some(child) = self.dnsmasq.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("dnsmasq exited immediately: {status}"));
            }
        }
        let payload = serde_json::json!({
            "bind_ip": GROUP_ADDRESS
                .split('/')
                .next()
                .unwrap_or("192.168.49.1"),
            "ssid": self.ssid,
            "psk": self.psk,
            "mac": self.go_mac,
            "frequency_mhz": self.frequency_mhz,
            "group_ifname": self.ifname,
        });
        println!("{payload}");
        std::io::stdout()
            .flush()
            .map_err(|e| format!("cannot flush helper handshake: {e}"))
    }

    /// Stops dnsmasq, removes the group and waits for the interface to disappear (idempotent).
    fn stop(&mut self) -> Result<(), String> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        let mut failure: Option<String> = None;
        if let Some(mut child) = self.dnsmasq.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        match wpa_command(&self.control, &format!("P2P_GROUP_REMOVE {}", self.ifname)) {
            Ok(reply) if reply == "OK" => {}
            Ok(reply) => failure = Some(format!("P2P_GROUP_REMOVE returned {reply}")),
            Err(err) => failure = Some(err),
        }
        let iface = Path::new("/sys/class/net").join(&self.ifname);
        let deadline = Instant::now() + GROUP_STOP_TIMEOUT;
        while iface.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        if iface.exists() {
            failure.get_or_insert(format!(
                "P2P group interface {} is still present after removal",
                self.ifname
            ));
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Drop for GoSession {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn list_p2p_ifaces() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| name.starts_with("p2p-"))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn find_wpa_p2p_socket() -> Result<PathBuf, String> {
    let entries = std::fs::read_dir(WPA_CTRL_DIR)
        .map_err(|e| format!("cannot list {WPA_CTRL_DIR}: {e}"))?;
    let mut p2p_device: Option<PathBuf> = None;
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_socket() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with("p2p-dev-") {
            let candidate = entry.path();
            if p2p_device.as_ref().is_none_or(|current| candidate < *current) {
                p2p_device = Some(candidate);
            }
        }
    }
    p2p_device.ok_or_else(|| {
        format!(
            "no wpa_supplicant P2P-device control socket under {WPA_CTRL_DIR}; is Wi-Fi P2P available?"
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

fn run_checked(program: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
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
    fn frequency_validation_is_2g_only() {
        assert!(validate_frequency(2437).is_ok());
        assert!(validate_frequency(2412).is_ok());
        assert!(validate_frequency(5180).is_err());
        assert!(validate_frequency(0).is_err());
    }

    #[test]
    fn interface_and_mac_validation() {
        assert!(valid_interface_name("p2p-wlp0s20-7"));
        assert!(!valid_interface_name(""));
        assert!(!valid_interface_name("p2p-dev-wlp0s20f3"));
        assert!(!valid_interface_name("p2p wlp0s20"));
        assert!(valid_mac("6c:f6:da:45:b3:6c"));
        assert!(!valid_mac("6c:f6:da:45:b3"));
        assert!(!valid_mac("6c:f6:da:45:b3:zz"));
    }

    #[test]
    fn polkit_rule_renders_program_and_marker() {
        let rule = render_polkit_rule("/home/user/target/debug/ltk-nearby-helper");
        assert!(rule.contains("Managed by LinuxToolKit ltk-nearby-helper"));
        assert!(rule.contains("program == \"/usr/bin/ltk-nearby-helper\""));
        assert!(rule.contains("program == \"/home/user/target/debug/ltk-nearby-helper\""));
        assert!(rule.contains("subject.isInGroup(\"sudo\")"));
        assert!(rule.contains("polkit.Result.YES"));
    }

    #[test]
    fn policy_content_mentions_both_scopes() {
        assert!(POLICY_CONTENT.contains("<policy user=\"root\">"));
        assert!(POLICY_CONTENT.contains("context=\"default\""));
        assert!(POLICY_CONTENT.contains("RemoveInterface"));
    }
}
