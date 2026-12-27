//! Live Linux hardware probe for BlueZ, NetworkManager, Wi-Fi P2P, rfkill, and Secret Service (`P8-T02-R04`).
//!
//! Strictly read-only: never restarts services, never modifies BlueZ experimental flags, and
//! redacts hardware MAC addresses from its report.

use crate::security::redact_mac;
use serde::{Deserialize, Serialize};
use std::process::Command;

/// Snapshot of Bluetooth adapter capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BluetoothProbe {
    /// Whether `org.bluez` has an active D-Bus owner.
    pub bluez_active: bool,
    /// Detected BlueZ version if available.
    pub bluez_version: Option<String>,
    /// Whether `/org/bluez/hci0` is powered on.
    pub powered: bool,
    /// Supported BLE roles (`central`, `peripheral`).
    pub roles: Vec<String>,
    /// Whether `org.bluez.LEAdvertisingManager1` is exposed.
    pub advertising_supported: bool,
    /// Number of supported advertising instances.
    pub supported_adv_instances: Option<u8>,
    /// Whether `org.bluez.GattManager1` is exposed.
    pub gatt_server_supported: bool,
    /// Whether Bluetooth is soft- or hard-blocked via rfkill.
    pub rfkill_blocked: bool,
    /// Redacted adapter identifier (never raw MAC).
    pub adapter_id_redacted: Option<String>,
}

/// Snapshot of Wi-Fi / P2P / NetworkManager capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiProbe {
    /// Whether NetworkManager service is active.
    pub network_manager_active: bool,
    /// Whether `wpa_supplicant` service is active.
    pub wpa_supplicant_active: bool,
    /// Whether `iwd` service is active.
    pub iwd_active: bool,
    /// Whether unprivileged D-Bus access to `fi.w1.wpa_supplicant1` is allowed.
    pub wpa_dbus_accessible: bool,
    /// Primary managed Wi-Fi interface name.
    pub wifi_interface: Option<String>,
    /// Kernel driver name (e.g. `iwlwifi`).
    pub driver: Option<String>,
    /// Active connection name on the primary Wi-Fi interface.
    pub active_connection: Option<String>,
    /// Active connection UUID on the primary Wi-Fi interface.
    pub active_connection_uuid: Option<String>,
    /// Whether a dedicated `wifi-p2p` device (e.g. `p2p-dev-wlp0s20f3`) exists.
    pub p2p_device: Option<String>,
    /// Whether `wifi-p2p` device reports managed by NetworkManager.
    pub p2p_available: bool,
    /// Whether Wi-Fi is soft- or hard-blocked via rfkill.
    pub rfkill_blocked: bool,
    /// Redacted Wi-Fi hardware address hash.
    pub hwaddr_redacted: Option<String>,
    /// Concurrency note (honestly notes unverified STA+P2P unless confirmed by `iw`).
    pub concurrency_note: String,
}

/// Full nearby-sharing hardware & permission readiness report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearbyHardwareProbe {
    /// Bluetooth / BLE probe.
    pub bluetooth: BluetoothProbe,
    /// Wi-Fi / P2P / NM probe.
    pub wifi: WifiProbe,
    /// Whether `org.freedesktop.secrets` is available on the session bus.
    pub secret_service_available: bool,
    /// Overall readiness summary.
    pub summary: String,
}

/// Executes a strictly read-only live probe of Bluetooth, Wi-Fi P2P, rfkill, and Secret Service.
pub fn probe_hardware() -> NearbyHardwareProbe {
    let rfkill_out = cmd_stdout("rfkill", &["list"]).unwrap_or_default();
    let bt_blocked = parse_rfkill_blocked(&rfkill_out, "bluetooth");
    let wifi_blocked = parse_rfkill_blocked(&rfkill_out, "wireless lan");

    let bluez_active =
        cmd_stdout("systemctl", &["is-active", "bluetooth"]).is_some_and(|s| s.trim() == "active");
    let bluez_version = cmd_stdout("bluetoothctl", &["--version"]);

    let adapter_props = cmd_stdout(
        "gdbus",
        &[
            "call",
            "--system",
            "--dest",
            "org.bluez",
            "--object-path",
            "/org/bluez/hci0",
            "--method",
            "org.freedesktop.DBus.Properties.GetAll",
            "org.bluez.Adapter1",
        ],
    )
    .unwrap_or_default();
    let powered = adapter_props.contains("'Powered': <true>");
    let mut roles = Vec::new();
    if adapter_props.contains("'central'") {
        roles.push("central".to_string());
    }
    if adapter_props.contains("'peripheral'") {
        roles.push("peripheral".to_string());
    }
    let adapter_id_redacted =
        extract_quoted_field(&adapter_props, "'Address': <'").map(|mac| redact_mac(&mac));

    let introspect_hci0 = cmd_stdout(
        "gdbus",
        &[
            "introspect",
            "--system",
            "--dest",
            "org.bluez",
            "--object-path",
            "/org/bluez/hci0",
        ],
    )
    .unwrap_or_default();
    let advertising_supported = introspect_hci0.contains("org.bluez.LEAdvertisingManager1");
    let gatt_server_supported = introspect_hci0.contains("org.bluez.GattManager1");

    let adv_props = cmd_stdout(
        "gdbus",
        &[
            "call",
            "--system",
            "--dest",
            "org.bluez",
            "--object-path",
            "/org/bluez/hci0",
            "--method",
            "org.freedesktop.DBus.Properties.GetAll",
            "org.bluez.LEAdvertisingManager1",
        ],
    )
    .unwrap_or_default();
    let supported_adv_instances = extract_byte_field(&adv_props, "'SupportedInstances': <byte 0x");

    let bluetooth = BluetoothProbe {
        bluez_active,
        bluez_version,
        powered,
        roles,
        advertising_supported,
        supported_adv_instances,
        gatt_server_supported,
        rfkill_blocked: bt_blocked,
        adapter_id_redacted,
    };

    let network_manager_active = cmd_stdout("systemctl", &["is-active", "NetworkManager"])
        .is_some_and(|s| s.trim() == "active");
    let wpa_supplicant_active = cmd_stdout("systemctl", &["is-active", "wpa_supplicant"])
        .is_some_and(|s| s.trim() == "active");
    let iwd_active =
        cmd_stdout("systemctl", &["is-active", "iwd"]).is_some_and(|s| s.trim() == "active");

    let wpa_dbus_accessible = Command::new("gdbus")
        .args([
            "call",
            "--system",
            "--dest",
            "fi.w1.wpa_supplicant1",
            "--object-path",
            "/fi/w1/wpa_supplicant1",
            "--method",
            "org.freedesktop.DBus.Properties.Get",
            "fi.w1.wpa_supplicant1",
            "Capabilities",
        ])
        .output()
        .is_ok_and(|o| o.status.success());

    let nm_devs = cmd_stdout(
        "nmcli",
        &[
            "-t",
            "-f",
            "DEVICE,TYPE,STATE,CONNECTION",
            "device",
            "status",
        ],
    )
    .unwrap_or_default();
    let mut wifi_interface = None;
    let mut active_connection = None;
    let mut p2p_device = None;
    for line in nm_devs.lines() {
        let mut parts = line.splitn(4, ':');
        let dev = parts.next().unwrap_or("");
        let kind = parts.next().unwrap_or("");
        let _state = parts.next().unwrap_or("");
        let conn = parts.next().unwrap_or("");
        if kind == "wifi" && wifi_interface.is_none() {
            wifi_interface = Some(dev.to_string());
            if !conn.is_empty() && conn != "--" {
                active_connection = Some(conn.to_string());
            }
        } else if kind == "wifi-p2p" && p2p_device.is_none() {
            p2p_device = Some(dev.to_string());
        }
    }

    let (driver, active_connection_uuid, hwaddr_redacted) = if let Some(ref iface) = wifi_interface
    {
        let show = cmd_stdout("nmcli", &["-t", "-f", "GENERAL", "device", "show", iface])
            .unwrap_or_default();
        let drv = find_nm_field(&show, "GENERAL.DRIVER:");
        let uuid = find_nm_field(&show, "GENERAL.CON-UUID:").filter(|s| s != "--");
        let hw = find_nm_field(&show, "GENERAL.HWADDR:")
            .filter(|s| s != "--")
            .map(|m| redact_mac(&m.replace("\\:", ":")));
        (drv, uuid, hw)
    } else {
        (None, None, None)
    };

    let p2p_available = p2p_device.is_some() && network_manager_active && !wifi_blocked;
    let concurrency_note = if p2p_available && !wpa_dbus_accessible {
        "p2p-dev virtual interface present via NetworkManager; direct wpa_supplicant D-Bus denied for uid (expected on Ubuntu); STA+P2P concurrency remains conservative/unconfirmed without iw/live P2P group test".to_string()
    } else if p2p_available {
        "p2p-dev present; live STA+P2P concurrency test required before enabling auto-bypass of single-NIC guard".to_string()
    } else {
        "no Wi-Fi P2P virtual interface detected".to_string()
    };

    let wifi = WifiProbe {
        network_manager_active,
        wpa_supplicant_active,
        iwd_active,
        wpa_dbus_accessible,
        wifi_interface,
        driver,
        active_connection,
        active_connection_uuid,
        p2p_device,
        p2p_available,
        rfkill_blocked: wifi_blocked,
        hwaddr_redacted,
        concurrency_note,
    };

    let secret_service_available = cmd_stdout(
        "gdbus",
        &[
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.NameHasOwner",
            "org.freedesktop.secrets",
        ],
    )
    .is_some_and(|s| s.contains("true"));

    let summary = if bluetooth.bluez_active
        && bluetooth.powered
        && bluetooth.advertising_supported
        && bluetooth.gatt_server_supported
        && wifi.p2p_available
    {
        "BLE central/peripheral + GATT/Advertising + NetworkManager Wi-Fi P2P interfaces are available; full phone WSS/TLS transfer remains pending audited TLS transport and live device verification".to_string()
    } else {
        "One or more Bluetooth or Wi-Fi P2P prerequisites are unavailable or blocked".to_string()
    };

    NearbyHardwareProbe {
        bluetooth,
        wifi,
        secret_service_available,
        summary,
    }
}

fn cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let slice = &out.stdout[..out.stdout.len().min(256 * 1024)];
    let s = String::from_utf8_lossy(slice).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn parse_rfkill_blocked(output: &str, keyword: &str) -> bool {
    let mut in_section = false;
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if !line.starts_with('\t') && !line.starts_with(' ') {
            in_section = lower.contains(keyword);
        } else if in_section && lower.contains("blocked: yes") {
            return true;
        }
    }
    false
}

fn extract_quoted_field(haystack: &str, prefix: &str) -> Option<String> {
    let rest = haystack.split_once(prefix)?.1;
    let end = rest.find('\'')?;
    Some(rest[..end].to_string())
}

fn extract_byte_field(haystack: &str, prefix: &str) -> Option<u8> {
    let rest = haystack.split_once(prefix)?.1;
    let end = rest.find('>')?;
    u8::from_str_radix(rest[..end].trim(), 16).ok()
}

fn find_nm_field(output: &str, key: &str) -> Option<String> {
    output
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|v| v.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfkill_and_bluez_fields() {
        let rf = "0: hci0: Bluetooth\n\tSoft blocked: no\n\tHard blocked: no\n1: phy0: Wireless LAN\n\tSoft blocked: yes\n";
        assert!(!parse_rfkill_blocked(rf, "bluetooth"));
        assert!(parse_rfkill_blocked(rf, "wireless lan"));
        assert_eq!(
            extract_byte_field(
                "({'SupportedInstances': <byte 0x0c>},)",
                "'SupportedInstances': <byte 0x"
            ),
            Some(12)
        );
    }
}
