//! Read-only touchpad hardware discovery, pure-Rust scroll/gesture kinematics, and
//! reversible GNOME Wayland `org.gnome.desktop.peripherals.touchpad` settings adapter.
//!
//! Security and privacy guarantees:
//! - Never opens `/dev/input/event*` or reads raw evdev/keyboard events.
//! - Scans only bounded metadata files under `/sys/class/input/event*/device/`.
//! - Requires zero root privileges and zero external crates beyond the workspace defaults.
//! - Validates all patch fields before invoking `gsettings set`, and rolls back prior
//!   writes in reverse order if any subsequent write fails.

use crate::PlatformError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::Command;

/// GNOME GSettings schema for touchpad configuration.
pub const GNOME_TOUCHPAD_SCHEMA: &str = "org.gnome.desktop.peripherals.touchpad";

/// Maximum number of touchpad devices returned by [`probe_touchpad_devices`].
pub const MAX_TOUCHPAD_DEVICES: usize = 32;

const SYSFS_INPUT_DIR: &str = "/sys/class/input";
const MAX_SYSFS_BYTES: u64 = 256;
const INERTIA_STOP_EPSILON: f64 = 0.5;

const TOUCHPAD_NAME_KEYWORDS: &[&str] = &[
    "touchpad",
    "trackpad",
    "synaptics",
    "elan",
    "syna",
    "alps",
    "bltp",
    "msft",
];

/// Read-only hardware metadata discovered from `/sys/class/input/event*/device/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchpadDeviceInfo {
    /// Sysfs event node identifier (e.g. `event7`); `/dev/input/*` is never opened.
    pub event_node: String,
    /// Kernel-reported device name from `device/name`.
    pub name: String,
    /// Optional bus type string from `device/id/bustype`.
    pub bustype: Option<String>,
    /// Optional vendor ID string from `device/id/vendor`.
    pub vendor: Option<String>,
    /// Optional product ID string from `device/id/product`.
    pub product: Option<String>,
    /// Optional physical path string from `device/phys`.
    pub phys: Option<String>,
}

/// Pure-Rust scroll inertia kinematics configuration.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScrollInertiaConfig {
    /// Whether synthetic scroll inertia decay is enabled (default `false`).
    pub enabled: bool,
    /// Scroll sensitivity multiplier (`0.25..=3.0`, default `1.0`).
    pub sensitivity: f64,
    /// Velocity retention factor per 10 ms tick (`0.50..=0.99`, default `0.92`).
    pub decay_per_10ms: f64,
    /// Dominant-to-minor axis ratio threshold for axis locking (`1.0..=10.0`, default `1.5`).
    pub direction_lock_ratio: f64,
    /// Maximum clamped velocity magnitude (`100.0..=20000.0`, default `4000.0`).
    pub max_velocity: f64,
}

impl Default for ScrollInertiaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sensitivity: 1.0,
            decay_per_10ms: 0.92,
            direction_lock_ratio: 1.5,
            max_velocity: 4_000.0,
        }
    }
}

impl ScrollInertiaConfig {
    /// Validates finite bounds for all inertia parameters.
    pub fn validate(&self) -> Result<(), PlatformError> {
        if !self.sensitivity.is_finite() || !(0.25..=3.0).contains(&self.sensitivity) {
            return Err(PlatformError::Backend(
                "scroll inertia sensitivity must be finite and within 0.25..=3.0".into(),
            ));
        }
        if !self.decay_per_10ms.is_finite() || !(0.50..=0.99).contains(&self.decay_per_10ms) {
            return Err(PlatformError::Backend(
                "scroll inertia decay_per_10ms must be finite and within 0.50..=0.99".into(),
            ));
        }
        if !self.direction_lock_ratio.is_finite()
            || !(1.0..=10.0).contains(&self.direction_lock_ratio)
        {
            return Err(PlatformError::Backend(
                "scroll inertia direction_lock_ratio must be finite and within 1.0..=10.0".into(),
            ));
        }
        if !self.max_velocity.is_finite() || !(100.0..=20_000.0).contains(&self.max_velocity) {
            return Err(PlatformError::Backend(
                "scroll inertia max_velocity must be finite and within 100.0..=20000.0".into(),
            ));
        }
        Ok(())
    }

    /// Advances inertia velocity `(vx, vy)` by `dt_ms` milliseconds.
    ///
    /// Immediately returns `(0.0, 0.0)` when `new_touch_active` is `true`, when inertia is
    /// disabled, when inputs are non-finite or `dt_ms < 0.0`, or once the speed drops below
    /// the stop cutoff.
    pub fn step_decay(&self, vx: f64, vy: f64, dt_ms: f64, new_touch_active: bool) -> (f64, f64) {
        if !self.enabled
            || new_touch_active
            || !vx.is_finite()
            || !vy.is_finite()
            || !dt_ms.is_finite()
            || dt_ms < 0.0
            || !self.decay_per_10ms.is_finite()
            || !self.max_velocity.is_finite()
            || self.max_velocity <= 0.0
        {
            return (0.0, 0.0);
        }

        let speed = vx.hypot(vy);
        if speed < INERTIA_STOP_EPSILON {
            return (0.0, 0.0);
        }

        let (cx, cy) = if speed > self.max_velocity {
            let scale = self.max_velocity / speed;
            (vx * scale, vy * scale)
        } else {
            (vx, vy)
        };

        let factor = self.decay_per_10ms.clamp(0.0, 0.9999).powf(dt_ms / 10.0);
        let nx = cx * factor;
        let ny = cy * factor;
        if !nx.is_finite() || !ny.is_finite() || nx.hypot(ny) < INERTIA_STOP_EPSILON {
            (0.0, 0.0)
        } else {
            (nx, ny)
        }
    }

    /// Suppresses the minor scroll axis when the dominant axis exceeds it by `direction_lock_ratio`.
    pub fn lock_axis(&self, vx: f64, vy: f64) -> (f64, f64) {
        if !vx.is_finite()
            || !vy.is_finite()
            || !self.direction_lock_ratio.is_finite()
            || self.direction_lock_ratio < 1.0
        {
            return (0.0, 0.0);
        }
        let ax = vx.abs();
        let ay = vy.abs();
        if ax > 0.0 && ax >= ay * self.direction_lock_ratio {
            (vx, 0.0)
        } else if ay > 0.0 && ay >= ax * self.direction_lock_ratio {
            (0.0, vy)
        } else {
            (vx, vy)
        }
    }
}

/// Pure-Rust gesture swipe sensitivity and edge-palm rejection parameters.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GestureSensitivityConfig {
    /// Minimum primary-axis travel in pixels to trigger a swipe (`10.0..=400.0`).
    pub swipe_threshold_px: f64,
    /// Minimum dominant-to-minor ratio required to reject ambiguous diagonals (`1.0..=5.0`).
    pub min_confidence_ratio: f64,
    /// Distance from the nearest edge (percent `0.0..=40.0`) treated as palm-rejection margin.
    pub palm_edge_margin_pct: f64,
    /// Post-trigger cooldown in milliseconds (`0..=5000`).
    pub cooldown_ms: u32,
}

impl Default for GestureSensitivityConfig {
    fn default() -> Self {
        Self {
            swipe_threshold_px: 48.0,
            min_confidence_ratio: 1.35,
            palm_edge_margin_pct: 8.0,
            cooldown_ms: 250,
        }
    }
}

impl GestureSensitivityConfig {
    /// Validates finite bounds for all gesture sensitivity parameters.
    pub fn validate(&self) -> Result<(), PlatformError> {
        if !self.swipe_threshold_px.is_finite()
            || !(10.0..=400.0).contains(&self.swipe_threshold_px)
        {
            return Err(PlatformError::Backend(
                "gesture swipe_threshold_px must be finite and within 10.0..=400.0".into(),
            ));
        }
        if !self.min_confidence_ratio.is_finite()
            || !(1.0..=5.0).contains(&self.min_confidence_ratio)
        {
            return Err(PlatformError::Backend(
                "gesture min_confidence_ratio must be finite and within 1.0..=5.0".into(),
            ));
        }
        if !self.palm_edge_margin_pct.is_finite()
            || !(0.0..=40.0).contains(&self.palm_edge_margin_pct)
        {
            return Err(PlatformError::Backend(
                "gesture palm_edge_margin_pct must be finite and within 0.0..=40.0".into(),
            ));
        }
        if self.cooldown_ms > 5_000 {
            return Err(PlatformError::Backend(
                "gesture cooldown_ms must be within 0..=5000".into(),
            ));
        }
        Ok(())
    }

    /// Evaluates whether displacement `(dx, dy)` originating at distance `edge_pct` percent
    /// from the nearest touchpad edge triggers a swipe gesture.
    pub fn is_swipe_triggered(&self, dx: f64, dy: f64, edge_pct: f64) -> bool {
        if !dx.is_finite()
            || !dy.is_finite()
            || !edge_pct.is_finite()
            || !self.swipe_threshold_px.is_finite()
            || !self.min_confidence_ratio.is_finite()
            || !self.palm_edge_margin_pct.is_finite()
        {
            return false;
        }
        if edge_pct < 0.0 || edge_pct < self.palm_edge_margin_pct {
            return false;
        }
        let ax = dx.abs();
        let ay = dy.abs();
        let (primary, secondary) = if ax >= ay { (ax, ay) } else { (ay, ax) };
        if primary < self.swipe_threshold_px {
            return false;
        }
        secondary == 0.0 || (primary / secondary) >= self.min_confidence_ratio
    }
}

/// Snapshot of GNOME `org.gnome.desktop.peripherals.touchpad` settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GnomeTouchpadSettings {
    /// Natural (reverse) scrolling direction.
    pub natural_scroll: bool,
    /// Single-finger tap to click.
    pub tap_to_click: bool,
    /// Double-tap and drag gesture.
    pub tap_and_drag: bool,
    /// Suppress touchpad events while typing.
    pub disable_while_typing: bool,
    /// Two-finger scrolling enablement.
    pub two_finger_scrolling_enabled: bool,
    /// Edge scrolling enablement.
    pub edge_scrolling_enabled: bool,
    /// Middle-click emulation.
    pub middle_click_emulation: bool,
    /// Pointer speed (`-1.0..=1.0`).
    pub speed: f64,
    /// Pointer acceleration profile (`default`, `flat`, or `adaptive`).
    pub accel_profile: String,
    /// Click method (`default`, `fingers`, or `areas`).
    pub click_method: String,
    /// Device send-events policy (`enabled`, `disabled`, or `disabled-on-external-mouse`).
    pub send_events: String,
}

/// Partial update patch for [`GnomeTouchpadSettings`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TouchpadSettingsPatch {
    /// Optional `natural-scroll` update.
    #[serde(default)]
    pub natural_scroll: Option<bool>,
    /// Optional `tap-to-click` update.
    #[serde(default)]
    pub tap_to_click: Option<bool>,
    /// Optional `tap-and-drag` update.
    #[serde(default)]
    pub tap_and_drag: Option<bool>,
    /// Optional `disable-while-typing` update.
    #[serde(default)]
    pub disable_while_typing: Option<bool>,
    /// Optional `two-finger-scrolling-enabled` update.
    #[serde(default)]
    pub two_finger_scrolling_enabled: Option<bool>,
    /// Optional `edge-scrolling-enabled` update.
    #[serde(default)]
    pub edge_scrolling_enabled: Option<bool>,
    /// Optional `middle-click-emulation` update.
    #[serde(default)]
    pub middle_click_emulation: Option<bool>,
    /// Optional `speed` update (`-1.0..=1.0`).
    #[serde(default)]
    pub speed: Option<f64>,
    /// Optional `accel-profile` update (`default`, `flat`, or `adaptive`).
    #[serde(default)]
    pub accel_profile: Option<String>,
    /// Optional `click-method` update (`default`, `fingers`, or `areas`).
    #[serde(default)]
    pub click_method: Option<String>,
    /// Optional `send-events` update (`enabled`, `disabled`, or `disabled-on-external-mouse`).
    #[serde(default)]
    pub send_events: Option<String>,
}

impl TouchpadSettingsPatch {
    /// Returns `true` if no fields are set in this patch.
    pub fn is_empty(&self) -> bool {
        self.natural_scroll.is_none()
            && self.tap_to_click.is_none()
            && self.tap_and_drag.is_none()
            && self.disable_while_typing.is_none()
            && self.two_finger_scrolling_enabled.is_none()
            && self.edge_scrolling_enabled.is_none()
            && self.middle_click_emulation.is_none()
            && self.speed.is_none()
            && self.accel_profile.is_none()
            && self.click_method.is_none()
            && self.send_events.is_none()
    }

    /// Validates all specified patch fields before any setting is written.
    pub fn validate(&self) -> Result<(), PlatformError> {
        if let Some(speed) = self.speed {
            validate_gnome_touchpad_speed(speed)?;
        }
        if let Some(ref profile) = self.accel_profile {
            validate_accel_profile(profile)?;
        }
        if let Some(ref method) = self.click_method {
            validate_click_method(method)?;
        }
        if let Some(ref send_events) = self.send_events {
            validate_send_events(send_events)?;
        }
        Ok(())
    }
}

/// Combined read-only probe report for touchpad hardware and GNOME schema availability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TouchpadProbeReport {
    /// Touchpad devices discovered from `/sys/class/input/event*` metadata (max 32).
    pub devices: Vec<TouchpadDeviceInfo>,
    /// Current GNOME touchpad settings when readable.
    pub gnome_settings: Option<GnomeTouchpadSettings>,
    /// Whether the `org.gnome.desktop.peripherals.touchpad` GSettings schema is available.
    pub gnome_schema_available: bool,
    /// Diagnostic notes collected during probing.
    pub notes: Vec<String>,
}

/// Returns `true` if a kernel input device name matches known touchpad identifiers.
pub fn is_touchpad_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    TOUCHPAD_NAME_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

/// Discovers touchpad devices by scanning `/sys/class/input/event*` metadata ONLY.
///
/// Never opens `/dev/input/event*`. Returns at most [`MAX_TOUCHPAD_DEVICES`] entries.
pub fn probe_touchpad_devices() -> Vec<TouchpadDeviceInfo> {
    probe_touchpad_devices_in(Path::new(SYSFS_INPUT_DIR))
}

fn probe_touchpad_devices_in(sysfs_dir: &Path) -> Vec<TouchpadDeviceInfo> {
    let Ok(entries) = fs::read_dir(sysfs_dir) else {
        return Vec::new();
    };

    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let node = entry.file_name().to_string_lossy().to_string();
        let Some(suffix) = node.strip_prefix("event") else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let dev_dir = entry.path().join("device");
        let Some(name) = read_sysfs_trimmed(&dev_dir.join("name")) else {
            continue;
        };
        if !is_touchpad_name(&name) {
            continue;
        }
        devices.push(TouchpadDeviceInfo {
            event_node: node,
            name,
            bustype: read_sysfs_trimmed(&dev_dir.join("id/bustype")),
            vendor: read_sysfs_trimmed(&dev_dir.join("id/vendor")),
            product: read_sysfs_trimmed(&dev_dir.join("id/product")),
            phys: read_sysfs_trimmed(&dev_dir.join("phys")),
        });
    }

    devices.sort_by(|a, b| {
        let na = a
            .event_node
            .strip_prefix("event")
            .and_then(|s| s.parse::<u32>().ok());
        let nb = b
            .event_node
            .strip_prefix("event")
            .and_then(|s| s.parse::<u32>().ok());
        na.cmp(&nb).then_with(|| a.event_node.cmp(&b.event_node))
    });
    devices.truncate(MAX_TOUCHPAD_DEVICES);
    devices
}

fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut raw = String::new();
    file.take(MAX_SYSFS_BYTES).read_to_string(&mut raw).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn validate_gnome_touchpad_speed(speed: f64) -> Result<(), PlatformError> {
    if !speed.is_finite() || !(-1.0..=1.0).contains(&speed) {
        return Err(PlatformError::Backend(
            "touchpad speed must be finite and within -1.0..=1.0".into(),
        ));
    }
    Ok(())
}

fn validate_accel_profile(profile: &str) -> Result<(), PlatformError> {
    if matches!(profile, "default" | "flat" | "adaptive") {
        Ok(())
    } else {
        Err(PlatformError::Backend(format!(
            "invalid accel_profile '{profile}'; expected default|flat|adaptive"
        )))
    }
}

fn validate_click_method(method: &str) -> Result<(), PlatformError> {
    if matches!(method, "default" | "fingers" | "areas") {
        Ok(())
    } else {
        Err(PlatformError::Backend(format!(
            "invalid click_method '{method}'; expected default|fingers|areas"
        )))
    }
}

fn validate_send_events(mode: &str) -> Result<(), PlatformError> {
    if matches!(mode, "enabled" | "disabled" | "disabled-on-external-mouse") {
        Ok(())
    } else {
        Err(PlatformError::Backend(format!(
            "invalid send_events '{mode}'; expected enabled|disabled|disabled-on-external-mouse"
        )))
    }
}

fn parse_gsettings_bool(raw: &str) -> Result<bool, PlatformError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(PlatformError::Backend(format!(
            "unexpected gsettings bool value: '{other}'"
        ))),
    }
}

fn parse_gsettings_f64(raw: &str) -> Result<f64, PlatformError> {
    let value = raw.trim().parse::<f64>().map_err(|_| {
        PlatformError::Backend(format!(
            "unexpected gsettings double value: '{}'",
            raw.trim()
        ))
    })?;
    if !value.is_finite() {
        return Err(PlatformError::Backend(
            "gsettings double value is not finite".into(),
        ));
    }
    Ok(value)
}

fn parse_gsettings_string(raw: &str) -> Result<String, PlatformError> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Ok(inner.to_string());
    }
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Ok(inner.to_string());
    }
    if trimmed.is_empty() {
        return Err(PlatformError::Backend(
            "empty gsettings string value".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn gsettings_get(key: &str) -> Result<String, PlatformError> {
    let output = Command::new("gsettings")
        .args(["get", GNOME_TOUCHPAD_SCHEMA, key])
        .output()
        .map_err(|err| PlatformError::Unavailable(format!("gsettings unavailable: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.contains("No such schema") {
            return Err(PlatformError::Unavailable(format!(
                "schema {GNOME_TOUCHPAD_SCHEMA} unavailable: {stderr}"
            )));
        }
        return Err(PlatformError::Backend(format!(
            "gsettings get {key} failed: {stderr}"
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn gsettings_set(key: &str, value: &str) -> Result<(), PlatformError> {
    let output = Command::new("gsettings")
        .args(["set", GNOME_TOUCHPAD_SCHEMA, key, value])
        .output()
        .map_err(|err| PlatformError::Unavailable(format!("gsettings unavailable: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(PlatformError::Backend(format!(
            "gsettings set {key} failed: {stderr}"
        )));
    }
    Ok(())
}

fn format_gsettings_bool(value: bool) -> String {
    if value {
        "true".to_string()
    } else {
        "false".to_string()
    }
}

fn format_gsettings_speed(value: f64) -> String {
    format!("{value:.4}")
}

/// Reads current GNOME `org.gnome.desktop.peripherals.touchpad` settings via `gsettings`.
pub fn read_gnome_touchpad_settings() -> Result<GnomeTouchpadSettings, PlatformError> {
    let natural_scroll = parse_gsettings_bool(&gsettings_get("natural-scroll")?)?;
    let tap_to_click = parse_gsettings_bool(&gsettings_get("tap-to-click")?)?;
    let tap_and_drag = parse_gsettings_bool(&gsettings_get("tap-and-drag")?)?;
    let disable_while_typing = parse_gsettings_bool(&gsettings_get("disable-while-typing")?)?;
    let two_finger_scrolling_enabled =
        parse_gsettings_bool(&gsettings_get("two-finger-scrolling-enabled")?)?;
    let edge_scrolling_enabled = parse_gsettings_bool(&gsettings_get("edge-scrolling-enabled")?)?;
    let middle_click_emulation = parse_gsettings_bool(&gsettings_get("middle-click-emulation")?)?;
    let speed = parse_gsettings_f64(&gsettings_get("speed")?)?;
    let accel_profile = parse_gsettings_string(&gsettings_get("accel-profile")?)?;
    let click_method = parse_gsettings_string(&gsettings_get("click-method")?)?;
    let send_events = parse_gsettings_string(&gsettings_get("send-events")?)?;

    Ok(GnomeTouchpadSettings {
        natural_scroll,
        tap_to_click,
        tap_and_drag,
        disable_while_typing,
        two_finger_scrolling_enabled,
        edge_scrolling_enabled,
        middle_click_emulation,
        speed,
        accel_profile,
        click_method,
        send_events,
    })
}

/// Validates and applies `patch` to `org.gnome.desktop.peripherals.touchpad`.
///
/// All fields are validated before writing any key. If a later `gsettings set` fails,
/// previously modified keys are rolled back in reverse order.
pub fn apply_gnome_touchpad_patch(
    patch: &TouchpadSettingsPatch,
) -> Result<GnomeTouchpadSettings, PlatformError> {
    patch.validate()?;
    let current = read_gnome_touchpad_settings()?;
    if patch.is_empty() {
        return Ok(current);
    }

    let mut ops: Vec<(&'static str, String, String)> = Vec::new();
    if let Some(v) = patch.natural_scroll {
        ops.push((
            "natural-scroll",
            format_gsettings_bool(v),
            format_gsettings_bool(current.natural_scroll),
        ));
    }
    if let Some(v) = patch.tap_to_click {
        ops.push((
            "tap-to-click",
            format_gsettings_bool(v),
            format_gsettings_bool(current.tap_to_click),
        ));
    }
    if let Some(v) = patch.tap_and_drag {
        ops.push((
            "tap-and-drag",
            format_gsettings_bool(v),
            format_gsettings_bool(current.tap_and_drag),
        ));
    }
    if let Some(v) = patch.disable_while_typing {
        ops.push((
            "disable-while-typing",
            format_gsettings_bool(v),
            format_gsettings_bool(current.disable_while_typing),
        ));
    }
    if let Some(v) = patch.two_finger_scrolling_enabled {
        ops.push((
            "two-finger-scrolling-enabled",
            format_gsettings_bool(v),
            format_gsettings_bool(current.two_finger_scrolling_enabled),
        ));
    }
    if let Some(v) = patch.edge_scrolling_enabled {
        ops.push((
            "edge-scrolling-enabled",
            format_gsettings_bool(v),
            format_gsettings_bool(current.edge_scrolling_enabled),
        ));
    }
    if let Some(v) = patch.middle_click_emulation {
        ops.push((
            "middle-click-emulation",
            format_gsettings_bool(v),
            format_gsettings_bool(current.middle_click_emulation),
        ));
    }
    if let Some(v) = patch.speed {
        ops.push((
            "speed",
            format_gsettings_speed(v),
            format_gsettings_speed(current.speed),
        ));
    }
    if let Some(ref v) = patch.accel_profile {
        ops.push(("accel-profile", v.clone(), current.accel_profile.clone()));
    }
    if let Some(ref v) = patch.click_method {
        ops.push(("click-method", v.clone(), current.click_method.clone()));
    }
    if let Some(ref v) = patch.send_events {
        ops.push(("send-events", v.clone(), current.send_events.clone()));
    }

    let mut applied: Vec<(&'static str, String)> = Vec::with_capacity(ops.len());
    for (key, next_val, prev_val) in ops {
        if let Err(err) = gsettings_set(key, &next_val) {
            let mut rollback_errors = Vec::new();
            for (applied_key, restore_val) in applied.into_iter().rev() {
                if let Err(rb_err) = gsettings_set(applied_key, &restore_val) {
                    rollback_errors.push(format!("{applied_key}: {rb_err}"));
                }
            }
            if rollback_errors.is_empty() {
                return Err(PlatformError::Backend(format!(
                    "{err} (previous keys rolled back)"
                )));
            }
            return Err(PlatformError::Backend(format!(
                "{err} (rollback errors: {})",
                rollback_errors.join("; ")
            )));
        }
        applied.push((key, prev_val));
    }

    read_gnome_touchpad_settings()
}

fn gnome_touchpad_schema_available() -> bool {
    Command::new("gsettings")
        .args(["list-keys", GNOME_TOUCHPAD_SCHEMA])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Runs a read-only probe across sysfs touchpad metadata and GNOME GSettings.
pub fn probe_touchpad_report() -> TouchpadProbeReport {
    let devices = probe_touchpad_devices();
    let mut notes = Vec::new();
    if devices.is_empty() {
        notes.push(
            "no matching touchpad metadata found under /sys/class/input/event*/device".into(),
        );
    }

    let gnome_schema_available = gnome_touchpad_schema_available();
    let gnome_settings = if gnome_schema_available {
        match read_gnome_touchpad_settings() {
            Ok(settings) => Some(settings),
            Err(err) => {
                notes.push(format!("failed to read GNOME touchpad settings: {err}"));
                None
            }
        }
    } else {
        notes.push(format!(
            "gsettings schema {GNOME_TOUCHPAD_SCHEMA} is unavailable"
        ));
        None
    };

    TouchpadProbeReport {
        devices,
        gnome_settings,
        gnome_schema_available,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_touchpad_names_case_insensitively() {
        for name in [
            "ELAN0676:00 04F3:3195 Touchpad",
            "Apple Magic Trackpad",
            "Synaptics TM3276-022",
            "SYNA30A2:00 06CB:CE17",
            "AlpsPS/2 ALPS GlidePoint",
            "BLTP7853:00",
            "MSFT0001:00 06CB:CE2D",
        ] {
            assert!(is_touchpad_name(name), "expected match for {name}");
        }
        assert!(!is_touchpad_name("AT Translated Set 2 keyboard"));
        assert!(!is_touchpad_name("Logitech USB Receiver Mouse"));
    }

    #[test]
    fn inertia_decay_clamps_decays_and_cuts_off() {
        let cfg = ScrollInertiaConfig {
            enabled: true,
            sensitivity: 1.0,
            decay_per_10ms: 0.5,
            direction_lock_ratio: 1.5,
            max_velocity: 100.0,
        };
        assert!(cfg.validate().is_ok());

        let (vx, vy) = cfg.step_decay(200.0, 0.0, 10.0, false);
        assert!((vx - 50.0).abs() < 1e-6);
        assert_eq!(vy, 0.0);

        // Decays below cutoff -> snaps cleanly to zero.
        assert_eq!(cfg.step_decay(0.8, 0.0, 20.0, false), (0.0, 0.0));
        assert_eq!(cfg.step_decay(0.2, 0.2, 0.0, false), (0.0, 0.0));

        // Disabled returns zero immediately.
        let disabled = ScrollInertiaConfig {
            enabled: false,
            ..cfg
        };
        assert_eq!(disabled.step_decay(100.0, 0.0, 10.0, false), (0.0, 0.0));

        // Non-finite or negative dt returns zero safely.
        assert_eq!(cfg.step_decay(f64::NAN, 0.0, 10.0, false), (0.0, 0.0));
        assert_eq!(cfg.step_decay(10.0, 0.0, -5.0, false), (0.0, 0.0));
        assert_eq!(cfg.step_decay(10.0, f64::INFINITY, 10.0, false), (0.0, 0.0));
    }

    #[test]
    fn inertia_cancels_immediately_on_new_touch() {
        let cfg = ScrollInertiaConfig {
            enabled: true,
            ..ScrollInertiaConfig::default()
        };
        assert_eq!(cfg.step_decay(500.0, -300.0, 1.0, true), (0.0, 0.0));
    }

    #[test]
    fn direction_lock_suppresses_minor_axis_only_when_dominant() {
        let cfg = ScrollInertiaConfig {
            direction_lock_ratio: 1.5,
            ..ScrollInertiaConfig::default()
        };
        assert_eq!(cfg.lock_axis(30.0, 10.0), (30.0, 0.0));
        assert_eq!(cfg.lock_axis(-10.0, 30.0), (0.0, 30.0));
        assert_eq!(cfg.lock_axis(20.0, 20.0), (20.0, 20.0));
        assert_eq!(cfg.lock_axis(f64::NAN, 10.0), (0.0, 0.0));
    }

    #[test]
    fn gesture_swipe_threshold_confidence_and_palm_rejection() {
        let cfg = GestureSensitivityConfig::default();
        assert!(cfg.validate().is_ok());

        // Clear horizontal swipe away from edge triggers.
        assert!(cfg.is_swipe_triggered(60.0, 10.0, 20.0));
        assert!(cfg.is_swipe_triggered(0.0, -55.0, 15.0));

        // Too short does not trigger.
        assert!(!cfg.is_swipe_triggered(30.0, 0.0, 20.0));

        // Ambiguous diagonal fails confidence ratio.
        assert!(!cfg.is_swipe_triggered(50.0, 45.0, 20.0));

        // Palm inside edge margin is rejected even for long swipe.
        assert!(!cfg.is_swipe_triggered(100.0, 0.0, 4.0));
        assert!(!cfg.is_swipe_triggered(100.0, 0.0, -1.0));
        assert!(!cfg.is_swipe_triggered(f64::NAN, 0.0, 20.0));
    }

    #[test]
    fn validates_kinematics_and_patch_configs() {
        assert!(ScrollInertiaConfig::default().validate().is_ok());
        assert!(ScrollInertiaConfig {
            sensitivity: 0.1,
            ..ScrollInertiaConfig::default()
        }
        .validate()
        .is_err());
        assert!(ScrollInertiaConfig {
            decay_per_10ms: 1.0,
            ..ScrollInertiaConfig::default()
        }
        .validate()
        .is_err());
        assert!(ScrollInertiaConfig {
            direction_lock_ratio: f64::NAN,
            ..ScrollInertiaConfig::default()
        }
        .validate()
        .is_err());
        assert!(ScrollInertiaConfig {
            max_velocity: 50.0,
            ..ScrollInertiaConfig::default()
        }
        .validate()
        .is_err());

        assert!(GestureSensitivityConfig::default().validate().is_ok());
        assert!(GestureSensitivityConfig {
            swipe_threshold_px: 5.0,
            ..GestureSensitivityConfig::default()
        }
        .validate()
        .is_err());
        assert!(GestureSensitivityConfig {
            min_confidence_ratio: 0.5,
            ..GestureSensitivityConfig::default()
        }
        .validate()
        .is_err());
        assert!(GestureSensitivityConfig {
            palm_edge_margin_pct: 50.0,
            ..GestureSensitivityConfig::default()
        }
        .validate()
        .is_err());
        assert!(GestureSensitivityConfig {
            cooldown_ms: 6_000,
            ..GestureSensitivityConfig::default()
        }
        .validate()
        .is_err());

        let valid_patch = TouchpadSettingsPatch {
            natural_scroll: Some(true),
            speed: Some(-0.25),
            accel_profile: Some("adaptive".into()),
            click_method: Some("fingers".into()),
            send_events: Some("disabled-on-external-mouse".into()),
            ..TouchpadSettingsPatch::default()
        };
        assert!(!valid_patch.is_empty());
        assert!(valid_patch.validate().is_ok());
        assert!(TouchpadSettingsPatch::default().is_empty());

        assert!(TouchpadSettingsPatch {
            speed: Some(1.5),
            ..TouchpadSettingsPatch::default()
        }
        .validate()
        .is_err());
        assert!(TouchpadSettingsPatch {
            speed: Some(f64::NAN),
            ..TouchpadSettingsPatch::default()
        }
        .validate()
        .is_err());
        assert!(TouchpadSettingsPatch {
            accel_profile: Some("turbo".into()),
            ..TouchpadSettingsPatch::default()
        }
        .validate()
        .is_err());
        assert!(TouchpadSettingsPatch {
            click_method: Some("unknown".into()),
            ..TouchpadSettingsPatch::default()
        }
        .validate()
        .is_err());
        assert!(TouchpadSettingsPatch {
            send_events: Some("always".into()),
            ..TouchpadSettingsPatch::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn parses_gsettings_values() {
        assert_eq!(parse_gsettings_bool("true\n").ok(), Some(true));
        assert_eq!(parse_gsettings_bool("false").ok(), Some(false));
        assert!(parse_gsettings_bool("maybe").is_err());

        assert_eq!(parse_gsettings_f64("0.25\n").ok(), Some(0.25));
        assert_eq!(parse_gsettings_f64("-0.5").ok(), Some(-0.5));
        assert!(parse_gsettings_f64("NaN").is_err());
        assert!(parse_gsettings_f64("inf").is_err());
        assert!(parse_gsettings_f64("abc").is_err());

        assert_eq!(
            parse_gsettings_string("'adaptive'\n").ok().as_deref(),
            Some("adaptive")
        );
        assert_eq!(
            parse_gsettings_string("\"fingers\"").ok().as_deref(),
            Some("fingers")
        );
        assert_eq!(
            parse_gsettings_string("enabled").ok().as_deref(),
            Some("enabled")
        );
        assert!(parse_gsettings_string("   ").is_err());
    }
}
