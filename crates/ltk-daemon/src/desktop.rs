//! Opt-in policy service for the GNOME desktop bridge.

use crate::desktop_nearby::NearbyDesktop;
use crate::tray::WATCHER_PATH;
use crate::tray_render;
use crate::tray_watcher::{claim_name, Watcher};
use clap::Subcommand;
use ltk_core::{read_file_bounded_nofollow, write_atomic_private, AppPaths, SingleInstanceLock};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore};
use zbus::{
    connection::Builder, fdo, message::Header, object_server::SignalEmitter, Connection, Proxy,
};

const NAME: &str = "org.linuxtoolkit.Desktop1";
const PATH: &str = "/org/linuxtoolkit/Desktop";
const MAX_CONFIG: u64 = 256 * 1024;
const MAX_ITEMS: usize = 256;
const MAX_RULES: usize = 32;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Starts the optional tray and GNOME input policy service in the foreground.
    Run {
        /// Enables only the explicitly configured gesture and input mappings.
        #[arg(long)]
        enable_input: bool,
        /// Renders SNI items via LinuxToolKit. Requires an unused watcher name.
        #[arg(long)]
        bounded_tray: bool,
    },
    /// Prints the current on-disk desktop configuration, including defaults.
    Config,
    /// Prints the tray module policy from the application configuration.
    TraySettings,
    /// Immediately releases the optional input mappings.
    StopInput,
    /// Installs and starts a per-user systemd service that runs `ltk-daemon desktop run` at login.
    InstallService,
    /// Stops and removes the per-user systemd service installed by `install-service`.
    UninstallService,
    /// Lists configured gesture, shortcut, and mouse-button input rules.
    Rules,
    /// Adds a validated input rule to desktop.json atomically.
    AddRule {
        /// Action: `tile_left`, `tile_right`, `previous_workspace`, `next_workspace`, `primary_click`, `middle_click`, `media_play_pause`.
        #[arg(long)]
        action: String,
        /// Optional GNOME application ID scope (e.g. `org.gnome.TextEditor.desktop`).
        #[arg(long)]
        application: Option<String>,
        /// Touchpad swipe finger count (`3` or `4`).
        #[arg(long)]
        swipe_fingers: Option<u8>,
        /// Touchpad swipe direction (`left`, `right`, `up`, `down`).
        #[arg(long)]
        swipe_direction: Option<String>,
        /// Shortcut accelerator (e.g. `<Super><Shift>F9`).
        #[arg(long)]
        shortcut: Option<String>,
        /// Extra mouse button (`8` or `9`).
        #[arg(long)]
        button: Option<u8>,
    },
    /// Removes an input rule by zero-based index.
    RemoveRule {
        /// Zero-based rule index from `desktop rules`.
        index: usize,
        /// Previously observed rule JSON, checked before removing it.
        #[arg(long)]
        expected: Option<String>,
    },
    /// Updates tray icon appearance bounds (`icon_size`, `spacing`, `columns`) atomically.
    SetTray {
        /// Icon size in pixels (`12..=32`).
        #[arg(long)]
        icon_size: Option<u32>,
        /// Horizontal spacing in pixels (`0..=24`).
        #[arg(long)]
        spacing: Option<u32>,
        /// Overflow grid columns (`1..=8`).
        #[arg(long)]
        columns: Option<u32>,
    },
    /// Moves an icon to the panel, overflow, or hidden region.
    ArrangeTray {
        /// Icon ID from the tray layout.
        #[arg(long)]
        id: String,
        /// Destination region (`panel`, `overflow`, or `hidden`).
        #[arg(long)]
        region: String,
        /// Optional icon ID to insert before.
        #[arg(long, default_value = "")]
        before: String,
    },
    /// Sets or resets a tray icon's gesture action.
    SetTrayAction {
        /// Icon ID from the tray layout.
        #[arg(long)]
        id: String,
        /// Gesture (`click`, `double_click`, `long_press`, `middle_click`, or `scroll`).
        #[arg(long)]
        gesture: String,
        /// An allowed tray action. Omit to restore the default behavior.
        #[arg(long, default_value = "")]
        action: String,
    },
}

const SERVICE_UNIT_NAME: &str = "ltk-desktop.service";
const SERVICE_UNIT_MARKER: &str = "# Managed by `ltk-daemon desktop install-service`";

fn service_unit_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .ok_or_else(|| "cannot resolve the user configuration directory".to_string())?;
    Ok(base.join("systemd").join("user").join(SERVICE_UNIT_NAME))
}

fn service_unit_content(exe: &Path) -> Result<String, String> {
    let exe = exe
        .to_str()
        .ok_or_else(|| "executable path is not valid UTF-8".to_string())?;
    if exe.is_empty()
        || exe
            .chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '\\')
    {
        return Err("executable path contains characters that are unsafe in a systemd unit".into());
    }
    Ok(format!(
        "{SERVICE_UNIT_MARKER}\n\
         [Unit]\n\
         Description=LinuxToolKit desktop bridge (tray, input mapping, nearby sharing)\n\
         PartOf=graphical-session.target\n\
         After=graphical-session.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exe} desktop run\n\
         Restart=on-failure\n\
         \n\
         [Install]\n\
         WantedBy=graphical-session.target\n"
    ))
}

fn systemctl_user(args: &[&str]) -> Result<String, String> {
    let output = std::process::Command::new("systemctl")
        .arg("--user")
        .args(args)
        .output()
        .map_err(|error| format!("cannot run systemctl --user: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "systemctl --user {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn install_desktop_service() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let unit_path = service_unit_path()?;
    let content = service_unit_content(&exe)?;
    if let Some(parent) = unit_path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    write_atomic_private(&unit_path, content.as_bytes()).map_err(|error| error.to_string())?;
    systemctl_user(&["daemon-reload"])?;
    systemctl_user(&["enable", "--now", SERVICE_UNIT_NAME])?;
    println!(
        "{}",
        serde_json::json!({
            "service": SERVICE_UNIT_NAME,
            "unit": unit_path,
            "exec": format!("{} desktop run", exe.display()),
            "enabled": true,
        })
    );
    Ok(())
}

fn uninstall_desktop_service() -> Result<(), String> {
    let unit_path = service_unit_path()?;
    let existed = unit_path.exists();
    if existed {
        let current = std::fs::read_to_string(&unit_path).unwrap_or_default();
        if !current.contains(SERVICE_UNIT_MARKER) {
            return Err(format!(
                "{} was not created by `ltk-daemon desktop install-service`; refusing to remove it",
                unit_path.display()
            ));
        }
    }
    let mut warnings = Vec::new();
    if let Err(err) = systemctl_user(&["disable", "--now", SERVICE_UNIT_NAME]) {
        if existed {
            warnings.push(err);
        }
    }
    if existed {
        std::fs::remove_file(&unit_path).map_err(|error| error.to_string())?;
    }
    if let Err(err) = systemctl_user(&["daemon-reload"]) {
        warnings.push(err);
    }
    println!(
        "{}",
        serde_json::json!({
            "service": SERVICE_UNIT_NAME,
            "unit": unit_path,
            "removed": existed,
            "warnings": warnings,
        })
    );
    Ok(())
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Region {
    #[default]
    Panel,
    Overflow,
    Hidden,
}

impl Region {
    fn parse(value: &str) -> fdo::Result<Self> {
        match value {
            "panel" => Ok(Self::Panel),
            "overflow" => Ok(Self::Overflow),
            "hidden" => Ok(Self::Hidden),
            _ => Err(invalid("unknown tray region")),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Item {
    id: String,
    #[serde(default)]
    region: Region,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    actions: Option<TrayActions>,
}

impl Item {
    fn new(id: String, region: Region) -> Self {
        Self {
            id,
            region,
            alias: None,
            icon: None,
            color: None,
            actions: None,
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrayActions {
    #[serde(default)]
    click: Option<TrayAction>,
    #[serde(default)]
    double_click: Option<TrayAction>,
    #[serde(default)]
    long_press: Option<TrayAction>,
    #[serde(default)]
    middle_click: Option<TrayAction>,
    #[serde(default)]
    scroll: Option<TrayAction>,
}

impl TrayActions {
    fn set(&mut self, gesture: &str, action: Option<TrayAction>) -> fdo::Result<()> {
        let slot = match gesture {
            "click" => &mut self.click,
            "double_click" => &mut self.double_click,
            "long_press" => &mut self.long_press,
            "middle_click" => &mut self.middle_click,
            "scroll" => &mut self.scroll,
            _ => return Err(invalid("unknown tray gesture")),
        };
        *slot = action;
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.click.is_none()
            && self.double_click.is_none()
            && self.long_press.is_none()
            && self.middle_click.is_none()
            && self.scroll.is_none()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrayAction {
    Activate,
    Menu,
    SecondaryActivate,
    ContextMenu,
    Ignore,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Left,
    Right,
    Up,
    Down,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Trigger {
    Swipe { fingers: u8, direction: Direction },
    Shortcut { accelerator: String },
    Button { button: u8 },
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    TileLeft,
    TileRight,
    PreviousWorkspace,
    NextWorkspace,
    PrimaryClick,
    MiddleClick,
    MediaPlayPause,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    trigger: Trigger,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    application: Option<String>,
    action: Action,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    schema_version: u32,
    #[serde(default = "default_size")]
    icon_size: u32,
    #[serde(default = "default_spacing")]
    spacing: u32,
    #[serde(default = "default_columns")]
    columns: u32,
    #[serde(default)]
    items: Vec<Item>,
    #[serde(default)]
    rules: Vec<Rule>,
}

fn default_size() -> u32 {
    16
}
fn default_spacing() -> u32 {
    6
}
fn default_columns() -> u32 {
    5
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schema_version: 1,
            icon_size: default_size(),
            spacing: default_spacing(),
            columns: default_columns(),
            items: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl Settings {
    fn remove_rule(&mut self, index: usize, expected: Option<&Rule>) -> fdo::Result<()> {
        let current = self
            .rules
            .get(index)
            .ok_or_else(|| invalid("rule index out of range"))?;
        if expected.is_some_and(|observed| observed != current) {
            return Err(invalid(
                "input rule changed; refresh the list before removing it",
            ));
        }
        self.rules.remove(index);
        Ok(())
    }

    fn set_tray_metric(&mut self, metric: &str, value: u32) -> fdo::Result<()> {
        let target = match metric {
            "icon_size" => &mut self.icon_size,
            "spacing" => &mut self.spacing,
            "columns" => &mut self.columns,
            _ => return Err(invalid("unknown tray appearance setting")),
        };
        *target = value;
        Ok(())
    }

    fn set_tray_action(&mut self, id: &str, gesture: &str, action: &str) -> fdo::Result<()> {
        if !valid_id(id) {
            return Err(invalid("invalid tray item"));
        }
        let action = if action.is_empty() {
            None
        } else {
            Some(
                serde_json::from_value(serde_json::Value::String(action.to_owned()))
                    .map_err(|_| invalid("unknown tray action"))?,
            )
        };
        let item = self.items.iter_mut().find(|item| item.id == id);
        let mut actions = item
            .as_ref()
            .and_then(|item| item.actions.clone())
            .unwrap_or_default();
        actions.set(gesture, action)?;
        let actions = (!actions.is_empty()).then_some(actions);
        if let Some(item) = item {
            item.actions = actions;
        } else if actions.is_some() {
            if self.items.len() >= MAX_ITEMS {
                return Err(invalid("tray configuration is full"));
            }
            let mut item = Item::new(id.to_owned(), Region::Panel);
            item.actions = actions;
            self.items.push(item);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1
            || !(12..=32).contains(&self.icon_size)
            || self.spacing > 24
            || !(1..=8).contains(&self.columns)
            || self.items.len() > MAX_ITEMS
            || self.rules.len() > MAX_RULES
        {
            return Err("invalid desktop configuration version or limits".into());
        }
        let mut item_ids = HashSet::new();
        for item in &self.items {
            if !valid_id(&item.id)
                || !item_ids.insert(&item.id)
                || item.alias.as_ref().is_some_and(|alias| {
                    alias.chars().count() > 80 || alias.chars().any(char::is_control)
                })
                || item
                    .icon
                    .as_ref()
                    .is_some_and(|icon| !valid_theme_icon(icon))
                || item.color.as_ref().is_some_and(|color| !valid_color(color))
            {
                return Err("invalid or duplicate tray item configuration".into());
            }
        }
        for rule in &self.rules {
            if rule.application.as_ref().is_some_and(|app| !valid_id(app))
                || !match &rule.trigger {
                    Trigger::Swipe { fingers, .. } => (3..=4).contains(fingers),
                    Trigger::Shortcut { accelerator } => valid_accelerator(accelerator),
                    Trigger::Button { button } => (8..=9).contains(button),
                }
            {
                return Err("invalid input rule".into());
            }
        }
        Ok(())
    }

    fn arrange(&mut self, id: &str, region: Region, before: &str) -> fdo::Result<()> {
        if !valid_id(id) || (!before.is_empty() && !valid_id(before)) || id == before {
            return Err(invalid("invalid tray item or destination"));
        }
        if self.items.len() == MAX_ITEMS && !self.items.iter().any(|item| item.id == id) {
            return Err(invalid("tray configuration is full"));
        }
        if !before.is_empty() && !self.items.iter().any(|item| item.id == before) {
            return Err(invalid("the destination tray item is no longer present"));
        }
        let mut item = if let Some(index) = self.items.iter().position(|item| item.id == id) {
            self.items.remove(index)
        } else {
            Item::new(id.to_owned(), Region::Panel)
        };
        item.region = region;
        let index = self
            .items
            .iter()
            .position(|item| item.id == before)
            .unwrap_or(self.items.len());
        self.items.insert(index, item);
        Ok(())
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 192 && !value.chars().any(char::is_control)
}

fn valid_theme_icon(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

fn valid_accelerator(value: &str) -> bool {
    if !valid_id(value) || !value.starts_with('<') {
        return false;
    }
    let mut key = value;
    let mut modified = false;
    while let Some(modifier) = key.strip_prefix('<') {
        let Some((modifier, rest)) = modifier.split_once('>') else {
            return false;
        };
        match modifier.to_ascii_lowercase().as_str() {
            "shift" => {}
            "super" | "control" | "ctrl" | "primary" | "alt" => modified = true,
            _ => return false,
        }
        key = rest;
    }
    modified
        && (key.len() == 1 && key.as_bytes()[0].is_ascii_alphanumeric()
            || matches!(
                key,
                "Left" | "Right" | "Up" | "Down" | "Home" | "End" | "space"
            )
            || key
                .strip_prefix('F')
                .and_then(|number| number.parse::<u8>().ok())
                .is_some_and(|number| (1..=24).contains(&number)))
}

fn valid_color(value: &str) -> bool {
    value
        .strip_prefix('#')
        .is_some_and(|hex| hex.len() == 6 && hex.bytes().all(|ch| ch.is_ascii_hexdigit()))
}

fn invalid(message: &str) -> fdo::Error {
    fdo::Error::InvalidArgs(message.to_string())
}

fn failed(error: impl std::fmt::Display) -> fdo::Error {
    fdo::Error::Failed(error.to_string())
}

fn load(path: &Path) -> Result<Settings, String> {
    let Some(contents) = read_file_bounded_nofollow(path, MAX_CONFIG).map_err(|e| e.to_string())?
    else {
        return Ok(Settings::default());
    };
    parse_and_validate_settings(&contents)
}

pub(crate) fn validate_settings_bytes(raw: &[u8]) -> Result<serde_json::Value, String> {
    let settings = parse_and_validate_settings(raw)?;
    serde_json::to_value(&settings).map_err(|e| e.to_string())
}

fn parse_and_validate_settings(contents: &[u8]) -> Result<Settings, String> {
    let settings: Settings = serde_json::from_slice(contents).map_err(|error| error.to_string())?;
    settings.validate()?;
    Ok(settings)
}

fn update_settings_file(
    config: &Path,
    lock: &Path,
    change: impl FnOnce(&mut Settings) -> fdo::Result<()>,
) -> fdo::Result<Settings> {
    let _lock = SingleInstanceLock::acquire(lock).map_err(failed)?;
    let mut settings = load(config).map_err(failed)?;
    change(&mut settings)?;
    settings.validate().map_err(failed)?;
    let data = serde_json::to_vec_pretty(&settings).map_err(failed)?;
    write_atomic_private(config, &data).map_err(failed)?;
    Ok(settings)
}

struct Desktop {
    config: PathBuf,
    config_lock: PathBuf,
    state: Mutex<State>,
    watcher: Option<Watcher>,
    tray_reads: Semaphore,
    nearby: Arc<NearbyDesktop>,
}

struct State {
    input_rules: Vec<Rule>,
    input_enabled: bool,
}

async fn require_shell(connection: &Connection, header: &Header<'_>) -> fdo::Result<()> {
    let sender = header.sender().ok_or_else(|| invalid("missing sender"))?;
    let dbus = fdo::DBusProxy::new(connection).await?;
    let owner = dbus
        .get_name_owner("org.gnome.Shell".try_into().map_err(failed)?)
        .await?;
    if sender != &owner {
        return Err(fdo::Error::AccessDenied(
            "only the active GNOME Shell may request this action".into(),
        ));
    }
    Ok(())
}

impl Desktop {
    async fn update_tray_settings(
        &self,
        signal: &SignalEmitter<'_>,
        change: impl FnOnce(&mut Settings) -> fdo::Result<()> + Send + 'static,
    ) -> fdo::Result<String> {
        // Serialize live layout notifications without replacing the input mappings
        // the Shell opted into when this service started.
        let _state = self.state.lock().await;
        let config = self.config.clone();
        let lock = self.config_lock.clone();
        let settings =
            tokio::task::spawn_blocking(move || update_settings_file(&config, &lock, change))
                .await
                .map_err(failed)??;
        let serialized = serde_json::to_string(&settings).map_err(failed)?;
        Self::layout_changed(signal, &serialized)
            .await
            .map_err(failed)?;
        Ok(serialized)
    }

    fn watcher(&self) -> fdo::Result<&Watcher> {
        self.watcher
            .as_ref()
            .ok_or_else(|| fdo::Error::NotSupported("bounded tray mode is disabled".into()))
    }

    async fn tray_read<T>(
        &self,
        operation: impl std::future::Future<Output = Result<T, String>>,
    ) -> fdo::Result<T> {
        let _permit = self
            .tray_reads
            .try_acquire()
            .map_err(|_| fdo::Error::LimitsExceeded("tray requests are busy".into()))?;
        tokio::time::timeout(Duration::from_millis(1100), operation)
            .await
            .map_err(|_| fdo::Error::Timeout("tray application did not respond".into()))?
            .map_err(failed)
    }
}

#[zbus::interface(name = "org.linuxtoolkit.Desktop1")]
impl Desktop {
    async fn settings(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<(String, bool)> {
        require_shell(connection, &header).await?;
        let state = self.state.lock().await;
        let config = self.config.clone();
        let mut settings = tokio::task::spawn_blocking(move || load(&config))
            .await
            .map_err(failed)?
            .map_err(failed)?;
        if state.input_enabled {
            settings.rules.clone_from(&state.input_rules);
        }
        Ok((
            serde_json::to_string(&settings).map_err(failed)?,
            state.input_enabled,
        ))
    }

    fn bounded_tray(&self) -> bool {
        self.watcher.is_some()
    }

    async fn tray_attach(
        &self,
        attached: bool,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        require_shell(connection, &header).await?;
        let owner = header.sender().ok_or_else(|| invalid("missing sender"))?;
        self.watcher()?
            .renderer(connection, owner.as_str(), attached)
            .await
            .map_err(failed)
    }

    async fn tray_entries(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<Vec<(String, String)>> {
        require_shell(connection, &header).await?;
        Ok(self.watcher()?.entries().await)
    }

    async fn tray_icon(
        &self,
        key: (&str, &str),
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<tray_render::Icon> {
        require_shell(connection, &header).await?;
        let item = self
            .watcher()?
            .item(key.0, key.1)
            .await
            .ok_or_else(|| invalid("tray item is no longer registered"))?;
        self.tray_read(tray_render::icon(connection, item)).await
    }

    async fn tray_menu(
        &self,
        key: (&str, &str),
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<String> {
        require_shell(connection, &header).await?;
        let item = self
            .watcher()?
            .item(key.0, key.1)
            .await
            .ok_or_else(|| invalid("tray item is no longer registered"))?;
        self.tray_read(tray_render::menu(connection, item)).await
    }

    async fn tray_action(
        &self,
        key: (&str, &str),
        action: &str,
        parameters: (i32, i32, i32),
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        require_shell(connection, &header).await?;
        let item = self
            .watcher()?
            .item(key.0, key.1)
            .await
            .ok_or_else(|| invalid("tray item is no longer registered"))?;
        let (x, y, detail) = parameters;
        self.tray_read(tray_render::action(
            connection,
            item,
            action,
            (x, y),
            detail,
        ))
        .await
    }

    async fn arrange(
        &self,
        placement: (&str, &str, &str),
        live: Vec<String>,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
    ) -> fdo::Result<String> {
        require_shell(connection, &header).await?;
        let (id, region, before) = placement;
        if live.len() > MAX_ITEMS || live.iter().any(|id| !valid_id(id)) {
            return Err(invalid("invalid live tray items"));
        }
        let (id, region, before) = (id.to_owned(), Region::parse(region)?, before.to_owned());
        self.update_tray_settings(&signal, move |settings| {
            for id in live {
                if !settings.items.iter().any(|item| item.id == id) {
                    if settings.items.len() == MAX_ITEMS {
                        return Err(invalid("tray configuration is full"));
                    }
                    settings.items.push(Item::new(id, Region::Panel));
                }
            }
            settings.arrange(&id, region, &before)
        })
        .await
    }

    async fn set_tray_metric(
        &self,
        metric: String,
        value: u32,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
    ) -> fdo::Result<String> {
        require_shell(connection, &header).await?;
        self.update_tray_settings(&signal, move |settings| {
            settings.set_tray_metric(&metric, value)
        })
        .await
    }

    async fn set_tray_action(
        &self,
        id: String,
        gesture: String,
        action: String,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
    ) -> fdo::Result<String> {
        require_shell(connection, &header).await?;
        self.update_tray_settings(&signal, move |settings| {
            settings.set_tray_action(&id, &gesture, &action)
        })
        .await
    }

    #[zbus(signal)]
    async fn layout_changed(signal: &SignalEmitter<'_>, layout: &str) -> zbus::Result<()>;

    async fn resolve_input(
        &self,
        application: &str,
        trigger: &str,
        sample: (u8, f64, f64),
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<String> {
        require_shell(connection, &header).await?;
        let state = self.state.lock().await;
        if !state.input_enabled {
            return Ok(String::new());
        }
        if application.len() > 192 || trigger.len() > 192 {
            return Err(invalid("input event identifiers are too large"));
        }
        let (fingers, dx, dy) = sample;
        let action = resolve_rule(&state.input_rules, application, trigger, fingers, dx, dy);
        Ok(match action {
            Some(action) => serde_json::to_value(action)
                .map_err(failed)?
                .as_str()
                .unwrap_or("")
                .to_string(),
            None => String::new(),
        })
    }

    async fn stop_input(
        &self,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        self.state.lock().await.input_enabled = false;
        Self::input_stopped(&signal).await.map_err(failed)
    }

    #[zbus(signal)]
    async fn input_stopped(signal: &SignalEmitter<'_>) -> zbus::Result<()>;

    async fn nearby(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<String> {
        require_shell(connection, &header).await?;
        self.nearby.snapshot().await
    }

    #[zbus(signal)]
    async fn nearby_changed(signal: &SignalEmitter<'_>, state: &str) -> zbus::Result<()>;

    async fn stage_nearby_send(
        &self,
        uris: Vec<String>,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        self.nearby.stage(uris).await?;
        self.nearby.publish(&signal).await;
        Ok(())
    }

    async fn nearby_send(
        &self,
        selection: &str,
        peer: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        require_shell(connection, &header).await?;
        self.nearby.send(selection, peer, signal.to_owned()).await?;
        self.nearby.publish(&signal).await;
        Ok(())
    }

    async fn nearby_command(
        &self,
        action: &str,
        transfer: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        require_shell(connection, &header).await?;
        if !matches!(action, "accept" | "reject") && !transfer.is_empty() {
            return Err(invalid("unexpected nearby action argument"));
        }
        match action {
            "scan" => self.nearby.scan(signal.to_owned()).await?,
            "show" => self.nearby.show(signal.to_owned()).await?,
            "hide" => self.nearby.hide().await?,
            "accept" => self.nearby.decide_incoming(transfer, true).await?,
            "reject" => self.nearby.decide_incoming(transfer, false).await?,
            "open_last" => self.nearby.open_received(false).await?,
            "open_dir" => self.nearby.open_received(true).await?,
            "cancel" => self.nearby.cancel().await?,
            "clear" => self.nearby.clear().await?,
            _ => {
                return Err(fdo::Error::NotSupported(
                    "nearby action is unavailable".into(),
                ))
            }
        }
        self.nearby.publish(&signal).await;
        Ok(())
    }
}

fn input_matches(trigger: &Trigger, event: &str, fingers: u8, dx: f64, dy: f64) -> bool {
    match trigger {
        Trigger::Shortcut { accelerator } => event == accelerator,
        Trigger::Button { button } => matches!((event, button), ("button8", 8) | ("button9", 9)),
        Trigger::Swipe {
            fingers: expected,
            direction,
        } => {
            if event != "swipe" || fingers != *expected || !dx.is_finite() || !dy.is_finite() {
                return false;
            }
            let (primary, cross) = match direction {
                Direction::Left => (-dx, dy),
                Direction::Right => (dx, dy),
                Direction::Up => (-dy, dx),
                Direction::Down => (dy, dx),
            };
            primary >= 90.0 && primary >= cross.abs() * 1.4
        }
    }
}

fn resolve_rule(
    rules: &[Rule],
    application: &str,
    event: &str,
    fingers: u8,
    dx: f64,
    dy: f64,
) -> Option<Action> {
    let matching = |rule: &&Rule| input_matches(&rule.trigger, event, fingers, dx, dy);
    rules
        .iter()
        .filter(matching)
        .find(|rule| rule.application.as_deref() == Some(application))
        .or_else(|| {
            rules
                .iter()
                .filter(matching)
                .find(|rule| rule.application.is_none())
        })
        .map(|rule| rule.action)
}

pub(crate) async fn dispatch(
    command: Command,
    override_config: Option<&PathBuf>,
    portable: Option<&PathBuf>,
) -> Result<(), String> {
    if matches!(command, Command::StopInput) {
        return tokio::time::timeout(Duration::from_secs(2), async {
            let connection = Connection::session().await?;
            let proxy = Proxy::new(&connection, NAME, PATH, NAME).await?;
            proxy.call::<_, _, ()>("StopInput", &()).await
        })
        .await
        .map_err(|_| "desktop session bus timed out".to_string())?
        .map_err(|error| error.to_string());
    }
    let paths = AppPaths::resolve_with_portable(portable.map(|p| p.as_path()))
        .map_err(|e| e.to_string())?;
    let app_cfg_path = override_config
        .cloned()
        .unwrap_or_else(|| paths.config_file());
    let app_cfg = ltk_core::ConfigStore::new(&app_cfg_path)
        .load()
        .map_err(|error| error.to_string())?
        .config;
    let config = paths.config_dir.join(&app_cfg.tray.layout_file);
    let settings = load(&config)?;
    match command {
        Command::StopInput => {}
        Command::InstallService => {
            if paths.portable {
                return Err("cannot install a user systemd service in portable mode".to_string());
            }
            install_desktop_service()?;
        }
        Command::UninstallService => {
            if paths.portable {
                return Err("cannot uninstall a user systemd service in portable mode".to_string());
            }
            uninstall_desktop_service()?;
        }
        Command::Config => {
            println!(
                "{}",
                serde_json::to_string_pretty(&settings).map_err(|error| error.to_string())?
            );
        }
        Command::TraySettings => {
            println!(
                "{}",
                serde_json::to_string_pretty(&app_cfg.tray).map_err(|error| error.to_string())?
            );
        }
        Command::Rules => {
            let indexed: Vec<serde_json::Value> = settings
                .rules
                .iter()
                .enumerate()
                .map(|(i, rule)| {
                    serde_json::json!({
                        "index": i,
                        "rule": rule,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&indexed).map_err(|e| e.to_string())?
            );
        }
        Command::AddRule {
            action,
            application,
            swipe_fingers,
            swipe_direction,
            shortcut,
            button,
        } => {
            let parsed_action = match action.as_str() {
                "tile_left" => Action::TileLeft,
                "tile_right" => Action::TileRight,
                "previous_workspace" => Action::PreviousWorkspace,
                "next_workspace" => Action::NextWorkspace,
                "primary_click" => Action::PrimaryClick,
                "middle_click" => Action::MiddleClick,
                "media_play_pause" => Action::MediaPlayPause,
                _ => return Err(format!("unknown action: {action}")),
            };
            let trigger_kinds = usize::from(swipe_fingers.is_some() || swipe_direction.is_some())
                + usize::from(shortcut.is_some())
                + usize::from(button.is_some());
            if trigger_kinds != 1 {
                return Err("specify exactly one trigger: swipe, shortcut, or button".into());
            }
            let trigger = if let Some(fingers) = swipe_fingers {
                let dir_str = swipe_direction
                    .as_deref()
                    .ok_or_else(|| "missing --swipe-direction".to_string())?;
                let direction = match dir_str {
                    "left" => Direction::Left,
                    "right" => Direction::Right,
                    "up" => Direction::Up,
                    "down" => Direction::Down,
                    _ => return Err(format!("unknown swipe direction: {dir_str}")),
                };
                Trigger::Swipe { fingers, direction }
            } else if swipe_direction.is_some() {
                return Err("--swipe-direction requires --swipe-fingers".into());
            } else if let Some(accelerator) = shortcut {
                if accelerator.eq_ignore_ascii_case("<Super><Shift>F12") {
                    return Err("cannot override emergency stop shortcut <Super><Shift>F12".into());
                }
                Trigger::Shortcut { accelerator }
            } else if let Some(btn) = button {
                Trigger::Button { button: btn }
            } else {
                return Err("missing trigger".into());
            };
            paths.ensure_dirs().map_err(|e| e.to_string())?;
            let _cfg_lock =
                SingleInstanceLock::acquire(paths.runtime_dir.join("desktop-config.lock"))
                    .map_err(|e| e.to_string())?;
            let mut updated = load(&config)?;
            updated.rules.push(Rule {
                trigger,
                application,
                action: parsed_action,
            });
            updated.validate()?;
            let raw = serde_json::to_vec_pretty(&updated).map_err(|e| e.to_string())?;
            write_atomic_private(&config, &raw).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({ "added": true, "count": updated.rules.len() })
            );
        }
        Command::RemoveRule { index, expected } => {
            paths.ensure_dirs().map_err(|e| e.to_string())?;
            let expected = expected
                .as_deref()
                .map(serde_json::from_str::<Rule>)
                .transpose()
                .map_err(|error| format!("cannot read expected rule: {error}"))?;
            let updated = update_settings_file(
                &config,
                &paths.runtime_dir.join("desktop-config.lock"),
                |settings| settings.remove_rule(index, expected.as_ref()),
            )
            .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({ "removed": index, "count": updated.rules.len() })
            );
        }
        Command::SetTray {
            icon_size,
            spacing,
            columns,
        } => {
            if icon_size.is_none() && spacing.is_none() && columns.is_none() {
                return Err("specify at least one of --icon-size, --spacing, --columns".into());
            }
            paths.ensure_dirs().map_err(|e| e.to_string())?;
            let updated = update_settings_file(
                &config,
                &paths.runtime_dir.join("desktop-config.lock"),
                |settings| {
                    settings.icon_size = icon_size.unwrap_or(settings.icon_size);
                    settings.spacing = spacing.unwrap_or(settings.spacing);
                    settings.columns = columns.unwrap_or(settings.columns);
                    Ok(())
                },
            )
            .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({
                    "icon_size": updated.icon_size,
                    "spacing": updated.spacing,
                    "columns": updated.columns,
                })
            );
        }
        Command::ArrangeTray { id, region, before } => {
            paths.ensure_dirs().map_err(|error| error.to_string())?;
            let region = Region::parse(&region).map_err(|error| error.to_string())?;
            update_settings_file(
                &config,
                &paths.runtime_dir.join("desktop-config.lock"),
                |settings| settings.arrange(&id, region, &before),
            )
            .map_err(|error| error.to_string())?;
        }
        Command::SetTrayAction {
            id,
            gesture,
            action,
        } => {
            paths.ensure_dirs().map_err(|error| error.to_string())?;
            update_settings_file(
                &config,
                &paths.runtime_dir.join("desktop-config.lock"),
                |settings| settings.set_tray_action(&id, &gesture, &action),
            )
            .map_err(|error| error.to_string())?;
        }
        Command::Run {
            enable_input,
            bounded_tray,
        } => {
            if !app_cfg.tray.enabled
                && !app_cfg
                    .modules
                    .get("tray")
                    .map(|m| m.enabled)
                    .unwrap_or(false)
            {
                // Preserve direct opt-in desktop runs unless explicitly disabled in modules.
                if app_cfg.modules.get("tray").is_some_and(|m| !m.enabled) {
                    return Err("tray module is disabled in config; enable it via `ltk-daemon settings module tray --enabled true`".to_string());
                }
            }
            let effective_bounded = bounded_tray || app_cfg.tray.bounded_mode;
            paths.ensure_dirs().map_err(|error| error.to_string())?;
            let _lock = SingleInstanceLock::acquire(paths.runtime_dir.join("desktop.lock"))
                .map_err(|error| error.to_string())?;
            let watcher = effective_bounded.then(Watcher::default);
            let nearby = NearbyDesktop::new(paths.clone());
            let service = Desktop {
                config,
                config_lock: paths.runtime_dir.join("desktop-config.lock"),
                nearby: nearby.clone(),
                watcher: watcher.clone(),
                tray_reads: Semaphore::new(6),
                state: Mutex::new(State {
                    input_rules: settings.rules,
                    input_enabled: enable_input,
                }),
            };
            let connection = tokio::time::timeout(Duration::from_secs(3), async {
                let mut builder = Builder::session()?.serve_at(PATH, service)?;
                if let Some(watcher) = &watcher {
                    builder = builder.serve_at(WATCHER_PATH, watcher.clone())?;
                }
                builder.build().await
            })
            .await
            .map_err(|_| "desktop session bus timed out".to_string())?
            .map_err(|error| error.to_string())?;
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .map_err(|error| error.to_string())?;
            let run = async {
                if let Some(watcher) = watcher {
                    watcher.run(&connection, Some(NAME)).await
                } else {
                    claim_name(&connection, NAME).await?;
                    tokio::signal::ctrl_c().await.map_err(Into::into)
                }
            };
            let result = tokio::select! {
                result = run => result,
                _ = terminate.recv() => Ok(()),
                // Recovery hook for RUSTSEC-2026-0724 (zbus 5.x unknown header field/flag DoS;
                // does not fix the underlying crate bug): exit so systemd restarts ltk-desktop.service.
                _ = connection.closed() => Err(zbus::Error::Failure(
                    "D-Bus session connection closed unexpectedly".into(),
                )),
            };
            nearby.shutdown().await;
            result.map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_service_unit_contains_exec_and_session_target() {
        let unit = service_unit_content(Path::new("/usr/bin/ltk-daemon"));
        assert!(unit.is_ok());
        let unit = unit.unwrap_or_default();
        assert!(unit.contains(SERVICE_UNIT_MARKER));
        assert!(unit.contains("ExecStart=/usr/bin/ltk-daemon desktop run"));
        assert!(unit.contains("WantedBy=graphical-session.target"));
        assert!(service_unit_content(Path::new("/tmp/with space/ltk-daemon")).is_err());
    }

    #[test]
    fn application_rule_has_priority_and_swipe_thresholds_are_directional() {
        let gesture = Trigger::Swipe {
            fingers: 4,
            direction: Direction::Left,
        };
        let rules = [
            Rule {
                trigger: gesture.clone(),
                application: None,
                action: Action::TileLeft,
            },
            Rule {
                trigger: gesture,
                application: Some("org.example.Editor.desktop".into()),
                action: Action::PreviousWorkspace,
            },
        ];
        let app = "org.example.Editor.desktop";
        assert!(matches!(
            resolve_rule(&rules, app, "swipe", 4, -120.0, 30.0),
            Some(Action::PreviousWorkspace)
        ));
        assert!(matches!(
            resolve_rule(
                &rules,
                "org.example.Other.desktop",
                "swipe",
                4,
                -120.0,
                30.0
            ),
            Some(Action::TileLeft)
        ));
        for (fingers, dx, dy) in [
            (3, -120.0, 0.0),
            (4, -60.0, 0.0),
            (4, -120.0, 100.0),
            (4, 120.0, 0.0),
            (4, f64::INFINITY, 0.0),
        ] {
            assert!(resolve_rule(&rules, app, "swipe", fingers, dx, dy).is_none());
        }
    }

    #[test]
    fn tray_moves_keep_item_styles_and_reject_stale_destinations() -> fdo::Result<()> {
        let mut first = Item::new("first".into(), Region::Panel);
        first.alias = Some("Pinned".into());
        let mut settings = Settings {
            items: vec![first, Item::new("second".into(), Region::Overflow)],
            ..Settings::default()
        };
        assert!(settings
            .arrange("first", Region::Overflow, "missing")
            .is_err());
        assert_eq!(settings.items[0].id, "first");
        settings.arrange("first", Region::Overflow, "second")?;
        assert_eq!(settings.items[0].alias.as_deref(), Some("Pinned"));
        assert!(matches!(settings.items[0].region, Region::Overflow));
        settings.arrange("first", Region::Overflow, "")?;
        assert_eq!(settings.items[1].id, "first");
        Ok(())
    }

    #[test]
    fn tray_transactions_preserve_external_edits_and_reject_stale_removals() -> fdo::Result<()> {
        let random = ltk_core::random_hex_id().map_err(failed)?;
        let dir = std::env::temp_dir().join(format!("ltk-tray-transaction-{random}"));
        let config = dir.join("desktop.json");
        let lock = dir.join("desktop-config.lock");
        let rule = Rule {
            trigger: Trigger::Swipe {
                fingers: 3,
                direction: Direction::Left,
            },
            application: Some("example.desktop".into()),
            action: Action::TileLeft,
        };
        let result = (|| {
            update_settings_file(&config, &lock, |settings| {
                settings.rules.push(rule.clone());
                Ok(())
            })?;
            let held = SingleInstanceLock::acquire(&lock).map_err(failed)?;
            assert!(update_settings_file(&config, &lock, |settings| {
                settings.set_tray_metric("spacing", 12)
            })
            .is_err());
            drop(held);
            let updated = update_settings_file(&config, &lock, |settings| {
                settings.set_tray_metric("spacing", 12)?;
                settings.set_tray_action("example.desktop", "click", "activate")
            })?;
            assert_eq!(updated.spacing, 12);
            assert!(updated.rules.first() == Some(&rule));
            assert!(matches!(
                updated.items[0]
                    .actions
                    .as_ref()
                    .and_then(|actions| actions.click.as_ref()),
                Some(TrayAction::Activate)
            ));
            let stale = Rule {
                action: Action::TileRight,
                ..rule.clone()
            };
            assert!(update_settings_file(&config, &lock, |settings| settings
                .remove_rule(0, Some(&stale)))
            .is_err());
            assert!(update_settings_file(&config, &lock, |settings| settings
                .set_tray_metric("spacing", 250))
            .is_err());
            let updated = update_settings_file(&config, &lock, |settings| {
                settings.remove_rule(0, Some(&rule))?;
                settings.set_tray_action("example.desktop", "click", "")
            })?;
            assert!(updated.rules.is_empty());
            assert!(updated.items[0].actions.is_none());
            assert_eq!(updated.spacing, 12);
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    #[test]
    fn injected_media_keys_and_mouse_buttons_are_not_input_triggers() {
        assert!(valid_accelerator("<Super><Shift>F9"));
        assert!(!valid_accelerator("<Super>XF86AudioPlay"));
        assert!(!input_matches(
            &Trigger::Button { button: 8 },
            "button1",
            0,
            0.0,
            0.0
        ));
        assert!(!input_matches(
            &Trigger::Button { button: 9 },
            "button2",
            0,
            0.0,
            0.0
        ));
    }
}
