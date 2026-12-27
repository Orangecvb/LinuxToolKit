//! Session-local window management commands.

use clap::{Subcommand, ValueEnum};
use std::num::NonZeroU32;
use std::time::Duration;
use zbus::{Connection, Error, Proxy};

const CALL_TIMEOUT: Duration = Duration::from_secs(3);
const BRIDGE_PATH: &str = "/org/linuxtoolkit/Window";
const BRIDGE_INTERFACE: &str = "org.linuxtoolkit.Window1";
const BRIDGE_UNAVAILABLE: &str =
    "window management is unavailable: enable the LinuxToolKit extension in GNOME Shell 46";

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Reports the active workspace and its total count.
    Status,
    /// Applies a window or workspace action immediately.
    Apply {
        #[command(subcommand)]
        action: Action,
    },
    /// Registers a session shortcut for an action.
    Bind {
        /// GNOME accelerator, such as '<Super><Shift>Left'.
        accelerator: String,
        #[command(subcommand)]
        action: Action,
    },
    /// Releases a previously registered shortcut.
    Unbind {
        /// GNOME accelerator as supplied to bind.
        accelerator: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum Action {
    /// Places the focused window in a zone of its monitor work area.
    Tile { zone: Zone },
    /// Switches to an existing workspace (one-based).
    Switch { workspace: NonZeroU32 },
    /// Moves the focused window to an existing workspace (one-based).
    Move { workspace: NonZeroU32 },
}

impl Action {
    fn parameters(&self) -> (&'static str, Vec<u32>) {
        match *self {
            Self::Tile { zone } => ("tile", zone.bounds().to_vec()),
            Self::Switch { workspace } => ("switch", vec![workspace.get()]),
            Self::Move { workspace } => ("move", vec![workspace.get()]),
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum Zone {
    Left,
    Right,
    Top,
    Bottom,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
    Full,
}

impl Zone {
    fn bounds(self) -> [u32; 4] {
        // Left, top, right, bottom edges in half-work-area units.
        match self {
            Self::Left => [0, 0, 1, 2],
            Self::Right => [1, 0, 2, 2],
            Self::Top => [0, 0, 2, 1],
            Self::Bottom => [0, 1, 2, 2],
            Self::TopLeft => [0, 0, 1, 1],
            Self::TopRight => [1, 0, 2, 1],
            Self::BottomLeft => [0, 1, 1, 2],
            Self::BottomRight => [1, 1, 2, 2],
            Self::Full => [0, 0, 2, 2],
        }
    }
}

pub(crate) async fn dispatch(command: Command) -> Result<(), String> {
    tokio::time::timeout(CALL_TIMEOUT, call_bridge(command))
        .await
        .map_err(|_| "GNOME window bridge timed out".to_string())?
        .map_err(|error| match error {
            Error::FDO(ref error)
                if matches!(
                    error.as_ref(),
                    zbus::fdo::Error::NameHasNoOwner(_) | zbus::fdo::Error::ServiceUnknown(_)
                ) =>
            {
                BRIDGE_UNAVAILABLE.to_string()
            }
            Error::MethodError(ref name, _, _)
                if matches!(
                    name.as_str(),
                    "org.freedesktop.DBus.Error.ServiceUnknown"
                        | "org.freedesktop.DBus.Error.NameHasNoOwner"
                        | "org.freedesktop.DBus.Error.UnknownMethod"
                        | "org.freedesktop.DBus.Error.UnknownObject"
                ) =>
            {
                BRIDGE_UNAVAILABLE.to_string()
            }
            other => other.to_string(),
        })
}

async fn call_bridge(command: Command) -> zbus::Result<()> {
    let connection = Connection::session().await?;
    let bus = zbus::fdo::DBusProxy::new(&connection).await?;
    let shell = bus.get_name_owner("org.gnome.Shell".try_into()?).await?;
    let proxy = Proxy::new(&connection, shell, BRIDGE_PATH, BRIDGE_INTERFACE).await?;
    match command {
        Command::Status => {
            let (active, count): (u32, u32) = proxy.call("Status", &()).await?;
            println!("workspace {active}/{count}");
            Ok(())
        }
        Command::Apply { action } => proxy.call("Apply", &action.parameters()).await,
        Command::Bind {
            accelerator,
            action,
        } => {
            let (name, parameters) = action.parameters();
            proxy.call("Bind", &(accelerator, name, parameters)).await
        }
        Command::Unbind { accelerator } => proxy.call("Unbind", &(accelerator,)).await,
    }
}
