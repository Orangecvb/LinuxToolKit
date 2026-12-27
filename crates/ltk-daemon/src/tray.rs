//! Snapshot of the StatusNotifier watcher already serving the desktop.

use clap::{Subcommand, ValueEnum};
use futures_util::StreamExt;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};
use zbus::{
    fdo::{DBusProxy, Error as BusError},
    message::Type,
    names::{BusName, UniqueName},
    zvariant::{ObjectPath, OwnedObjectPath, OwnedValue},
    Connection, MatchRule, MessageStream, Proxy,
};

pub(crate) const WATCHER: &str = "org.kde.StatusNotifierWatcher";
pub(crate) const WATCHER_PATH: &str = "/StatusNotifierWatcher";
pub(crate) const ITEM_PATH: &str = "/StatusNotifierItem";
pub(crate) const ITEM_INTERFACE: &str = "org.kde.StatusNotifierItem";
pub(crate) const MENU_INTERFACE: &str = "com.canonical.dbusmenu";
const MAX_ITEMS: usize = 256;
const MAX_REGISTRATION_BYTES: usize = 1024;
const MAX_PROPERTY_BYTES: usize = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Lists the registered items and shows whether the watcher reports an active host.
    List,
    /// Streams the existing watcher's registration and host changes as JSON lines.
    Watch,
    /// Starts an independent watcher only if the session has none.
    ServeWatcher,
    /// Prints an item's standard properties and available bounded icon sizes.
    Inspect { item: String },
    /// Reads an item's DBusMenu to depth two without activating any entry.
    Menu { item: String },
    /// Invokes a standard StatusNotifierItem action.
    Invoke {
        item: String,
        #[command(subcommand)]
        action: Action,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum Action {
    Activate,
    SecondaryActivate,
    ContextMenu,
    Scroll {
        #[arg(allow_hyphen_values = true)]
        delta: i32,
        orientation: Orientation,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum Orientation {
    Horizontal,
    Vertical,
}

#[derive(PartialEq, Serialize)]
pub(crate) struct Item {
    pub(crate) registration: String,
    pub(crate) owner: String,
    pub(crate) object_path: String,
}

#[derive(PartialEq, Serialize)]
struct Snapshot {
    host_registered: bool,
    items: Vec<Item>,
    skipped: usize,
}

pub(crate) async fn dispatch(command: Command) -> Result<(), String> {
    if matches!(command, Command::Watch) {
        return watch().await;
    }
    if matches!(command, Command::ServeWatcher) {
        return crate::tray_watcher::serve()
            .await
            .map_err(|error| error.to_string());
    }
    tokio::time::timeout(TIMEOUT, dispatch_timeout(command))
        .await
        .map_err(|_| "StatusNotifier operation timed out".to_string())?
}

async fn watch() -> Result<(), String> {
    let (connection, mut updates, mut owner) = tokio::time::timeout(TIMEOUT, async {
        let connection = Connection::session().await?;
        let notification = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(WATCHER)?
            .path(WATCHER_PATH)?
            .build();
        let watcher_owner = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender("org.freedesktop.DBus")?
            .interface("org.freedesktop.DBus")?
            .member("NameOwnerChanged")?
            .add_arg(WATCHER)?
            .build();
        let updates = MessageStream::for_match_rule(notification, &connection, Some(16)).await?;
        let owner = MessageStream::for_match_rule(watcher_owner, &connection, Some(4)).await?;
        Ok::<_, zbus::Error>((connection, updates, owner))
    })
    .await
    .map_err(|_| "StatusNotifier signal subscription timed out".to_string())?
    .map_err(|error| error.to_string())?;

    let mut previous = None;
    let mut shutdown = std::pin::pin!(tokio::signal::ctrl_c());
    loop {
        let current = tokio::select! {
            result = tokio::time::timeout(TIMEOUT, snapshot(&connection)) => {
                result.map_err(|_| "StatusNotifier snapshot timed out".to_string()).and_then(|snapshot| snapshot)
            }
            result = &mut shutdown => return result.map_err(|error| error.to_string()),
        };
        if previous.as_ref() != Some(&current) {
            let json = match &current {
                Ok(snapshot) => serde_json::json!({"available": true, "snapshot": snapshot}),
                Err(message) => serde_json::json!({"available": false, "message": message}),
            };
            println!("{json}");
            previous = Some(current);
        }
        let signal = tokio::select! {
            update = updates.next() => update,
            update = owner.next() => update,
            result = &mut shutdown => return result.map_err(|error| error.to_string()),
        };
        signal
            .ok_or_else(|| "StatusNotifier session bus disconnected".to_string())?
            .map_err(|error| error.to_string())?;
    }
}

async fn dispatch_timeout(command: Command) -> Result<(), String> {
    let connection = Connection::session()
        .await
        .map_err(|error| error.to_string())?;
    match command {
        Command::Watch | Command::ServeWatcher => unreachable!("long-lived tray command"),
        Command::List => print_json(&snapshot(&connection).await?),
        Command::Inspect { item } => {
            let endpoint = registered_item(&connection, &item).await?;
            let properties =
                item_proxy(&connection, &endpoint, "org.freedesktop.DBus.Properties").await?;
            let id = item_text(&properties, "Id").await?;
            let title = item_text(&properties, "Title").await?;
            let status = item_text(&properties, "Status").await?;
            let icon_name = item_text(&properties, "IconName").await?;
            let sizes = if icon_name.is_empty() {
                icon_sizes(read_property(&properties, ITEM_INTERFACE, "IconPixmap").await?)
            } else {
                Vec::new()
            };
            print_json(&serde_json::json!({
                "id": id, "title": title, "status": status, "icon_name": icon_name, "pixmap_sizes": sizes,
            }))
        }
        Command::Menu { item } => {
            let endpoint = registered_item(&connection, &item).await?;
            let (_, revision, entries) = bounded_menu(&connection, &endpoint).await?;
            print_json(&serde_json::json!({"revision": revision, "root": entries}))
        }
        Command::Invoke { item, action } => {
            let endpoint = registered_item(&connection, &item).await?;
            let proxy = item_proxy(&connection, &endpoint, ITEM_INTERFACE).await?;
            invoke(&proxy, action).await
        }
    }
}

fn print_json(value: &impl Serialize) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|error| error.to_string())?
    );
    Ok(())
}

async fn registered_item(connection: &Connection, item: &str) -> Result<Item, String> {
    snapshot(connection)
        .await?
        .items
        .into_iter()
        .find(|entry| entry.registration == item)
        .ok_or_else(|| "StatusNotifier item is no longer registered".to_string())
}

pub(crate) async fn item_proxy<'a>(
    connection: &Connection,
    item: &'a Item,
    interface: &'a str,
) -> Result<Proxy<'a>, String> {
    Proxy::new(
        connection,
        item.owner.as_str(),
        item.object_path.as_str(),
        interface,
    )
    .await
    .map_err(|error| error.to_string())
}

async fn invoke(proxy: &Proxy<'_>, action: Action) -> Result<(), String> {
    let result = match action {
        Action::Activate => proxy.call::<_, _, ()>("Activate", &(0_i32, 0_i32)).await,
        Action::SecondaryActivate => proxy.call("SecondaryActivate", &(0_i32, 0_i32)).await,
        Action::ContextMenu => proxy.call("ContextMenu", &(0_i32, 0_i32)).await,
        Action::Scroll { delta, orientation } => {
            if !(-1200..=1200).contains(&delta) || delta == 0 {
                return Err("scroll delta must be nonzero and at most 1200 in magnitude".into());
            }
            let direction = match orientation {
                Orientation::Horizontal => "horizontal",
                Orientation::Vertical => "vertical",
            };
            proxy.call("Scroll", &(delta, direction)).await
        }
    };
    result.map_err(|error| format!("StatusNotifier action unavailable: {error}"))
}

pub(crate) async fn item_text(proxy: &Proxy<'_>, property: &str) -> Result<String, String> {
    let text: String = read_property(proxy, ITEM_INTERFACE, property).await?;
    Ok(text
        .chars()
        .filter(|ch| !ch.is_control())
        .take(256)
        .collect())
}

fn icon_sizes(pixmaps: Vec<(i32, i32, Vec<u8>)>) -> Vec<(i32, i32)> {
    pixmaps
        .into_iter()
        .take(16)
        .filter_map(|(width, height, pixels)| {
            ((1..=128).contains(&width)
                && (1..=128).contains(&height)
                && pixels.len() == (width * height * 4) as usize)
                .then_some((width, height))
        })
        .collect()
}

type Layout = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

#[derive(Serialize)]
pub(crate) struct MenuEntry {
    pub(crate) id: i32,
    label: String,
    pub(crate) label_type: String,
    pub(crate) visible: bool,
    pub(crate) enabled: bool,
    toggle_state: Option<i32>,
    pub(crate) children: Vec<MenuEntry>,
}

pub(crate) async fn bounded_menu(
    connection: &Connection,
    endpoint: &Item,
) -> Result<(OwnedObjectPath, u32, MenuEntry), String> {
    let properties = item_proxy(connection, endpoint, "org.freedesktop.DBus.Properties").await?;
    let path: OwnedObjectPath = read_property(&properties, ITEM_INTERFACE, "Menu").await?;
    if matches!(path.as_str(), "/" | "/NO_DBUSMENU") {
        return Err("this StatusNotifier item does not publish a DBusMenu".into());
    }
    let menu = Proxy::new(
        connection,
        endpoint.owner.clone(),
        path.clone(),
        MENU_INTERFACE,
    )
    .await
    .map_err(|error| error.to_string())?;
    let fields = ["label", "type", "enabled", "visible", "toggle-state"];
    let message = menu
        .call_method("GetLayout", &(0_i32, 2_i32, fields.as_slice()))
        .await
        .map_err(|error| error.to_string())?;
    let body = message.body();
    if body.len() > MAX_PROPERTY_BYTES {
        return Err("StatusNotifier menu exceeds the size limit".into());
    }
    let (revision, tree): (u32, Layout) = body.deserialize().map_err(|error| error.to_string())?;
    let mut budget = 96;
    let entries = menu_tree(tree, 0, &mut budget)?;
    Ok((path, revision, entries))
}

fn menu_tree(
    (id, mut attrs, children): Layout,
    depth: u8,
    budget: &mut usize,
) -> Result<MenuEntry, String> {
    if *budget == 0 || depth > 2 {
        return Err("StatusNotifier menu exceeds the depth or item limit".into());
    }
    *budget -= 1;
    let children = children
        .into_iter()
        .map(|child| {
            let node = Layout::try_from(child).map_err(|error| error.to_string())?;
            menu_tree(node, depth + 1, budget)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut text = |key| {
        attrs
            .remove(key)
            .and_then(|value| String::try_from(value).ok())
            .unwrap_or_default()
            .chars()
            .filter(|ch| !ch.is_control())
            .take(256)
            .collect()
    };
    let label = text("label");
    let label_type = text("type");
    let visible = attrs
        .remove("visible")
        .and_then(|value| bool::try_from(value).ok())
        .unwrap_or(true);
    let enabled = attrs
        .remove("enabled")
        .and_then(|value| bool::try_from(value).ok())
        .unwrap_or(true);
    let toggle_state = attrs
        .remove("toggle-state")
        .and_then(|value| i32::try_from(value).ok());
    Ok(MenuEntry {
        id,
        label,
        label_type,
        visible,
        enabled,
        toggle_state,
        children,
    })
}

async fn snapshot(connection: &Connection) -> Result<Snapshot, String> {
    let bus = DBusProxy::new(connection)
        .await
        .map_err(|error| error.to_string())?;
    let watcher = BusName::try_from(WATCHER).map_err(|error| error.to_string())?;
    let owner = bus
        .get_name_owner(watcher.clone())
        .await
        .map_err(|error| match error {
            BusError::NameHasNoOwner(_) | BusError::ServiceUnknown(_) => {
                "StatusNotifier is unavailable: no watcher is running on the session bus"
                    .to_string()
            }
            other => other.to_string(),
        })?;
    let properties = Proxy::new(
        connection,
        owner.clone(),
        WATCHER_PATH,
        "org.freedesktop.DBus.Properties",
    )
    .await
    .map_err(|error| error.to_string())?;

    let host_registered =
        read_property(&properties, WATCHER, "IsStatusNotifierHostRegistered").await?;
    let registrations: Vec<String> =
        read_property(&properties, WATCHER, "RegisteredStatusNotifierItems").await?;
    let mut skipped = registrations.len().saturating_sub(MAX_ITEMS);
    let mut seen = HashSet::new();
    let mut items = Vec::new();
    for registration in registrations.into_iter().take(MAX_ITEMS) {
        let Some((name, path)) = endpoint(&registration) else {
            skipped += 1;
            continue;
        };
        let item_owner = match bus.get_name_owner(name).await {
            Ok(owner) => owner,
            Err(BusError::NameHasNoOwner(_) | BusError::ServiceUnknown(_)) => {
                skipped += 1;
                continue;
            }
            Err(error) => return Err(error.to_string()),
        };
        if seen.insert((item_owner.clone(), path.as_str().to_string())) {
            items.push(Item {
                object_path: path.as_str().to_string(),
                owner: item_owner.to_string(),
                registration,
            });
        } else {
            skipped += 1;
        }
    }
    if bus.get_name_owner(watcher).await.ok().as_ref() != Some(&owner) {
        return Err("StatusNotifier watcher changed while reading; rerun the command".to_string());
    }
    Ok(Snapshot {
        host_registered,
        items,
        skipped,
    })
}

pub(crate) async fn read_property<T>(
    proxy: &Proxy<'_>,
    interface: &str,
    property: &str,
) -> Result<T, String>
where
    T: TryFrom<OwnedValue>,
    T::Error: std::fmt::Display,
{
    let reply = proxy
        .call_method("Get", &(interface, property))
        .await
        .map_err(|error| error.to_string())?;
    let body = reply.body();
    if body.len() > MAX_PROPERTY_BYTES {
        return Err(format!(
            "StatusNotifier watcher property {property} exceeds the size limit"
        ));
    }
    let value: OwnedValue = body.deserialize().map_err(|error| error.to_string())?;
    T::try_from(value)
        .map_err(|error| format!("invalid StatusNotifier watcher property {property}: {error}"))
}

pub(crate) fn endpoint(registration: &str) -> Option<(BusName<'_>, ObjectPath<'_>)> {
    if registration.len() > MAX_REGISTRATION_BYTES {
        return None;
    }
    // Ubuntu AppIndicator describes path registrations as ":unique@/object/path".
    let (name, path) = if let Some((name, path)) = registration.split_once('@') {
        UniqueName::try_from(name).ok()?;
        (name, path)
    } else if let Some(path_start) = registration.find('/') {
        registration.split_at(path_start)
    } else {
        (registration, ITEM_PATH)
    };
    Some((
        BusName::try_from(name).ok()?,
        ObjectPath::try_from(path).ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::endpoint;

    #[test]
    fn recognizes_watcher_registration_forms() {
        for (registration, expected_name, expected_path) in [
            (
                "org.kde.StatusNotifierItem-1",
                "org.kde.StatusNotifierItem-1",
                "/StatusNotifierItem",
            ),
            (
                ":1.42@/org/ayatana/NotificationItem/App",
                ":1.42",
                "/org/ayatana/NotificationItem/App",
            ),
            (
                "org.example.App/AppIndicator",
                "org.example.App",
                "/AppIndicator",
            ),
        ] {
            assert_eq!(
                endpoint(registration).map(|(name, path)| (name.to_string(), path.to_string())),
                Some((expected_name.to_string(), expected_path.to_string())),
            );
        }
    }

    #[test]
    fn rejects_path_without_owner_or_invalid_address() {
        for registration in [
            "/StatusNotifierItem",
            ":1.42@path",
            "org.example.App@/path",
            "bad bus/path",
        ] {
            assert!(endpoint(registration).is_none(), "{registration}");
        }
    }
}
