//! Optional StatusNotifier watcher for sessions without an existing watcher.

use crate::tray::{endpoint, Item, ITEM_PATH, WATCHER, WATCHER_PATH};
use futures_util::StreamExt;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use zbus::{
    connection::Builder, fdo, message::Header, names::BusName, object_server::SignalEmitter,
    zvariant::ObjectPath, Connection,
};

const MAX_ITEMS: usize = 256;
const MAX_HOSTS: usize = 8;
const MAX_ADDRESS: usize = 1024;

#[derive(Clone)]
struct Registration {
    owner: String,
    alias: String,
}

#[derive(Default)]
struct Registry {
    items: BTreeMap<String, Registration>,
    hosts: BTreeMap<String, Registration>,
    renderer: Option<String>,
}

#[derive(Clone, Default)]
pub(crate) struct Watcher {
    state: Arc<Mutex<Registry>>,
    publication: Arc<Mutex<()>>,
}

async fn owned_registration(
    connection: &Connection,
    header: &Header<'_>,
    name: BusName<'_>,
) -> fdo::Result<Registration> {
    let sender = header
        .sender()
        .ok_or_else(|| fdo::Error::AccessDenied("missing D-Bus sender".into()))?;
    let alias = name.to_string();
    let bus = fdo::DBusProxy::new(connection).await?;
    let owner = bus.get_name_owner(name).await?;
    if &owner != sender {
        return Err(fdo::Error::AccessDenied(
            "StatusNotifier registration belongs to another D-Bus connection".into(),
        ));
    }
    Ok(Registration {
        owner: owner.to_string(),
        alias,
    })
}

fn invalid(message: &str) -> fdo::Error {
    fdo::Error::InvalidArgs(message.into())
}

fn capacity() -> fdo::Error {
    fdo::Error::LimitsExceeded("StatusNotifier watcher registration limit reached".into())
}

#[zbus::interface(name = "org.kde.StatusNotifierWatcher")]
impl Watcher {
    async fn register_status_notifier_item(
        &self,
        service: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        if service.len() > MAX_ADDRESS {
            return Err(invalid("StatusNotifier item address is too long"));
        }
        let (name, path) = if service.starts_with('/') {
            let sender = header
                .sender()
                .ok_or_else(|| invalid("missing D-Bus sender"))?;
            let path =
                ObjectPath::try_from(service).map_err(|_| invalid("invalid item object path"))?;
            (BusName::Unique(sender.clone()), path)
        } else {
            endpoint(service).ok_or_else(|| invalid("invalid StatusNotifier item address"))?
        };
        let _publication = self.publication.lock().await;
        let registration = owned_registration(connection, &header, name).await?;
        // Standard named registrations keep their service name; path registrations use
        // the verified unique bus owner and object path.
        let id = if registration.alias == service
            && path.as_str() == ITEM_PATH
            && !service.starts_with(':')
        {
            registration.alias.clone()
        } else {
            format!("{}{}", registration.owner, path.as_str())
        };
        if id.len() > MAX_ADDRESS {
            return Err(invalid("StatusNotifier item address is too long"));
        }
        let mut state = self.state.lock().await;
        let existing = state.items.get(&id);
        if existing.is_some_and(|item| item.owner == registration.owner) {
            return Ok(());
        }
        if (existing.is_none() && state.items.len() >= MAX_ITEMS)
            || state
                .items
                .values()
                .filter(|item| item.owner == registration.owner)
                .count()
                >= 32
        {
            return Err(capacity());
        }
        state.items.insert(id.clone(), registration);
        drop(state);
        Self::status_notifier_item_registered(&signal, &id).await?;
        self.registered_status_notifier_items_changed(&signal)
            .await?;
        Ok(())
    }

    async fn register_status_notifier_host(
        &self,
        service: &str,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        if service.len() > 255 {
            return Err(invalid("StatusNotifier host name is too long"));
        }
        let name =
            BusName::try_from(service).map_err(|_| invalid("invalid StatusNotifier host name"))?;
        let _publication = self.publication.lock().await;
        let registration = owned_registration(connection, &header, name).await?;
        let mut state = self.state.lock().await;
        let existing = state.hosts.get(service);
        if existing.is_some_and(|host| host.owner == registration.owner) {
            return Ok(());
        }
        if existing.is_none() && state.hosts.len() >= MAX_HOSTS {
            return Err(capacity());
        }
        let first = state.hosts.is_empty() && state.renderer.is_none();
        state.hosts.insert(service.to_owned(), registration);
        drop(state);
        if first {
            self.is_status_notifier_host_registered_changed(&signal)
                .await?;
        }
        Self::status_notifier_host_registered(&signal).await?;
        Ok(())
    }

    #[zbus(property)]
    async fn registered_status_notifier_items(&self) -> Vec<String> {
        self.state.lock().await.items.keys().cloned().collect()
    }

    #[zbus(property)]
    async fn is_status_notifier_host_registered(&self) -> bool {
        let state = self.state.lock().await;
        !state.hosts.is_empty() || state.renderer.is_some()
    }

    #[zbus(property)]
    fn protocol_version(&self) -> i32 {
        0
    }

    #[zbus(signal)]
    async fn status_notifier_item_registered(
        signal: &SignalEmitter<'_>,
        service: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn status_notifier_item_unregistered(
        signal: &SignalEmitter<'_>,
        service: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn status_notifier_host_registered(signal: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn status_notifier_host_unregistered(signal: &SignalEmitter<'_>) -> zbus::Result<()>;
}

impl Watcher {
    pub(crate) async fn entries(&self) -> Vec<(String, String)> {
        self.state
            .lock()
            .await
            .items
            .iter()
            .take(64)
            .map(|(id, entry)| (id.clone(), entry.owner.clone()))
            .collect()
    }

    pub(crate) async fn item(&self, id: &str, owner: &str) -> Option<Item> {
        let (_, path) = endpoint(id)?;
        let state = self.state.lock().await;
        let entry = state.items.get(id)?;
        (entry.owner == owner).then(|| Item {
            registration: id.to_owned(),
            owner: entry.owner.clone(),
            object_path: path.to_string(),
        })
    }

    pub(crate) async fn renderer(
        &self,
        connection: &Connection,
        owner: &str,
        attached: bool,
    ) -> zbus::Result<()> {
        let _publication = self.publication.lock().await;
        let mut state = self.state.lock().await;
        let prior = !state.hosts.is_empty() || state.renderer.is_some();
        if attached {
            if state.renderer.as_deref() == Some(owner) {
                return Ok(());
            }
            state.renderer = Some(owner.to_owned());
        } else if state.renderer.as_deref() == Some(owner) {
            state.renderer = None;
        } else {
            return Ok(());
        }
        let current = !state.hosts.is_empty() || state.renderer.is_some();
        drop(state);
        let signal = SignalEmitter::new(connection, WATCHER_PATH)?;
        if attached {
            Self::status_notifier_host_registered(&signal).await?;
        } else {
            Self::status_notifier_host_unregistered(&signal).await?;
        }
        if prior != current {
            self.is_status_notifier_host_registered_changed(&signal)
                .await?;
        }
        Ok(())
    }

    async fn owner_changed(
        &self,
        signal: &SignalEmitter<'_>,
        name: &str,
        previous: &str,
    ) -> zbus::Result<()> {
        let _publication = self.publication.lock().await;
        let mut state = self.state.lock().await;
        let matches = |item: &Registration| {
            item.owner == previous && (item.alias == name || item.owner == name)
        };
        let removed: Vec<_> = state
            .items
            .iter()
            .filter(|(_, item)| matches(item))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &removed {
            state.items.remove(id);
        }
        let host_count = state.hosts.len();
        state.hosts.retain(|_, host| !matches(host));
        let renderer_removed = name == previous && state.renderer.as_deref() == Some(previous);
        if renderer_removed {
            state.renderer = None;
        }
        let host_removed = renderer_removed || host_count != state.hosts.len();
        let no_hosts = state.hosts.is_empty() && state.renderer.is_none();
        drop(state);
        for id in &removed {
            Self::status_notifier_item_unregistered(signal, id).await?;
        }
        if !removed.is_empty() {
            self.registered_status_notifier_items_changed(signal)
                .await?;
        }
        if host_removed {
            Self::status_notifier_host_unregistered(signal).await?;
            if no_hosts {
                self.is_status_notifier_host_registered_changed(signal)
                    .await?;
            }
        }
        Ok(())
    }
}

pub(crate) async fn serve() -> zbus::Result<()> {
    let watcher = Watcher::default();
    let connection = tokio::time::timeout(Duration::from_secs(3), async {
        Builder::session()?
            .serve_at(WATCHER_PATH, watcher.clone())?
            .build()
            .await
    })
    .await
    .map_err(|_| zbus::Error::Failure("StatusNotifier session bus timed out".into()))??;
    watcher.run(&connection, None).await
}

impl Watcher {
    pub(crate) async fn run(
        &self,
        connection: &Connection,
        desktop_name: Option<&str>,
    ) -> zbus::Result<()> {
        let bus = fdo::DBusProxy::new(connection).await?;
        let mut changes = bus.receive_name_owner_changed().await?;
        claim_name(connection, WATCHER).await?;
        if let Some(name) = desktop_name {
            claim_name(connection, name).await?;
        }
        let signal = SignalEmitter::new(connection, WATCHER_PATH)?;
        let mut shutdown = std::pin::pin!(tokio::signal::ctrl_c());
        loop {
            tokio::select! {
                result = changes.next() => {
                    let event = result.ok_or_else(|| zbus::Error::Failure("session bus disconnected".into()))?;
                    let args = event.args()?;
                    if let Some(owner) = args.old_owner().as_ref() {
                        self.owner_changed(&signal, args.name().as_str(), owner.as_str()).await?;
                    }
                }
                result = &mut shutdown => return result.map_err(Into::into),
            }
        }
    }
}

pub(crate) async fn claim_name(connection: &Connection, name: &str) -> zbus::Result<()> {
    let claim = connection
        .request_name_with_flags(name, fdo::RequestNameFlags::DoNotQueue.into())
        .await?;
    if claim != fdo::RequestNameReply::PrimaryOwner {
        return Err(zbus::Error::Failure(format!("{name} is already active")));
    }
    Ok(())
}
