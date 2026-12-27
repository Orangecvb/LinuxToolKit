use super::{Result, Source};
use futures_lite::StreamExt;
use std::{collections::HashMap, time::Duration};
use tokio::time::timeout;
use zbus::{
    zvariant::{OwnedFd, OwnedObjectPath, OwnedValue, Value},
    Connection, Proxy,
};

const BUS: &str = "org.freedesktop.portal.Desktop";
const ROOT: &str = "/org/freedesktop/portal/desktop";
const INTERFACE: &str = "org.freedesktop.portal.ScreenCast";
const DBUS_TIMEOUT: Duration = Duration::from_secs(5);
type Response = HashMap<String, OwnedValue>;
type Options<'a> = HashMap<&'a str, Value<'a>>;

pub(super) struct Portal {
    connection: Connection,
    sender: String,
}

pub(super) struct Stream {
    pub fd: OwnedFd,
    pub node: u32,
    pub serial: Option<u64>,
}

impl Portal {
    pub async fn connect() -> Result<Self> {
        let connection = timeout(DBUS_TIMEOUT, Connection::session()).await??;
        let sender = connection
            .unique_name()
            .ok_or("missing D-Bus unique name")?
            .as_str()
            .trim_start_matches(':')
            .replace('.', "_");
        Ok(Self { connection, sender })
    }

    async fn proxy(&self) -> Result<Proxy<'_>> {
        Ok(Proxy::new(&self.connection, BUS, ROOT, INTERFACE).await?)
    }

    pub async fn capabilities(&self) -> Result<(u32, u32, u32)> {
        timeout(DBUS_TIMEOUT, async {
            let proxy = self.proxy().await?;
            Ok((
                proxy.get_property("version").await?,
                proxy.get_property("AvailableSourceTypes").await?,
                proxy.get_property("AvailableCursorModes").await?,
            ))
        })
        .await?
    }

    pub fn session_path(&self) -> Result<OwnedObjectPath> {
        Ok(OwnedObjectPath::try_from(format!(
            "{ROOT}/session/{}/ltk_record",
            self.sender
        ))?)
    }

    pub async fn session<'a>(&'a self, path: &'a OwnedObjectPath) -> Result<Proxy<'a>> {
        Ok(Proxy::new(
            &self.connection,
            BUS,
            path.as_str(),
            "org.freedesktop.portal.Session",
        )
        .await?)
    }

    async fn request(
        &self,
        token: &str,
        method: &str,
        session: &OwnedObjectPath,
        mut options: Options<'_>,
    ) -> Result<Response> {
        options.insert("handle_token", Value::from(token));
        let path = format!("{ROOT}/request/{}/{token}", self.sender);
        let request = Proxy::new(
            &self.connection,
            BUS,
            path.as_str(),
            "org.freedesktop.portal.Request",
        )
        .await?;
        let mut signals = request.receive_signal("Response").await?;
        let proxy = self.proxy().await?;
        let handle: OwnedObjectPath = timeout(DBUS_TIMEOUT, async {
            match method {
                "CreateSession" => proxy.call(method, &(options,)).await,
                "SelectSources" => proxy.call(method, &(session, options)).await,
                "Start" => proxy.call(method, &(session, "", options)).await,
                _ => unreachable!(),
            }
        })
        .await??;
        if handle.as_str() != path {
            return Err("unexpected Portal request handle".into());
        }
        let message = signals
            .next()
            .await
            .ok_or("ScreenCast Portal disappeared")?;
        let (code, response): (u32, Response) = message.body().deserialize()?;
        match code {
            0 => Ok(response),
            1 => Err("ScreenCast permission cancelled or denied".into()),
            _ => Err(format!("ScreenCast Portal denied or failed (response {code})").into()),
        }
    }

    pub async fn open(
        &self,
        session: &OwnedObjectPath,
        source: Source,
        cursor: bool,
    ) -> Result<Stream> {
        let (version, sources, cursors) = self.capabilities().await?;
        let source_mask = match source {
            Source::Screen => 1,
            Source::Window => 2,
        };
        let cursor_mode = if cursor { 2u32 } else { 1u32 };
        if version < 2 || sources & source_mask == 0 || cursors & cursor_mode == 0 {
            return Err("ScreenCast Portal lacks the requested source or cursor mode".into());
        }

        let mut created = self
            .request(
                "ltk_create",
                "CreateSession",
                session,
                HashMap::from([("session_handle_token", Value::from("ltk_record"))]),
            )
            .await?;
        let returned = created
            .remove("session_handle")
            .ok_or("missing Portal session")?;
        // The Portal historically returns this object path as a string.
        let returned = match <&str>::try_from(&returned) {
            Ok(path) => path,
            Err(_) => <&zbus::zvariant::ObjectPath<'_>>::try_from(&returned)?.as_str(),
        };
        if returned != session.as_str() {
            return Err("unexpected Portal session handle".into());
        }
        let mut selection = HashMap::from([
            ("types", Value::from(source_mask)),
            ("multiple", Value::from(false)),
            ("cursor_mode", Value::from(cursor_mode)),
        ]);
        if version >= 4 {
            selection.insert("persist_mode", Value::from(0u32));
        }
        self.request("ltk_select", "SelectSources", session, selection)
            .await?;
        let mut started = self
            .request("ltk_start", "Start", session, HashMap::new())
            .await?;
        let streams = started.remove("streams").ok_or("no Portal streams")?;
        let streams = Vec::<(u32, Response)>::try_from(streams)?;
        let [(node, properties)] = streams.as_slice() else {
            return Err("select exactly one Portal source".into());
        };
        if let Some(kind) = properties.get("source_type") {
            if u32::try_from(kind)? != source_mask {
                return Err("Portal returned a different source type".into());
            }
        }
        let serial = properties
            .get("pipewire-serial")
            .map(u64::try_from)
            .transpose()?;
        let fd = timeout(
            DBUS_TIMEOUT,
            self.proxy()
                .await?
                .call("OpenPipeWireRemote", &(session, Options::new())),
        )
        .await??;
        Ok(Stream {
            fd,
            node: *node,
            serial,
        })
    }

    pub async fn close(&self, session: &Proxy<'_>) {
        let _ = timeout(
            Duration::from_secs(2),
            session.call::<_, _, ()>("Close", &()),
        )
        .await;
    }
}
