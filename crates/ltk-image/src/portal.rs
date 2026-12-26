//! Interactive XDG capture. Only the compositor chooses the screen and scale.
use super::Result;
use futures_lite::StreamExt;
use ltk_platform::{probe_linux_capabilities, CapabilityState, ScreenshotBackend};
use std::{collections::HashMap, path::PathBuf, time::Duration};
use tokio::time::timeout;
use zbus::{
    zvariant::{OwnedObjectPath, OwnedValue, Value},
    Connection, Proxy,
};

const BUS: &str = "org.freedesktop.portal.Desktop";
const ROOT: &str = "/org/freedesktop/portal/desktop";

pub(crate) struct Portal;
impl ScreenshotBackend for Portal {
    fn name(&self) -> &'static str {
        "xdg-desktop-portal"
    }
    fn is_available(&self) -> bool {
        matches!(
            probe_linux_capabilities().portal_screenshot,
            CapabilityState::Available
        )
    }
}

fn response(code: u32, mut values: HashMap<String, OwnedValue>, picker: bool) -> Result<PathBuf> {
    match code {
        0 => (),
        1 => return Err("capture cancelled".into()),
        _ => {
            let hint = if picker {
                ""
            } else {
                " If you already have full-screen files, use choose-desktop to select them explicitly."
            };
            return Err(format!(
                "Portal returned code {code} without a file (cancelled, denied or failed).{hint}"
            )
            .into());
        }
    }
    let uri = if picker {
        let mut uris =
            Vec::<String>::try_from(values.remove("uris").ok_or("missing file selection")?)?;
        if uris.len() != 1 {
            return Err("select exactly one image".into());
        }
        uris.remove(0)
    } else {
        String::try_from(values.remove("uri").ok_or("missing screenshot URI")?)?
    };
    let uri = url::Url::parse(&uri).map_err(|_| "invalid screenshot URI")?;
    if uri.scheme() != "file"
        || uri.host().is_some()
        || uri.query().is_some()
        || uri.fragment().is_some()
    {
        return Err("expected a local file URI".into());
    }
    uri.to_file_path()
        .map_err(|_| "invalid screenshot path".into())
}

pub(crate) async fn select(
    interrupt: &mut tokio::sync::oneshot::Receiver<()>,
    picker_title: Option<&str>,
) -> Result<PathBuf> {
    super::check_cancelled()?;
    let conn = timeout(Duration::from_secs(5), Connection::session()).await??;
    let sender = conn
        .unique_name()
        .ok_or("missing session name")?
        .as_str()
        .trim_start_matches(':')
        .replace('.', "_");
    let token = format!("ltk{}", std::process::id());
    let path = format!("{ROOT}/request/{sender}/{token}");
    let request = Proxy::new(&conn, BUS, path.as_str(), "org.freedesktop.portal.Request").await?;
    let task = async {
        // Subscribe before opening the dialog to avoid losing a fast response.
        let mut signals = request.receive_signal("Response").await?;
        let mut options = HashMap::from([("handle_token", Value::from(token.as_str()))]);
        let handle: OwnedObjectPath = if let Some(title) = picker_title {
            let proxy = Proxy::new(&conn, BUS, ROOT, "org.freedesktop.portal.FileChooser").await?;
            proxy.call("OpenFile", &("", title, options)).await?
        } else {
            let proxy = Proxy::new(&conn, BUS, ROOT, "org.freedesktop.portal.Screenshot").await?;
            options.insert("interactive", Value::from(true));
            proxy.call("Screenshot", &("", options)).await?
        };
        if handle.as_str() != path {
            return Err("unexpected request handle".into());
        }
        let msg = signals.next().await.ok_or("portal disconnected")?;
        let (code, values) = msg.body().deserialize()?;
        response(code, values, picker_title.is_some())
    };
    let reason = tokio::select! {
        biased;
        _ = interrupt => "capture interrupted",
        result = task => return result,
        _ = tokio::time::sleep(Duration::from_secs(120)) => "capture timed out",
    };
    let _ = timeout(
        Duration::from_secs(2),
        request.call::<_, _, ()>("Close", &()),
    )
    .await;
    Err(reason.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn picker_only_accepts_one_local_selection() -> Result<()> {
        let pick = |paths: Vec<&'static str>| -> Result<_> {
            response(
                0,
                HashMap::from([("uris".into(), Value::from(paths).try_into()?)]),
                true,
            )
        };
        assert!(pick(vec![]).is_err());
        assert!(pick(vec!["file:///a", "file:///b"]).is_err());
        assert!(pick(vec!["https://example.org/a"]).is_err());
        assert_eq!(pick(vec!["file:///tmp/a%20b"])?, PathBuf::from("/tmp/a b"));
        Ok(())
    }
    #[test]
    fn reject_denial_and_remote_uris() {
        for code in [0, 1, 2] {
            assert!(response(code, HashMap::new(), false).is_err());
        }
        let input = |uri: &'static str| -> Result<_> {
            response(
                0,
                HashMap::from([("uri".into(), Value::from(uri).try_into()?)]),
                false,
            )
        };
        assert!(input("https://example.org/").is_err());
        assert!(input("file://remote/a").is_err());
        assert_eq!(
            input("file:///tmp/a%20b").ok(),
            Some(PathBuf::from("/tmp/a b"))
        );
    }
}
