//! Sync clipboard RPC client used by the desktop panel/tray and daemon IPC.

use crate::panel;
use ltk_clipboard::{ClipboardRpcRequest, ClipboardRpcResponse, ClipboardService};
use ltk_core::AppPaths;
use ltk_ipc::{send_request, Command as IpcCommand, Response};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::Runtime;

#[derive(Clone)]
pub(crate) enum ClientMode {
    Daemon(PathBuf),
    Local(Arc<ClipboardService>),
}

#[derive(Clone)]
pub(crate) struct ClipboardClient {
    mode: ClientMode,
    runtime: Arc<Runtime>,
}

impl ClipboardClient {
    fn new(mode: ClientMode) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|err| format!("cannot start clipboard client runtime: {err}"))?;
        Ok(Self {
            mode,
            runtime: Arc::new(runtime),
        })
    }

    pub(crate) fn local(service: Arc<ClipboardService>) -> Result<Self, String> {
        Self::new(ClientMode::Local(service))
    }

    pub(crate) fn daemon(socket: PathBuf) -> Result<Self, String> {
        Self::new(ClientMode::Daemon(socket))
    }

    pub(crate) fn call(
        &self,
        request: ClipboardRpcRequest,
    ) -> Result<ClipboardRpcResponse, String> {
        let response = match &self.mode {
            ClientMode::Local(service) => service.handle_request(request),
            ClientMode::Daemon(socket) => {
                let json = serde_json::to_string(&request).map_err(|err| err.to_string())?;
                let envelope = self
                    .runtime
                    .block_on(send_request(
                        socket,
                        IpcCommand::ClipboardCall { request_json: json },
                        10_000,
                    ))
                    .map_err(|err| err.to_string())?;
                match envelope.response {
                    Response::ClipboardData { json } => {
                        serde_json::from_str::<ClipboardRpcResponse>(&json)
                            .map_err(|err| err.to_string())?
                    }
                    Response::Error { code, message } => {
                        return Err(format!("{code}: {message}"));
                    }
                    other => return Err(format!("unexpected daemon response: {other:?}")),
                }
            }
        };
        match response {
            ClipboardRpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
            other => Ok(other),
        }
    }
}

pub(crate) async fn run_panel(launch: crate::PanelLaunch) -> Result<(), String> {
    let action = match launch.action {
        Some(crate::PanelAction::Toggle) => Some("toggle"),
        Some(crate::PanelAction::Previous) => Some("previous"),
        Some(crate::PanelAction::Next) => Some("next"),
        Some(crate::PanelAction::Private) => Some("private"),
        None => None,
    };
    if let Some(action) = action {
        if panel::send_command(action)? {
            return Ok(());
        }
        if !matches!(launch.action, Some(crate::PanelAction::Toggle)) {
            return Err(
                "clipboard panel is not running; start `ltk-clipboard panel` first".to_string(),
            );
        }
    } else if panel::send_command("show")? {
        return Ok(());
    }

    let paths = AppPaths::resolve().map_err(|err| err.to_string())?;
    let policy = crate::load_policy(&paths)?;
    let use_daemon = if launch.standalone || launch.state_dir.is_some() {
        false
    } else if launch.daemon_socket.is_some() {
        true
    } else {
        paths.socket_path().exists()
    };

    let client = if use_daemon {
        let socket = launch.daemon_socket.unwrap_or_else(|| paths.socket_path());
        if !socket.exists() {
            return Err(format!(
                "daemon socket not found at {}; start ltk-daemon or use --standalone",
                socket.display()
            ));
        }
        ClipboardClient::daemon(socket)?
    } else {
        let dir = launch
            .state_dir
            .unwrap_or_else(|| paths.state_dir.join("clipboard"));
        let service = ClipboardService::open_background(&dir, policy.clone())
            .map_err(|err| err.to_string())?;
        ClipboardClient::local(service)?
    };
    tokio::task::block_in_place(|| panel::run(client, launch.no_tray))
}
