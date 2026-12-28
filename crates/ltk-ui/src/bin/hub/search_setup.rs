// SPDX-License-Identifier: GPL-3.0-only
use super::{AppConfig, ConfigStore, HubWindow};
use ltk_core::{read_file_bounded_nofollow, ModuleState, SingleInstanceLock};
use ltk_ipc::{send_request, Command, Response};
use slint::ComponentHandle;
use std::{
    path::{Path, PathBuf},
    rc::Rc,
};

pub(super) fn update_config(
    store: &ConfigStore,
    runtime: &Path,
    op: impl FnOnce(&mut AppConfig) -> Result<(), String>,
) -> Result<AppConfig, String> {
    let _lock = SingleInstanceLock::acquire(runtime.join("config-edit.lock"))
        .map_err(|_| "配置暂不可写，请刷新后重试。".to_string())?;
    let read = || {
        read_file_bounded_nofollow(store.path(), ltk_core::config::MAX_CONFIG_BYTES)
            .map_err(|_| "无法读取配置。".to_string())
    };
    let before = read()?;
    let mut cfg = store
        .load()
        .map_err(|_| "配置无法读取或校验失败。".to_string())?
        .config;
    op(&mut cfg)?;
    if read()? != before {
        return Err("配置已被其他程序修改，请重新读取后操作。".into());
    }
    store.save(&cfg).map_err(|_| "配置保存失败。".to_string())?;
    Ok(cfg)
}

fn chosen_dir(raw: &str) -> Result<String, String> {
    let path = Path::new(raw.trim());
    if !path.is_absolute() || raw.contains('\0') {
        return Err("请填写本地目录的绝对路径。".into());
    }
    let path = std::fs::canonicalize(path).map_err(|_| "目录不存在或无法访问。".to_string())?;
    if !path.is_dir()
        || path == Path::new("/")
        || ["/proc", "/sys", "/dev", "/run"]
            .iter()
            .any(|p| path.starts_with(p))
    {
        return Err("请选择普通本地目录，不能授权系统根目录或设备目录。".into());
    }
    path.into_os_string()
        .into_string()
        .map_err(|_| "目录路径无法无损编码。".into())
}

fn append_root(cfg: &mut AppConfig, candidate: &str) -> Result<(), String> {
    if chosen_dir(candidate)? != candidate {
        return Err("目录位置已变化，请重新核对授权。".into());
    }
    let policy = ltk_search::SearchPolicy::from_roots(vec![PathBuf::from(candidate)], &cfg.privacy);
    policy
        .validate_authorized(Path::new(candidate))
        .map_err(|_| "目录被隐私规则或网络挂载规则拒绝。".to_string())?;
    if !cfg
        .search
        .authorized_roots
        .iter()
        .any(|root| root == candidate)
    {
        cfg.search.authorized_roots.push(candidate.to_string());
    }
    Ok(())
}

fn refresh(window: &HubWindow, store: &ConfigStore) {
    match store.load() {
        Ok(report) => {
            window.set_setup_roots(report.config.search.authorized_roots.join("\n").into())
        }
        Err(_) => {
            window.set_setup_roots("无法读取配置".into());
            window.set_setup_note("配置无法读取，未改变授权。".into());
        }
    }
}

async fn rpc(socket: &Path, command: Command) -> Result<Response, String> {
    let reply = send_request(socket, command, 20_000)
        .await
        .map_err(|_| "无法连接当前守护进程，请启动对应配置的守护进程后重试。".to_string())?;
    match reply.response {
        Response::Error { .. } => Err("守护进程拒绝操作；请检查搜索模块状态。".into()),
        response => Ok(response),
    }
}

async fn apply(socket: &Path, config: AppConfig) -> Result<String, String> {
    let policy = ltk_search::SearchPolicy::from_roots(
        config
            .search
            .authorized_roots
            .iter()
            .map(PathBuf::from)
            .collect(),
        &config.privacy,
    );
    let Response::Status { modules, .. } = rpc(socket, Command::GetStatus).await? else {
        return Err("无法验证模块状态。".into());
    };
    let running = |id: &str| {
        modules
            .iter()
            .any(|m| m.descriptor.id == id && m.state == ModuleState::Running)
    };
    let started = |r| {
        if matches!(r, Response::Ok { .. }) {
            Ok(())
        } else {
            Err("未能确认搜索模块状态。".to_string())
        }
    };
    if !running("core.health") {
        started(
            rpc(
                socket,
                Command::StartModule {
                    module_id: "core.health".into(),
                },
            )
            .await?,
        )?;
    }
    if running("search.index") {
        started(
            rpc(
                socket,
                Command::StopModule {
                    module_id: "search.index".into(),
                },
            )
            .await?,
        )?;
    }
    started(
        rpc(
            socket,
            Command::StartModule {
                module_id: "search.index".into(),
            },
        )
        .await?,
    )?;
    let Response::SearchData { json } = rpc(socket, Command::GetSearchHealth).await? else {
        return Err("模块已启动，但无法确认授权实际生效。".into());
    };
    let health: ltk_search::index::IndexHealthStatus = serde_json::from_str(&json)
        .map_err(|_| "模块已启动，但无法确认授权实际生效。".to_string())?;
    let actual: std::collections::BTreeSet<_> = health
        .root_states
        .iter()
        .map(|(p, _)| p.to_string_lossy().into_owned())
        .collect();
    let expected: std::collections::BTreeSet<_> = policy
        .authorized_roots
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    if actual != expected || health.policy_fingerprint != policy.fingerprint() {
        return Err("模块已启动，但实际授权与当前配置不一致，请检查守护进程配置或版本。".into());
    }
    if !matches!(health.state, ltk_search::index::IndexHealthState::Healthy) {
        return Ok("授权目录已匹配；索引仍未完全就绪，请检查搜索健康状态。".into());
    }
    Ok("搜索已启动，实际授权目录与保存配置一致。".into())
}

pub(super) fn wire(
    window: &HubWindow,
    store: Rc<ConfigStore>,
    socket: PathBuf,
    runtime: PathBuf,
    managed_config: bool,
    state: Rc<std::cell::RefCell<AppConfig>>,
) {
    if !managed_config {
        window.set_setup_roots("自定义配置路径：不支持从此页管理授权；请使用 --portable。".into());
        window.set_setup_note("请使用对应 portable 配置，当前页面不会修改其他授权。".into());
        return;
    }
    refresh(window, &store);
    let weak = window.as_weak();
    window.on_setup_prepare(move || {
        if let Some(win) = weak.upgrade() {
            match chosen_dir(win.get_setup_input().as_str()) {
                Ok(p) => {
                    win.set_setup_pending(p.into());
                    win.set_setup_note(
                        "请核对解析后的目录并确认，仅追加此目录，不自动扫描。".into(),
                    );
                }
                Err(err) => {
                    win.set_setup_pending("".into());
                    win.set_setup_note(err.into());
                }
            }
        }
    });
    let weak = window.as_weak();
    window.on_setup_cancel(move || {
        if let Some(win) = weak.upgrade() {
            win.set_setup_pending("".into());
            win.set_setup_note("已取消，未改变授权。".into());
        }
    });
    let weak = window.as_weak();
    let store_ref = Rc::clone(&store);
    window.on_setup_save(move || {
        if let Some(win) = weak.upgrade() {
            let path = win.get_setup_pending().to_string();
            if path.is_empty() {
                return;
            }
            match update_config(&store_ref, &runtime, |cfg| append_root(cfg, &path)) {
                Ok(cfg) => {
                    *state.borrow_mut() = cfg;
                    win.set_setup_pending("".into());
                    win.set_setup_input("".into());
                    refresh(&win, &store_ref);
                    win.set_setup_note(
                        "授权已保存。请点击应用搜索设置，使守护进程重新读取。".into(),
                    );
                }
                Err(err) => win.set_setup_note(err.into()),
            }
        }
    });
    let weak = window.as_weak();
    window.on_setup_apply(move || {
        let Some(win) = weak.upgrade() else {
            return;
        };
        if win.get_operation_busy() {
            return;
        }
        let roots = match store.load() {
            Ok(r) => r.config,
            Err(_) => {
                win.set_setup_note("配置无法读取，未启动搜索模块。".into());
                return;
            }
        };
        let sock = socket.clone();
        win.set_setup_note("正在应用搜索配置…".into());
        super::background(
            &win,
            move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "无法启动模块请求。".to_string())
                    .and_then(|runtime| runtime.block_on(apply(&sock, roots)));
                Ok(result)
            },
            |win, result| win.set_setup_note(result.unwrap_or_else(|e| e).into()),
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_preserves_config_and_rejects_writer_conflict() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!(
            "ltk-auth-{}",
            ltk_core::random_hex_id().map_err(|e| e.to_string())?
        ));
        std::fs::create_dir(&root).map_err(|e| e.to_string())?;
        let result = (|| {
            let path = chosen_dir(root.to_str().ok_or("path encoding")?)?;
            let runtime = root.join("runtime");
            let store = ConfigStore::new(root.join("config.toml"));
            let mut cfg = AppConfig::default();
            cfg.general.theme = "dark".into();
            cfg.search
                .authorized_roots
                .push("/existing-explicit".into());
            store.save(&cfg).map_err(|e| e.to_string())?;
            let next = update_config(&store, &runtime, |cfg| append_root(cfg, &path))?;
            assert_eq!(next.general.theme, "dark");
            assert_eq!(
                next.search.authorized_roots,
                vec!["/existing-explicit".to_string(), path.clone()]
            );
            assert_eq!(
                update_config(&store, &runtime, |cfg| append_root(cfg, &path))?,
                next
            );
            {
                let _lock = SingleInstanceLock::acquire(runtime.join("config-edit.lock"))
                    .map_err(|e| e.to_string())?;
                assert!(update_config(&store, &runtime, |_| Ok(())).is_err());
                use std::os::unix::fs::PermissionsExt;
                let unrelated = root.join("other-profile");
                std::fs::create_dir(&unrelated).map_err(|e| e.to_string())?;
                std::fs::set_permissions(&unrelated, std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| e.to_string())?;
                let other = ConfigStore::new(unrelated.join("user.toml"));
                assert!(update_config(&other, &runtime, |_| Ok(())).is_err());
                assert_eq!(
                    std::fs::metadata(&unrelated)
                        .map_err(|e| e.to_string())?
                        .permissions()
                        .mode()
                        & 0o777,
                    0o755
                );
                assert!(!other.path().exists());
            }
            assert!(chosen_dir("/").is_err());
            assert!(chosen_dir("relative").is_err());
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(root);
        result
    }
}
