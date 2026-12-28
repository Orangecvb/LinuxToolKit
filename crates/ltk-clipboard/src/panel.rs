//! Slint clipboard history panel and StatusNotifierItem tray entry.

use crate::client::ClipboardClient;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ltk_clipboard::{
    ClipboardKind, ClipboardPayload, ClipboardRpcRequest, ClipboardRpcResponse, HistoryQuery,
};
use ltk_clipboard_ui::{ClipboardPanel, ClipboardRow, ClipboardTray};
use ltk_core::AppPaths;
use slint::{
    ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, Timer, TimerMode, VecModel,
    Weak,
};
use std::borrow::Cow;
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

enum ClipCommand {
    Text(String, SyncSender<Result<(), String>>),
    Image {
        width: usize,
        height: usize,
        rgba: Vec<u8>,
        reply: SyncSender<Result<(), String>>,
    },
}

#[derive(Clone)]
struct ClipboardBridge {
    tx: mpsc::Sender<ClipCommand>,
}

impl ClipboardBridge {
    fn spawn() -> Self {
        let (tx, rx) = mpsc::channel::<ClipCommand>();
        thread::spawn(move || {
            let mut clipboard: Option<arboard::Clipboard> = None;
            while let Ok(command) = rx.recv() {
                match command {
                    ClipCommand::Text(text, reply) => {
                        let result = (|| -> Result<(), String> {
                            if clipboard.is_none() {
                                clipboard =
                                    Some(arboard::Clipboard::new().map_err(|err| err.to_string())?);
                            }
                            clipboard
                                .as_mut()
                                .ok_or_else(|| "clipboard unavailable".to_string())?
                                .set_text(text)
                                .map_err(|err| err.to_string())
                        })();
                        let _ = reply.send(result);
                    }
                    ClipCommand::Image {
                        width,
                        height,
                        rgba,
                        reply,
                    } => {
                        let result = (|| -> Result<(), String> {
                            if clipboard.is_none() {
                                clipboard =
                                    Some(arboard::Clipboard::new().map_err(|err| err.to_string())?);
                            }
                            clipboard
                                .as_mut()
                                .ok_or_else(|| "clipboard unavailable".to_string())?
                                .set_image(arboard::ImageData {
                                    width,
                                    height,
                                    bytes: Cow::Owned(rgba),
                                })
                                .map_err(|err| err.to_string())
                        })();
                        let _ = reply.send(result);
                    }
                }
            }
        });
        Self { tx }
    }

    fn set_text(&self, text: String) -> Result<(), String> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ClipCommand::Text(text, reply))
            .map_err(|_| "clipboard writer stopped".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "clipboard write timed out".to_string())?
    }

    fn set_image(&self, width: usize, height: usize, rgba: Vec<u8>) -> Result<(), String> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ClipCommand::Image {
                width,
                height,
                rgba,
                reply,
            })
            .map_err(|_| "clipboard writer stopped".to_string())?;
        rx.recv_timeout(Duration::from_secs(5))
            .map_err(|_| "image clipboard write timed out".to_string())?
    }
}

struct PanelState {
    client: ClipboardClient,
    items: Vec<ltk_clipboard::ClipboardItemSummary>,
    selected_id: Option<u64>,
    private_mode: bool,
    generation: Arc<AtomicU64>,
    preview_in_flight: Arc<AtomicUsize>,
    clipboard: ClipboardBridge,
}

enum PanelCommand {
    Toggle,
    Show,
    Hide,
    Quit,
    Previous,
    Next,
    Private,
    Refresh,
}

struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

const COPY_HINT: &str = "已复制到剪贴板。GNOME Wayland 不提供后台直接粘贴，请切换到目标应用按 Ctrl+V（终端通常为 Ctrl+Shift+V）粘贴。";

fn panel_socket_path() -> Result<PathBuf, String> {
    let paths = AppPaths::resolve().map_err(|err| err.to_string())?;
    ltk_core::paths::ensure_private_dir(&paths.runtime_dir).map_err(|err| err.to_string())?;
    Ok(paths.runtime_dir.join("clipboard-panel.sock"))
}

pub(crate) fn send_command(command: &str) -> Result<bool, String> {
    let path = panel_socket_path()?;
    let Ok(mut stream) = UnixStream::connect(&path) else {
        return Ok(false);
    };
    stream
        .write_all(command.as_bytes())
        .and_then(|_| stream.write_all(b"\n"))
        .map_err(|err| err.to_string())?;
    Ok(true)
}

fn client_error_message(err: &str) -> String {
    if err.contains("frame too large")
        || err.contains("IPC frame")
        || err.contains("clipboard_frame_too_large")
    {
        "条目超过 daemon IPC 1 MiB 上限；请使用 --standalone 打开面板，或通过 CLI 导出/处理该条目"
            .to_string()
    } else {
        err.to_string()
    }
}

fn kind_name(kind: ClipboardKind) -> &'static str {
    match kind {
        ClipboardKind::Text => "text",
        ClipboardKind::Image => "image",
        ClipboardKind::FileRefs => "file_refs",
    }
}

fn format_time(timestamp: u64) -> String {
    chrono::DateTime::<chrono::Local>::from(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(timestamp),
    )
    .format("%m-%d %H:%M")
    .to_string()
}

fn rows_from(items: &[ltk_clipboard::ClipboardItemSummary]) -> Vec<ClipboardRow> {
    items
        .iter()
        .map(|item| ClipboardRow {
            ident: format!("#{}", item.id).into(),
            kind: kind_name(item.kind).into(),
            preview: item.preview.clone().into(),
            label: item.label.clone().unwrap_or_default().into(),
            source: item
                .source_app
                .clone()
                .unwrap_or_else(|| "未知来源".to_string())
                .into(),
            detail: format!("{} · {} B", format_time(item.updated_at), item.byte_len).into(),
            favorite: item.favorite,
        })
        .collect()
}

fn tray_icon() -> Image {
    let mut rgba = vec![0u8; 32 * 32 * 4];
    for y in 4..28 {
        for x in 8..24 {
            let index = (y * 32 + x) * 4;
            if (10..22).contains(&y) && (10..22).contains(&x) {
                rgba[index..index + 4].copy_from_slice(&[245, 245, 245, 255]);
            } else {
                rgba[index..index + 4].copy_from_slice(&[46, 125, 160, 255]);
            }
        }
    }
    Image::from_rgba8(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
        &rgba, 32, 32,
    ))
}

fn clear_selected(ui: &ClipboardPanel) {
    ui.set_selected_kind("".into());
    ui.set_selected_text("".into());
    ui.set_selected_label("".into());
    ui.set_selected_meta("未选择条目".into());
    ui.set_selected_favorite(false);
    ui.set_selected_sensitive(false);
    ui.set_preview_image(Image::default());
}

fn request_preview(
    data_b64: String,
    generation: u64,
    state_generation: Arc<AtomicU64>,
    in_flight: Arc<AtomicUsize>,
    panel: Weak<ClipboardPanel>,
) {
    thread::spawn(move || {
        let _guard = InFlightGuard(in_flight);
        let result = decode_rgba(&data_b64, Some(512), 64 << 20);
        let _ = panel.upgrade_in_event_loop(move |ui| {
            if state_generation.load(Ordering::Acquire) != generation {
                return;
            }
            match result {
                Ok(Some((width, height, rgba))) => {
                    let image = Image::from_rgba8(
                        SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&rgba, width, height),
                    );
                    ui.set_preview_image(image);
                    ui.set_status("图片预览已加载".into());
                }
                Ok(None) => ui.set_status("图片无法生成预览（格式或尺寸不受支持）".into()),
                Err(err) => ui.set_status(format!("图片预览失败：{err}").into()),
            }
        });
    });
}

fn decode_rgba(
    data_b64: &str,
    max_edge: Option<u32>,
    max_alloc: u64,
) -> Result<Option<(u32, u32, Vec<u8>)>, String> {
    let bytes = BASE64
        .decode(data_b64.as_bytes())
        .map_err(|err| format!("invalid image base64: {err}"))?;
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|err| err.to_string())?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(max_alloc);
    reader.limits(limits);
    let decoded = match reader.decode() {
        Ok(image) => image,
        Err(_) => return Ok(None),
    };
    let rgba = match max_edge {
        Some(max_edge) if max_edge < decoded.width().max(decoded.height()) => {
            decoded.thumbnail(max_edge, max_edge).to_rgba8()
        }
        _ => decoded.to_rgba8(),
    };
    Ok(Some((rgba.width(), rgba.height(), rgba.into_raw())))
}

fn refresh_panel(state: &Rc<RefCell<PanelState>>, ui: &ClipboardPanel, status: Option<String>) {
    let query = HistoryQuery {
        query: ui.get_search_text().to_string(),
        kind: match ui.get_kind_filter() {
            1 => Some(ClipboardKind::Text),
            2 => Some(ClipboardKind::Image),
            3 => Some(ClipboardKind::FileRefs),
            _ => None,
        },
        favorites_only: ui.get_favorites_only(),
        recycle_bin: ui.get_recycle_mode(),
        regex: ui.get_regex_mode(),
        limit: 100,
        ..HistoryQuery::default()
    };
    let client = state.borrow().client.clone();
    let private_mode = state.borrow().private_mode;
    let result = client.call(ClipboardRpcRequest::Search { query });
    match result {
        Ok(ClipboardRpcResponse::History(history)) => {
            state.borrow_mut().items = history.items.clone();
            let rows = rows_from(&history.items);
            ui.set_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
            if history.items.is_empty() {
                state.borrow_mut().selected_id = None;
                ui.set_selected_index(-1);
                clear_selected(ui);
                ui.set_status(
                    status
                        .unwrap_or_else(|| {
                            if private_mode {
                                "私密模式已开启：历史已隐藏".to_string()
                            } else {
                                "没有匹配的历史条目".to_string()
                            }
                        })
                        .into(),
                );
            } else {
                let current = ui.get_selected_index();
                let index = current.clamp(0, history.items.len() as i32 - 1);
                ui.set_selected_index(index);
                load_selected(state, ui, index as usize);
                if let Some(status) = status {
                    ui.set_status(status.into());
                } else if private_mode {
                    ui.set_status("私密模式已开启：历史已隐藏".into());
                } else {
                    ui.set_status(format!("共 {} 条匹配记录", history.total_matched).into());
                }
            }
        }
        Ok(_) => ui.set_status("搜索返回了意外响应".into()),
        Err(err) => ui.set_status(format!("搜索失败：{err}").into()),
    }
}

fn load_selected(state: &Rc<RefCell<PanelState>>, ui: &ClipboardPanel, index: usize) {
    let summary = match state.borrow().items.get(index).cloned() {
        Some(summary) => summary,
        None => {
            state.borrow_mut().selected_id = None;
            clear_selected(ui);
            return;
        }
    };
    let client = state.borrow().client.clone();
    let generation = state
        .borrow()
        .generation
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    match client.call(ClipboardRpcRequest::GetItem {
        id: summary.id,
        include_sensitive: false,
    }) {
        Ok(ClipboardRpcResponse::Item(item)) => {
            state.borrow_mut().selected_id = Some(item.id);
            ui.set_selected_index(index as i32);
            ui.set_selected_kind(kind_name(item.kind).into());
            ui.set_selected_label(item.label.clone().unwrap_or_default().into());
            ui.set_selected_favorite(item.favorite);
            ui.set_selected_sensitive(item.is_sensitive);
            ui.set_selected_meta(
                format!(
                    "#{} · {} · 来源 {} · 更新 {} · {} 字节",
                    item.id,
                    kind_name(item.kind),
                    item.source_app.as_deref().unwrap_or("未知"),
                    format_time(item.updated_at),
                    item.byte_size()
                )
                .into(),
            );
            ui.set_preview_image(Image::default());
            match &item.payload {
                ClipboardPayload::Text { text, .. } => {
                    if item.is_sensitive {
                        ui.set_selected_text("[敏感内容已隐藏]".into());
                    } else {
                        ui.set_selected_text(text.as_str().into());
                    }
                }
                ClipboardPayload::FileRefs { paths, uris } => {
                    let value = if !paths.is_empty() {
                        paths.join("\n")
                    } else {
                        uris.join("\n")
                    };
                    ui.set_selected_text(value.into());
                }
                ClipboardPayload::Image { data_b64, .. } => {
                    ui.set_selected_text(String::new().into());
                    if !item.is_sensitive {
                        let generation_arc = state.borrow().generation.clone();
                        let in_flight = state.borrow().preview_in_flight.clone();
                        if in_flight.load(Ordering::Acquire) >= 2 {
                            ui.set_status("图片预览繁忙，请稍后重试".into());
                        } else {
                            in_flight.fetch_add(1, Ordering::AcqRel);
                            request_preview(
                                data_b64.clone(),
                                generation,
                                generation_arc,
                                in_flight,
                                ui.as_weak(),
                            );
                        }
                    }
                }
            }
        }
        Ok(_) => ui.set_status("条目读取返回了意外响应".into()),
        Err(err) => ui.set_status(format!("读取条目失败：{}", client_error_message(&err)).into()),
    }
}

fn selected_id(state: &Rc<RefCell<PanelState>>) -> Option<u64> {
    state.borrow().selected_id
}

fn set_status(ui: &ClipboardPanel, message: impl Into<String>) {
    ui.set_status(message.into().into());
}

fn toggle_private_mode(
    state: &Rc<RefCell<PanelState>>,
    panel: Weak<ClipboardPanel>,
    tray: Weak<ClipboardTray>,
) {
    let Some(ui) = panel.upgrade() else {
        return;
    };
    let enable = !state.borrow().private_mode;
    let client = state.borrow().client.clone();
    match client.call(ClipboardRpcRequest::SetPrivateMode { enabled: enable }) {
        Ok(_) => {
            state.borrow_mut().private_mode = enable;
            ui.set_private_mode(enable);
            if let Some(tray) = tray.upgrade() {
                tray.set_private_label(
                    if enable {
                        "退出私密模式"
                    } else {
                        "进入私密模式"
                    }
                    .into(),
                );
            }
            refresh_panel(
                state,
                &ui,
                Some(if enable {
                    "私密模式已开启：暂停采集并隐藏历史".to_string()
                } else {
                    "私密模式已关闭".to_string()
                }),
            );
        }
        Err(err) => set_status(&ui, format!("切换私密模式失败：{err}")),
    }
}

fn copy_selected(state: &Rc<RefCell<PanelState>>, ui: &ClipboardPanel) {
    if ui.get_recycle_mode() {
        set_status(ui, "请先从回收站还原条目");
        return;
    }
    let Some(id) = selected_id(state) else {
        set_status(ui, "请选择一条历史记录");
        return;
    };
    let client = state.borrow().client.clone();
    let clipboard = state.borrow().clipboard.clone();
    match client.call(ClipboardRpcRequest::GetItem {
        id,
        include_sensitive: false,
    }) {
        Ok(ClipboardRpcResponse::Item(item)) => {
            if item.is_sensitive {
                set_status(ui, "敏感条目默认不可复制");
                return;
            }
            let result = match &item.payload {
                ClipboardPayload::Text { text, .. } => Some(clipboard.set_text(text.clone())),
                ClipboardPayload::FileRefs { paths, uris } => {
                    match client.call(ClipboardRpcRequest::CopyBack {
                        id,
                        allow_sensitive: false,
                    }) {
                        Ok(ClipboardRpcResponse::Ok { message }) => {
                            set_status(
                                ui,
                                if message.contains("plain text fallback") {
                                    "已复制文件路径文本，可在目标应用粘贴。"
                                } else {
                                    "已复制文件链接，可在支持文件链接的应用粘贴。"
                                },
                            );
                            return;
                        }
                        Ok(_) => {}
                        Err(err) if err.starts_with("backend_unavailable:") => {}
                        Err(err) => {
                            set_status(ui, format!("复制失败：{}", client_error_message(&err)));
                            return;
                        }
                    }
                    let value = if !paths.is_empty() {
                        paths.join("\n")
                    } else {
                        uris.join("\n")
                    };
                    match clipboard.set_text(value) {
                        Ok(()) => set_status(ui, "当前桌面仅支持复制文件路径文本。"),
                        Err(err) => set_status(ui, format!("复制失败：{err}")),
                    }
                    None
                }
                ClipboardPayload::Image { data_b64, .. } => {
                    let data_b64 = data_b64.clone();
                    let clipboard_worker = clipboard.clone();
                    let panel = ui.as_weak();
                    set_status(ui, "正在解码图片并复制…");
                    thread::spawn(move || {
                        let result = match decode_rgba(&data_b64, None, 64 << 20) {
                            Ok(Some((width, height, rgba))) => {
                                clipboard_worker.set_image(width as usize, height as usize, rgba)
                            }
                            Ok(None) => Err("图片格式或尺寸不支持复制".to_string()),
                            Err(err) => Err(err),
                        };
                        let _ = panel.upgrade_in_event_loop(move |ui| match result {
                            Ok(()) => set_status(&ui, COPY_HINT),
                            Err(err) => set_status(&ui, format!("复制失败：{err}")),
                        });
                    });
                    None
                }
            };
            if let Some(result) = result {
                match result {
                    Ok(()) => set_status(ui, COPY_HINT),
                    Err(err) => set_status(ui, format!("复制失败：{err}")),
                }
            }
        }
        Ok(_) => set_status(ui, "复制返回了意外响应"),
        Err(err) => set_status(ui, format!("读取条目失败：{}", client_error_message(&err))),
    }
}

fn select_relative(state: &Rc<RefCell<PanelState>>, ui: &ClipboardPanel, delta: i32) {
    let len = state.borrow().items.len() as i32;
    if len == 0 {
        return;
    }
    let current = ui.get_selected_index().clamp(0, len - 1);
    let next = (current + delta).rem_euclid(len);
    ui.set_selected_index(next);
    load_selected(state, ui, next as usize);
}

fn build_ui(
    state: Rc<RefCell<PanelState>>,
    ui: &ClipboardPanel,
    tray: Option<&ClipboardTray>,
) -> Weak<ClipboardTray> {
    let tray_weak = tray.map(|tray| tray.as_weak()).unwrap_or_default();
    let weak = ui.as_weak();
    let state_search = state.clone();
    ui.on_search(move || {
        if let Some(ui) = weak.upgrade() {
            refresh_panel(&state_search, &ui, None);
        }
    });
    let weak = ui.as_weak();
    let state_select = state.clone();
    ui.on_select_index(move |index| {
        if let Some(ui) = weak.upgrade() {
            load_selected(&state_select, &ui, index.max(0) as usize);
        }
    });
    let weak = ui.as_weak();
    let state_prev = state.clone();
    ui.on_select_prev(move || {
        if let Some(ui) = weak.upgrade() {
            select_relative(&state_prev, &ui, -1);
        }
    });
    let weak = ui.as_weak();
    let state_next = state.clone();
    ui.on_select_next(move || {
        if let Some(ui) = weak.upgrade() {
            select_relative(&state_next, &ui, 1);
        }
    });
    let weak = ui.as_weak();
    let state_copy = state.clone();
    ui.on_copy_selected(move || {
        if let Some(ui) = weak.upgrade() {
            copy_selected(&state_copy, &ui);
        }
    });
    let weak = ui.as_weak();
    let state_favorite = state.clone();
    ui.on_toggle_favorite(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let Some(id) = selected_id(&state_favorite) else {
            set_status(&ui, "请选择一条历史记录");
            return;
        };
        let favorite = !ui.get_selected_favorite();
        let client = state_favorite.borrow().client.clone();
        match client.call(ClipboardRpcRequest::SetFavorite { id, favorite }) {
            Ok(_) => refresh_panel(&state_favorite, &ui, Some("置顶状态已更新".to_string())),
            Err(err) => set_status(&ui, format!("置顶失败：{err}")),
        }
    });
    let weak = ui.as_weak();
    let state_save_text = state.clone();
    ui.on_save_text(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let Some(id) = selected_id(&state_save_text) else {
            set_status(&ui, "请选择一条文本记录");
            return;
        };
        if ui.get_selected_kind() != "text" {
            set_status(&ui, "只有文本条目可以编辑");
            return;
        }
        if ui.get_selected_sensitive() {
            set_status(&ui, "敏感条目默认不可编辑");
            return;
        }
        let text = ui.get_selected_text().to_string();
        let client = state_save_text.borrow().client.clone();
        match client.call(ClipboardRpcRequest::UpdateText { id, text }) {
            Ok(_) => refresh_panel(&state_save_text, &ui, Some("文本已保存".to_string())),
            Err(err) => set_status(&ui, format!("保存失败：{}", client_error_message(&err))),
        }
    });
    let weak = ui.as_weak();
    let state_save_label = state.clone();
    ui.on_save_label(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let Some(id) = selected_id(&state_save_label) else {
            set_status(&ui, "请选择一条历史记录");
            return;
        };
        let label = ui.get_selected_label().to_string();
        let label = if label.trim().is_empty() {
            None
        } else {
            Some(label)
        };
        let client = state_save_label.borrow().client.clone();
        match client.call(ClipboardRpcRequest::SetLabel { id, label }) {
            Ok(_) => refresh_panel(&state_save_label, &ui, Some("标签已保存".to_string())),
            Err(err) => set_status(&ui, format!("标签保存失败：{err}")),
        }
    });
    let weak = ui.as_weak();
    let state_delete = state.clone();
    ui.on_delete_selected(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let Some(id) = selected_id(&state_delete) else {
            set_status(&ui, "请选择一条历史记录");
            return;
        };
        let client = state_delete.borrow().client.clone();
        match client.call(ClipboardRpcRequest::Delete { id }) {
            Ok(_) => refresh_panel(&state_delete, &ui, Some("已移入回收站".to_string())),
            Err(err) => set_status(&ui, format!("删除失败：{err}")),
        }
    });
    let weak = ui.as_weak();
    let state_restore = state.clone();
    ui.on_restore_selected(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let Some(id) = selected_id(&state_restore) else {
            set_status(&ui, "请选择要还原的条目");
            return;
        };
        let client = state_restore.borrow().client.clone();
        match client.call(ClipboardRpcRequest::Restore { id }) {
            Ok(_) => refresh_panel(&state_restore, &ui, Some("条目已还原到历史".into())),
            Err(err) => set_status(&ui, format!("还原失败：{}", client_error_message(&err))),
        }
    });
    let weak = ui.as_weak();
    let state_clear = state.clone();
    ui.on_clear_history(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let client = state_clear.borrow().client.clone();
        match client.call(ClipboardRpcRequest::ClearAll {
            include_favorites: false,
            rotate_key: false,
        }) {
            Ok(ClipboardRpcResponse::Count { count, .. }) => refresh_panel(
                &state_clear,
                &ui,
                Some(format!("已清空 {count} 条非收藏记录")),
            ),
            Ok(_) => set_status(&ui, "清空返回了意外响应"),
            Err(err) => set_status(&ui, format!("清空失败：{err}")),
        }
    });
    let weak = ui.as_weak();
    let state_private = state.clone();
    let tray_for_panel = tray_weak.clone();
    ui.on_toggle_private(move || {
        toggle_private_mode(&state_private, weak.clone(), tray_for_panel.clone());
    });
    let weak = ui.as_weak();
    let state_import = state.clone();
    ui.on_import_history(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let path = ui.get_import_path().to_string();
        if path.trim().is_empty() {
            set_status(&ui, "请输入导入 JSON 路径");
            return;
        }
        let client = state_import.borrow().client.clone();
        match client.call(ClipboardRpcRequest::Import {
            input_path: PathBuf::from(path),
            include_sensitive: false,
        }) {
            Ok(ClipboardRpcResponse::Count { count, .. }) => {
                refresh_panel(&state_import, &ui, Some(format!("已导入 {count} 条记录")))
            }
            Ok(_) => set_status(&ui, "导入返回了意外响应"),
            Err(err) => set_status(&ui, format!("导入失败：{}", client_error_message(&err))),
        }
    });
    let weak = ui.as_weak();
    let state_export = state.clone();
    ui.on_export_history(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let path = ui.get_export_path().to_string();
        if path.trim().is_empty() {
            set_status(&ui, "请输入导出 JSON 路径");
            return;
        }
        let client = state_export.borrow().client.clone();
        match client.call(ClipboardRpcRequest::Export {
            output_path: PathBuf::from(path),
            include_sensitive: false,
            include_deleted: false,
        }) {
            Ok(ClipboardRpcResponse::Count { count, .. }) => {
                set_status(&ui, format!("已导出 {count} 条记录（私有 0600）"))
            }
            Ok(_) => set_status(&ui, "导出返回了意外响应"),
            Err(err) => set_status(&ui, format!("导出失败：{}", client_error_message(&err))),
        }
    });
    tray_weak
}

pub(crate) fn run(client: ClipboardClient, no_tray: bool) -> Result<(), String> {
    if send_command("show")? {
        return Ok(());
    }
    let ui = ClipboardPanel::new().map_err(|err| err.to_string())?;
    let tray = if no_tray {
        None
    } else {
        let tray = ClipboardTray::new().map_err(|err| err.to_string())?;
        tray.set_tray_icon(tray_icon());
        Some(tray)
    };
    let private_mode = match client.call(ClipboardRpcRequest::Health) {
        Ok(ClipboardRpcResponse::Health(health)) => health.private_mode,
        _ => false,
    };
    let state = Rc::new(RefCell::new(PanelState {
        client: client.clone(),
        items: Vec::new(),
        selected_id: None,
        private_mode,
        generation: Arc::new(AtomicU64::new(0)),
        preview_in_flight: Arc::new(AtomicUsize::new(0)),
        clipboard: ClipboardBridge::spawn(),
    }));
    ui.set_private_mode(private_mode);
    if let Some(tray) = &tray {
        tray.set_private_label(
            if private_mode {
                "退出私密模式"
            } else {
                "进入私密模式"
            }
            .into(),
        );
    }
    let tray_weak = build_ui(state.clone(), &ui, tray.as_ref());
    let visible = Arc::new(AtomicBool::new(true));
    let visible_close = visible.clone();
    let no_tray_close = no_tray;
    ui.window().on_close_requested(move || {
        if no_tray_close {
            let _ = slint::quit_event_loop();
        } else {
            visible_close.store(false, Ordering::Release);
        }
        slint::CloseRequestResponse::HideWindow
    });
    let visible_esc = visible.clone();
    let ui_esc = ui.as_weak();
    ui.on_close_panel(move || {
        if no_tray_close {
            let _ = slint::quit_event_loop();
        } else {
            visible_esc.store(false, Ordering::Release);
            if let Some(ui) = ui_esc.upgrade() {
                let _ = ui.hide();
            }
        }
    });

    let (cmd_tx, cmd_rx) = mpsc::channel::<PanelCommand>();
    if let Some(tray) = &tray {
        let tx = cmd_tx.clone();
        tray.on_toggle_panel(move || {
            let _ = tx.send(PanelCommand::Toggle);
        });
        let tx = cmd_tx.clone();
        tray.on_toggle_private(move || {
            let _ = tx.send(PanelCommand::Private);
        });
        let tx = cmd_tx.clone();
        tray.on_quit(move || {
            let _ = tx.send(PanelCommand::Quit);
        });
    }

    let listener = panel_socket_path()
        .ok()
        .and_then(|path| match UnixListener::bind(&path) {
            Ok(listener) => {
                if let Err(err) =
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                {
                    eprintln!(
                        "warning: failed to restrict panel socket permissions at {}: {err}",
                        path.display()
                    );
                    let _ = std::fs::remove_file(&path);
                    return None;
                }
                Some((path, listener))
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                if UnixStream::connect(&path).is_ok() {
                    return None;
                }
                match std::fs::symlink_metadata(&path) {
                    Ok(meta) if meta.file_type().is_socket() => {
                        if std::fs::remove_file(&path).is_err() {
                            return None;
                        }
                    }
                    _ => return None,
                }
                let listener = UnixListener::bind(&path).ok()?;
                if let Err(err) =
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                {
                    eprintln!(
                        "warning: failed to restrict panel socket permissions at {}: {err}",
                        path.display()
                    );
                    let _ = std::fs::remove_file(&path);
                    return None;
                }
                Some((path, listener))
            }
            Err(_) => None,
        });
    if let Some((socket_path, listener)) = listener {
        let tx = cmd_tx.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .is_err()
                {
                    continue;
                }
                let mut line = String::new();
                if BufReader::new(stream.take(256))
                    .read_line(&mut line)
                    .is_err()
                {
                    continue;
                }
                let (command, quit) = match line.trim() {
                    "toggle" => (Some(PanelCommand::Toggle), false),
                    "show" => (Some(PanelCommand::Show), false),
                    "hide" => (Some(PanelCommand::Hide), false),
                    "quit" => (Some(PanelCommand::Quit), true),
                    "previous" => (Some(PanelCommand::Previous), false),
                    "next" => (Some(PanelCommand::Next), false),
                    "private" => (Some(PanelCommand::Private), false),
                    "refresh" => (Some(PanelCommand::Refresh), false),
                    _ => (None, false),
                };
                if let Some(command) = command {
                    let _ = tx.send(command);
                }
                if quit {
                    break;
                }
            }
            let _ = std::fs::remove_file(socket_path);
        });
    }

    let cmd_rx = Arc::new(Mutex::new(cmd_rx));
    let cmd_state = state.clone();
    let cmd_ui = ui.as_weak();
    let cmd_tray = tray_weak.clone();
    let cmd_visible = visible.clone();
    let timer = Timer::default();
    timer.start(TimerMode::Repeated, Duration::from_millis(80), move || {
        let Some(ui) = cmd_ui.upgrade() else {
            return;
        };
        let Ok(rx) = cmd_rx.lock() else {
            return;
        };
        while let Ok(command) = rx.try_recv() {
            match command {
                PanelCommand::Toggle => {
                    let show = !cmd_visible.load(Ordering::Acquire);
                    cmd_visible.store(show, Ordering::Release);
                    if show {
                        let _ = ui.show();
                    } else {
                        let _ = ui.hide();
                    }
                }
                PanelCommand::Show => {
                    cmd_visible.store(true, Ordering::Release);
                    let _ = ui.show();
                }
                PanelCommand::Hide => {
                    cmd_visible.store(false, Ordering::Release);
                    let _ = ui.hide();
                }
                PanelCommand::Quit => {
                    let _ = slint::quit_event_loop();
                }
                PanelCommand::Previous => select_relative(&cmd_state, &ui, -1),
                PanelCommand::Next => select_relative(&cmd_state, &ui, 1),
                PanelCommand::Private => {
                    toggle_private_mode(&cmd_state, ui.as_weak(), cmd_tray.clone());
                }
                PanelCommand::Refresh => refresh_panel(&cmd_state, &ui, None),
            }
        }
    });

    refresh_panel(&state, &ui, None);
    ui.show().map_err(|err| err.to_string())?;
    ui.invoke_focus_list();
    if tray.is_some() {
        slint::run_event_loop_until_quit().map_err(|err| err.to_string())?;
        let _ = ui.hide();
    } else {
        ui.run().map_err(|err| err.to_string())?;
    }
    drop(timer);
    if let Ok(path) = panel_socket_path() {
        let _ = std::fs::remove_file(path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static CLIP_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn clipboard_bridge_sets_text_when_display_is_available() -> Result<(), String> {
        if std::env::var_os("DISPLAY").is_none() {
            return Ok(());
        }
        let _guard = CLIP_LOCK
            .lock()
            .map_err(|_| "clipboard test lock poisoned".to_string())?;
        let bridge = ClipboardBridge::spawn();
        let expected = format!("ltk-clipboard-bridge-test-{}", std::process::id());
        bridge.set_text(expected.clone())?;
        let mut reader = arboard::Clipboard::new().map_err(|err| err.to_string())?;
        let actual = reader.get_text().map_err(|err| err.to_string())?;
        assert_eq!(actual, expected);
        Ok(())
    }

    #[test]
    fn clipboard_bridge_sets_image_when_display_is_available() -> Result<(), String> {
        if std::env::var_os("DISPLAY").is_none() {
            return Ok(());
        }
        let _guard = CLIP_LOCK
            .lock()
            .map_err(|_| "clipboard test lock poisoned".to_string())?;
        let bridge = ClipboardBridge::spawn();
        let rgba = vec![
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255,
        ];
        bridge.set_image(2, 2, rgba)?;
        let mut reader = arboard::Clipboard::new().map_err(|err| err.to_string())?;
        let image = reader.get_image().map_err(|err| err.to_string())?;
        assert_eq!((image.width, image.height), (2, 2));
        Ok(())
    }

    #[test]
    fn tray_icon_is_non_empty_rgba() {
        let icon = tray_icon();
        let size = icon.size();
        assert_eq!((size.width, size.height), (32, 32));
    }
}
