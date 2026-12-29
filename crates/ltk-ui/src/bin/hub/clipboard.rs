// SPDX-License-Identifier: GPL-3.0-only
//! Connect the Hub to its daemon's clipboard API; never open a second store.
use super::{ClipRowData, HubWindow};
use base64::Engine as _;
use ltk_clipboard::{
    ClipboardItemSummary, ClipboardKind, ClipboardRpcRequest, ClipboardRpcResponse, HistoryQuery,
    HistorySearchResult,
};
use ltk_ipc::{send_request, Command, Response};
use slint::{
    ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel,
};
use std::path::{Path, PathBuf};

const PAGE_SIZE: usize = 20;
const CLIPBOARD_TAB: i32 = 3;

fn query(text: String, regex: bool, filter: i32, offset: usize) -> HistoryQuery {
    HistoryQuery {
        query: text,
        regex,
        kind: match filter {
            1 => Some(ClipboardKind::Text),
            2 => Some(ClipboardKind::Image),
            3 => Some(ClipboardKind::FileRefs),
            _ => None,
        },
        favorites_only: filter == 4,
        recycle_bin: filter == 5,
        offset: offset.min(ltk_clipboard::types::MAX_QUERY_OFFSET),
        limit: PAGE_SIZE,
    }
}

fn row(item: ClipboardItemSummary) -> ClipRowData {
    let kind = match item.kind {
        ClipboardKind::Text => "文本",
        ClipboardKind::Image => "图片",
        ClipboardKind::FileRefs => "文件",
    };
    let (preview, meta) = if item.is_sensitive {
        // The server already redacts previews. Don't trust a label or preview from
        // any IPC reply to tell us how to display a sensitive item.
        ("[敏感内容已隐藏]".to_string(), String::new())
    } else {
        (item.preview, format!("{} 字节", item.byte_len))
    };
    ClipRowData {
        id: item.id.to_string().into(),
        kind: kind.into(),
        preview: preview.into(),
        meta: meta.into(),
        favorite: item.favorite,
        sensitive: item.is_sensitive,
        deleted: item.deleted_at.is_some(),
    }
}

fn parse_id(id: &str) -> Option<u64> {
    id.parse::<u64>().ok().filter(|value| *value > 0)
}

async fn request(
    socket: &Path,
    req: ClipboardRpcRequest,
) -> Result<ClipboardRpcResponse, &'static str> {
    let request_json = serde_json::to_string(&req).map_err(|_| "无法编码剪贴板请求。")?;
    let reply = send_request(socket, Command::ClipboardCall { request_json }, 3_500)
        .await
        .map_err(|_| "无法连接当前配置的剪贴板服务，请确认守护进程已运行。")?;
    let response = match reply.response {
        Response::ClipboardData { json } => serde_json::from_str::<ClipboardRpcResponse>(&json)
            .map_err(|_| "无法读取剪贴板服务响应。")?,
        Response::Error { code, .. } if code == "clipboard_unavailable" => {
            return Err("请先在当前配置的守护进程中启动剪贴板模块。");
        }
        Response::Error { .. } => return Err("剪贴板服务未接受请求。"),
        _ => return Err("收到错误类型的剪贴板服务响应。"),
    };
    match response {
        // Error details can echo user query/clipboard text. Never render them.
        ClipboardRpcResponse::Error { code, .. } if code == "invalid_regex" => {
            Err("正则表达式无效或超过长度限制。")
        }
        ClipboardRpcResponse::Error { code, .. } if code == "backend_unavailable" => {
            Err("当前桌面没有可确认的安全直接复制能力；未确认系统剪贴板写入。")
        }
        ClipboardRpcResponse::Error { .. } => Err("剪贴板操作未完成。"),
        response => Ok(response),
    }
}

struct Snapshot {
    private: bool,
    copied: bool,
    page: Result<Option<HistorySearchResult>, &'static str>,
}

async fn refresh(
    socket: &Path,
    filter: HistoryQuery,
    mutation: Option<ClipboardRpcRequest>,
) -> Result<Snapshot, &'static str> {
    let copied = matches!(&mutation, Some(ClipboardRpcRequest::CopyBack { .. }));
    if let Some(op) = mutation {
        if !matches!(request(socket, op).await?, ClipboardRpcResponse::Ok { .. }) {
            return Err("剪贴板服务未确认更改。");
        }
    }
    // The displayed switch is always based on the daemon's readback, not the
    // requested toggle value. In private mode, never request the list at all.
    let ClipboardRpcResponse::Health(health) = request(socket, ClipboardRpcRequest::Health).await?
    else {
        return Err("未能读取剪贴板私密状态。");
    };
    let page = if health.private_mode {
        Ok(None)
    } else {
        match request(socket, ClipboardRpcRequest::Search { query: filter }).await {
            Ok(ClipboardRpcResponse::History(page)) => Ok(Some(page)),
            Ok(_) => Err("未能读取剪贴板列表。"),
            Err(err) => Err(err),
        }
    };
    Ok(Snapshot {
        private: health.private_mode,
        copied,
        page,
    })
}

pub(super) fn leave(window: &HubWindow) {
    clear_rows(window);
    window.set_clip_private_known(false);
}

fn clear_rows(window: &HubWindow) {
    window.set_clip_image_visible(false);
    window.set_clip_image(Image::default());
    window.set_clip_rows(ModelRc::new(VecModel::<ClipRowData>::default()));
    window.set_clip_has_previous(false);
    window.set_clip_has_next(false);
}

fn apply(window: &HubWindow, result: Result<Snapshot, &'static str>) {
    window.set_clip_busy(false);
    if window.get_active_tab() != CLIPBOARD_TAB {
        return;
    }
    let note = match result {
        Ok(snapshot) => {
            window.set_clip_private_known(true);
            window.set_clip_private(snapshot.private);
            match snapshot.page {
                Ok(Some(page)) => {
                    let count = page.items.len();
                    let offset = page.offset.min(ltk_clipboard::types::MAX_QUERY_OFFSET);
                    window.set_clip_offset(i32::try_from(offset).unwrap_or_default());
                    window.set_clip_has_previous(offset > 0);
                    window.set_clip_has_next(
                        page.truncated
                            && count > 0
                            && offset.saturating_add(PAGE_SIZE)
                                <= ltk_clipboard::types::MAX_QUERY_OFFSET,
                    );
                    window.set_clip_rows(ModelRc::new(VecModel::from(
                        page.items.into_iter().map(row).collect::<Vec<_>>(),
                    )));
                    if snapshot.copied {
                        "已向当前剪贴板后端提交复制。".to_string()
                    } else if count == 0 {
                        format!("当前页没有条目（共匹配 {} 条）。", page.total_matched)
                    } else {
                        format!(
                            "显示第 {}–{} 条，共匹配 {} 条。",
                            offset + 1,
                            offset + count,
                            page.total_matched
                        )
                    }
                }
                Ok(None) => "私密模式已开启：隐藏历史并暂停捕获。".to_string(),
                Err(err) => {
                    window.set_clip_has_previous(window.get_clip_offset() > 0);
                    err.to_string()
                }
            }
        }
        Err(err) => {
            window.set_clip_private_known(false);
            err.to_string()
        }
    };
    window.set_clip_status_note(note.into());
}

fn dispatch(
    window: &HubWindow,
    socket: PathBuf,
    offset: usize,
    mutation: Option<ClipboardRpcRequest>,
) {
    if window.get_clip_busy() || window.get_active_tab() != CLIPBOARD_TAB {
        return;
    }
    let filter = query(
        window.get_clip_query().to_string(),
        window.get_clip_regex(),
        window.get_clip_filter(),
        offset,
    );
    // Do not leave a stale or private list on-screen while checking the daemon.
    clear_rows(window);
    window.set_clip_busy(true);
    window.set_clip_status_note("正在读取当前剪贴板状态…".into());
    let weak = window.as_weak();
    let worker = std::thread::Builder::new()
        .name("ltk-hub-clipboard".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "无法启动剪贴板查询。")
                .and_then(|runtime| runtime.block_on(refresh(&socket, filter, mutation)));
            let _ = weak.upgrade_in_event_loop(move |window| apply(&window, result));
        });
    if worker.is_err() {
        apply(window, Err("无法启动剪贴板查询。"));
    }
}

// Only a single selected thumbnail is requested; the daemon redacts and bounds the source.
fn preview(window: &HubWindow, socket: PathBuf, id: u64) {
    if window.get_clip_busy()
        || window.get_active_tab() != CLIPBOARD_TAB
        || !window.get_clip_private_known()
        || window.get_clip_private()
    {
        return;
    }
    window.set_clip_image_visible(false);
    window.set_clip_image(Image::default());
    window.set_clip_busy(true);
    let weak = window.as_weak();
    let worker = std::thread::Builder::new()
        .name("ltk-hub-thumbnail".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "无法启动缩略图查询。")
                .and_then(|runtime| {
                    runtime.block_on(async {
                        let ClipboardRpcResponse::Thumbnail {
                            width,
                            height,
                            rgba_b64,
                        } = request(&socket, ClipboardRpcRequest::ImageThumbnail { id }).await?
                        else {
                            return Err("图片预览响应无效。");
                        };
                        if width == 0
                            || height == 0
                            || width > 128
                            || height > 128
                            || rgba_b64.len() > 90_000
                        {
                            return Err("图片预览超过大小限制。");
                        }
                        let rgba = base64::engine::general_purpose::STANDARD
                            .decode(rgba_b64)
                            .map_err(|_| "图片预览编码无效。")?;
                        if rgba.len() != (width as usize) * (height as usize) * 4 {
                            return Err("图片预览尺寸无效。");
                        }
                        let ClipboardRpcResponse::Health(health) =
                            request(&socket, ClipboardRpcRequest::Health).await?
                        else {
                            return Err("无法读取剪贴板私密状态。");
                        };
                        if health.private_mode {
                            return Err("私密模式已开启，图片预览已隐藏。");
                        }
                        Ok((width, height, rgba))
                    })
                });
            let _ = weak.upgrade_in_event_loop(move |window| {
                window.set_clip_busy(false);
                if window.get_active_tab() != CLIPBOARD_TAB
                    || !window.get_clip_private_known()
                    || window.get_clip_private()
                {
                    return;
                }
                match result {
                    Ok((w, h, rgba)) => {
                        let pix = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&rgba, w, h);
                        window.set_clip_image(Image::from_rgba8(pix));
                        window.set_clip_image_visible(true);
                        window.set_clip_status_note("已加载受限图片预览（短时显示）。".into());
                        let expiry = window.as_weak();
                        slint::Timer::single_shot(std::time::Duration::from_secs(4), move || {
                            if let Some(window) = expiry.upgrade() {
                                window.set_clip_image_visible(false);
                                window.set_clip_image(Image::default());
                            }
                        });
                    }
                    Err(err) => window.set_clip_status_note(err.into()),
                }
            });
        });
    if worker.is_err() {
        window.set_clip_busy(false);
        window.set_clip_status_note("无法启动图片预览。".into());
    }
}

pub(super) fn wire(window: &HubWindow, socket: PathBuf) {
    let weak = window.as_weak();
    let source = socket.clone();
    window.on_clip_preview(move |raw| {
        if let (Some(window), Some(id)) = (weak.upgrade(), parse_id(raw.as_str())) {
            preview(&window, source.clone(), id);
        }
    });
    let weak = window.as_weak();
    let source = socket.clone();
    window.on_clip_copy(move |raw| {
        if let (Some(window), Some(id)) = (weak.upgrade(), parse_id(raw.as_str())) {
            if window.get_clip_private_known() && !window.get_clip_private() {
                dispatch(
                    &window,
                    source.clone(),
                    0,
                    Some(ClipboardRpcRequest::CopyBack {
                        id,
                        allow_sensitive: false,
                    }),
                );
            }
        }
    });
    let weak = window.as_weak();
    let source = socket.clone();
    window.on_clip_refresh(move || {
        if let Some(window) = weak.upgrade() {
            dispatch(&window, source.clone(), 0, None);
        }
    });

    let weak = window.as_weak();
    let source = socket.clone();
    window.on_clip_page(move |next| {
        if let Some(window) = weak.upgrade() {
            let offset = usize::try_from(window.get_clip_offset()).unwrap_or_default();
            let offset = if next {
                offset.saturating_add(PAGE_SIZE)
            } else {
                offset.saturating_sub(PAGE_SIZE)
            };
            dispatch(&window, source.clone(), offset, None);
        }
    });

    let weak = window.as_weak();
    let source = socket.clone();
    window.on_clip_toggle_private(move |enabled| {
        if let Some(window) = weak
            .upgrade()
            .filter(|window| window.get_clip_private_known())
        {
            dispatch(
                &window,
                source.clone(),
                0,
                Some(ClipboardRpcRequest::SetPrivateMode { enabled }),
            );
        }
    });

    let weak = window.as_weak();
    let source = socket.clone();
    let mutate = move |operation| {
        if let Some(window) = weak.upgrade() {
            if window.get_clip_private_known() && !window.get_clip_private() {
                let offset = usize::try_from(window.get_clip_offset()).unwrap_or_default();
                dispatch(&window, source.clone(), offset, Some(operation));
            }
        }
    };
    let change = mutate.clone();
    window.on_clip_set_fav(move |id: SharedString, favorite| {
        if let Some(id) = parse_id(id.as_str()) {
            change(ClipboardRpcRequest::SetFavorite { id, favorite });
        }
    });
    let change = mutate.clone();
    window.on_clip_delete(move |id: SharedString| {
        if let Some(id) = parse_id(id.as_str()) {
            change(ClipboardRpcRequest::Delete { id });
        }
    });
    window.on_clip_restore(move |id: SharedString| {
        if let Some(id) = parse_id(id.as_str()) {
            mutate(ClipboardRpcRequest::Restore { id });
        }
    });

    if window.get_active_tab() == CLIPBOARD_TAB {
        window.invoke_clip_refresh();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_filter_maps_type_recycle_favorites_and_preserves_regex() {
        assert_eq!(
            query("abc".into(), false, 1, 0).kind,
            Some(ClipboardKind::Text)
        );
        assert_eq!(
            query("abc".into(), false, 2, 0).kind,
            Some(ClipboardKind::Image)
        );
        assert_eq!(
            query("abc".into(), false, 3, 0).kind,
            Some(ClipboardKind::FileRefs)
        );
        let favorites = query("a+b".into(), true, 4, 20);
        assert!(favorites.favorites_only && favorites.regex && !favorites.recycle_bin);
        assert_eq!(
            (favorites.query.as_str(), favorites.offset, favorites.limit),
            ("a+b", 20, PAGE_SIZE)
        );
        let bin = query("".into(), false, 5, usize::MAX);
        assert!(bin.recycle_bin && !bin.favorites_only && bin.kind.is_none());
        assert_eq!(bin.offset, ltk_clipboard::types::MAX_QUERY_OFFSET);
    }

    #[test]
    fn sensitive_rows_hide_preview_and_metadata_and_preserve_full_id() {
        let row = row(ClipboardItemSummary {
            id: u64::MAX,
            kind: ClipboardKind::Text,
            source_app: Some("secret-app".into()),
            created_at: 1,
            updated_at: 2,
            use_count: 0,
            favorite: true,
            deleted_at: Some(3),
            is_sensitive: true,
            byte_len: 42,
            label: Some("secret-label".into()),
            preview: "secret-preview".into(),
        });
        assert_eq!(parse_id(row.id.as_str()), Some(u64::MAX));
        assert_eq!(parse_id("18446744073709551616"), None);
        assert_eq!(parse_id("0"), None);
        assert_eq!(row.preview.as_str(), "[敏感内容已隐藏]");
        assert!(row.favorite && row.deleted && row.sensitive && row.meta.is_empty());
    }
}
