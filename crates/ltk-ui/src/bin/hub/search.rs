// SPDX-License-Identifier: GPL-3.0-only
use super::{background, HubWindow, SearchHitData};
use ltk_ipc::{send_request, Command, Response};
use ltk_search::{BookmarkItem, CommandItem, DesktopEntry, SearchResult};
use serde::de::DeserializeOwned;
use serde_json::Value;
use slint::{ComponentHandle, ModelRc, VecModel};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const LIMIT: usize = 25;

enum Item {
    Application(DesktopEntry),
    Command(CommandItem),
    Bookmark(BookmarkItem),
    File {
        name: String,
        path: PathBuf,
        snippet: Option<String>,
        is_dir: bool,
    },
}

// Display text may be lossy, but preview RPCs require the original path to round-trip.
fn preview_path(path: &Path, is_dir: bool) -> Option<&str> {
    if is_dir || !path.is_absolute() {
        return None;
    }
    path.to_str().filter(|value| !value.contains('\0'))
}

impl Item {
    fn preview_path(&self) -> Option<&str> {
        match self {
            Self::File { path, is_dir, .. } => preview_path(path, *is_dir),
            _ => None,
        }
    }

    fn row(&self) -> SearchHitData {
        let (kind, title, detail, can_preview) = match self {
            Self::Application(e) => ("应用", e.name.clone(), e.id.clone(), false),
            Self::Command(e) => ("命令", e.title.clone(), e.program.clone(), false),
            Self::Bookmark(e) => ("书签", e.title.clone(), e.target.clone(), false),
            Self::File {
                name,
                path,
                snippet,
                is_dir,
            } => (
                "文件",
                name.clone(),
                snippet
                    .clone()
                    .unwrap_or_else(|| path.display().to_string()),
                preview_path(path, *is_dir).is_some(),
            ),
        };
        SearchHitData {
            kind: kind.into(),
            title: title.into(),
            detail: detail.into(),
            can_preview,
            can_launch: !matches!(self, Self::File { .. }),
        }
    }
}

fn deserialize_items<T: DeserializeOwned>(
    items: Vec<Value>,
    wrap: impl Fn(T) -> Item,
) -> Result<Vec<Item>, String> {
    items
        .into_iter()
        .map(|item| {
            serde_json::from_value(item)
                .map(&wrap)
                .map_err(|e| e.to_string())
        })
        .collect()
}

async fn request(socket: &Path, command: Command) -> Result<Response, String> {
    let response = send_request(socket, command, 3500)
        .await
        .map_err(|err| err.to_string())?
        .response;
    match response {
        Response::Error { message, .. } => Err(message),
        response => Ok(response),
    }
}

fn run_local<T>(
    operation: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())?
        .block_on(operation)
}

async fn search(
    socket: &Path,
    query: String,
    scope: i32,
    content: bool,
) -> Result<(Vec<Item>, Vec<String>), String> {
    let mut requests = Vec::new();
    if scope == 0 || scope == 1 {
        requests.push(Command::ListApps {
            query: query.clone(),
            limit: LIMIT,
        });
    }
    if scope == 0 || scope == 3 {
        requests.push(Command::ListCommands {
            query: query.clone(),
        });
    }
    if scope == 0 || scope == 4 {
        requests.push(Command::ListBookmarks {
            query: query.clone(),
        });
    }
    if (scope == 0 || scope == 2) && !query.trim().is_empty() {
        requests.push(Command::SearchFiles {
            query,
            mode: if content { "content" } else { "fuzzy" }.into(),
            offset: 0,
            limit: LIMIT,
        });
    }
    let mut items = Vec::new();
    let mut errors = Vec::new();
    for command in requests {
        let result = match request(socket, command).await {
            Ok(Response::AppEntries { items }) => deserialize_items(items, Item::Application),
            Ok(Response::CommandEntries { items }) => deserialize_items(items, Item::Command),
            Ok(Response::BookmarkEntries { items }) => deserialize_items(items, Item::Bookmark),
            Ok(Response::SearchData { json }) => serde_json::from_str::<SearchResult>(&json)
                .map(|result| {
                    result
                        .hits
                        .into_iter()
                        .map(|hit| Item::File {
                            name: hit.name,
                            path: hit.path,
                            snippet: hit.snippet,
                            is_dir: hit.is_dir,
                        })
                        .collect()
                })
                .map_err(|err| err.to_string()),
            Ok(_) => Err("搜索服务返回了未知结果".into()),
            Err(err) => Err(err),
        };
        match result {
            Ok(found) => items.extend(found.into_iter().take(LIMIT)),
            Err(err) => errors.push(err),
        }
    }
    Ok((items, errors))
}

pub(super) fn wire(window: &HubWindow, socket: PathBuf) {
    let items = Arc::new(Mutex::new(Vec::new()));
    let model = Arc::clone(&items);
    let weak = window.as_weak();
    let search_socket = socket.clone();
    window.on_launcher_search(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        if window.get_operation_busy() {
            return;
        }
        let query = window.get_launcher_query().to_string();
        let scope = window.get_launcher_scope();
        let content = window.get_launcher_content();
        let path = search_socket.clone();
        let model = Arc::clone(&model);
        if let Ok(mut rows) = model.lock() {
            rows.clear();
        }
        window.set_search_hits(ModelRc::new(VecModel::<SearchHitData>::default()));
        window.set_search_preview("".into());
        window.set_search_pending(-1);
        window.set_search_summary("搜索中…".into());
        background(
            &window,
            move || run_local(search(&path, query, scope, content)),
            move |window, (found, errors)| {
                let rows = found.iter().map(Item::row).collect::<Vec<_>>();
                let mut summary = format!("{} 项结果", rows.len());
                if !errors.is_empty() {
                    summary.push_str(&format!(" · {}", errors.join(" · ")));
                }
                if let Ok(mut stored) = model.lock() {
                    *stored = found;
                }
                window.set_search_hits(ModelRc::new(VecModel::from(rows)));
                window.set_search_summary(summary.into());
            },
        );
    });
    let weak = window.as_weak();
    let model = Arc::clone(&items);
    window.on_launcher_preview(move |index| {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let Ok(stored) = model.lock() else {
            return;
        };
        let Some(path) = stored.get(index as usize).and_then(Item::preview_path) else {
            return;
        };
        let (path, sock) = (path.to_owned(), socket.clone());
        background(
            &window,
            move || {
                run_local(async {
                    match request(&sock, Command::PreviewFile { path }).await? {
                        Response::FilePreview {
                            content, truncated, ..
                        } => Ok(if truncated {
                            format!("{content}\n…预览已截断")
                        } else {
                            content
                        }),
                        _ => Err("搜索服务未返回预览".into()),
                    }
                })
            },
            |window, content| window.set_search_preview(content.into()),
        );
    });
    let weak = window.as_weak();
    window.on_launcher_run(move |index| {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let Ok(stored) = items.lock() else {
            return;
        };
        let Some(item) = stored.get(index as usize) else {
            return;
        };
        if window.get_search_pending() != index {
            let description = match item {
                Item::Application(entry) => entry.name.clone(),
                Item::Command(entry) => format!("{} ({})", entry.title, entry.program),
                Item::Bookmark(entry) => entry.target.clone(),
                Item::File { .. } => return,
            };
            window.set_search_pending(index);
            window.set_search_summary(format!("请确认打开 {description}").into());
            return;
        }
        window.set_search_pending(-1);
        let operation: Box<dyn FnOnce() -> Result<u32, ltk_search::SearchError> + Send> = match item
        {
            Item::Application(entry) => {
                let entry = entry.clone();
                Box::new(move || ltk_search::launch_desktop_entry(&entry, true))
            }
            Item::Command(entry) => {
                let entry = entry.clone();
                Box::new(move || ltk_search::run_command_item(&entry, true))
            }
            Item::Bookmark(entry) => {
                let entry = entry.clone();
                Box::new(move || ltk_search::open_bookmark(&entry, true))
            }
            Item::File { .. } => return,
        };
        background(
            &window,
            move || operation().map_err(|err| err.to_string()),
            |window, _| window.set_search_summary("已请求打开".into()),
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn preview_never_confuses_raw_paths_with_a_real_replacement_character() {
        let item = |path: PathBuf, is_dir| Item::File {
            name: "same-\u{fffd}".into(),
            path,
            snippet: None,
            is_dir,
        };
        for suffix in [0xfe, 0xff] {
            let mut bytes = b"/synthetic/same-".to_vec();
            bytes.push(suffix);
            let raw = item(PathBuf::from(OsString::from_vec(bytes)), false);
            assert!(raw.preview_path().is_none());
            assert!(!raw.row().can_preview);
        }

        let valid = PathBuf::from("/synthetic/same-\u{fffd}");
        let file = item(valid.clone(), false);
        assert_eq!(file.preview_path(), valid.to_str());
        assert!(file.row().can_preview);

        for blocked in [
            item(valid, true),
            item(PathBuf::from("relative.txt"), false),
            item(
                PathBuf::from(OsString::from_vec(b"/synthetic/nul\0path".to_vec())),
                false,
            ),
        ] {
            assert!(blocked.preview_path().is_none());
            assert!(!blocked.row().can_preview);
        }
    }
}
