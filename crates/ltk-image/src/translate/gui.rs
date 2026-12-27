//! Slint only handles display and input. OCR and translation run off the UI thread.
use super::*;
use ltk_preview_ui::Workbench;
use slint::{ComponentHandle, Rgb8Pixel, SharedPixelBuffer};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{Arc, Mutex},
};
use tokio::sync::oneshot;

fn picture(img: &RgbImage) -> slint::Image {
    slint::Image::from_rgb8(SharedPixelBuffer::<Rgb8Pixel>::clone_from_slice(
        img.as_raw(),
        img.width(),
        img.height(),
    ))
}

struct Job {
    cancel: Option<oneshot::Sender<()>>,
    stopped: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

impl Job {
    fn stop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(());
        }
    }
}
pub(super) fn show(opts: Options) -> Result<()> {
    let ui = Workbench::new()?;
    if let Some(theme) = &opts.theme {
        ui.invoke_use_dark_mode(theme == "dark");
    }
    let destination = opts.backend.destination()?;
    let online = destination.is_some();
    ui.set_online(online);
    ui.set_destination(match destination {
        Some(url) if opts.backend.is_mymemory() => format!(
            "仅发送文字  ·  MyMemory 公共查询可能被记录  ·  {}",
            url.origin().ascii_serialization()
        )
        .into(),
        Some(url) => format!("仅发送文字  ·  {}", url.origin().ascii_serialization()).into(),
        None if opts.backend.has_local() => "本地处理  ·  不调用翻译 API".into(),
        None => "未配置本地引擎  ·  请指定 --local".into(),
    });
    ui.set_source_language(opts.from.to_uppercase().into());
    ui.set_target_language(opts.to.to_uppercase().into());
    ui.set_picture_mode(opts.image);
    let source = if opts.input.is_some() {
        Content::load(&opts)?
    } else {
        Content::Text(String::new())
    };
    match &source {
        Content::Image(img) => ui.set_before(picture(img)),
        Content::Text(text) => ui.set_source_text(text.as_str().into()),
    }
    ui.set_status(
        if opts.image && online {
            "在线翻译会发送 OCR 识别文本；请先确认图片不含敏感信息"
        } else if opts.output.is_some() {
            "翻译后可保存到指定文件"
        } else {
            "仅预览 · 指定 -o 可保存"
        }
        .into(),
    );
    let running = Rc::new(RefCell::new(None::<Job>));
    let output = Arc::new(Mutex::new(None::<Product>));
    let save_path = opts.output.clone();
    let weak = ui.as_weak();
    let store = output.clone();
    ui.on_save(move || {
        let Some(ui) = weak.upgrade() else { return };
        if let Some(path) = &save_path {
            let saved = store.lock().ok().is_some_and(|g| {
                g.as_ref().is_some_and(|p| {
                    p.content
                        .save(path, Instant::now() + Duration::from_secs(30))
                        .is_ok()
                })
            });
            ui.set_status(
                if saved {
                    "结果已保存"
                } else {
                    "保存失败，请检查目录和文件是否已存在"
                }
                .into(),
            );
            ui.set_can_save(!saved);
        }
    });
    let weak = ui.as_weak();
    let jobs = running.clone();
    ui.on_translate_now(move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_busy() {
            return;
        }
        if let Some(old) = jobs.borrow_mut().take() {
            let _ = old.thread.join();
        }
        let content = match &source {
            Content::Image(img) => Content::Image(img.clone()),
            Content::Text(_) => Content::Text(ui.get_source_text().to_string()),
        };
        if let Ok(mut guard) = output.lock() {
            *guard = None
        }
        ui.set_busy(true);
        ui.set_can_save(false);
        ui.set_after(slint::Image::default());
        ui.set_translated_text("".into());
        ui.set_status("正在翻译…".into());
        let mut options = opts.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        options.stopped = stopped.clone();
        let can_save = options.output.is_some();
        let target = weak.clone();
        let result_store = output.clone();
        let (cancel, rx) = oneshot::channel();
        let thread = std::thread::spawn(move || {
            let limit = Instant::now() + Duration::from_secs(options.timeout);
            let task = || -> Result<Product> {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(execute(&mut options, content, limit, rx))
            };
            let response = task().map_err(|err| err.to_string());
            let _ = target.upgrade_in_event_loop(move |ui| {
                ui.set_busy(false);
                if options.stopped.load(Ordering::Acquire) {
                    ui.set_status("已取消".into());
                    return;
                }
                match response {
                    Ok(product) => {
                        match &product.content {
                            Content::Image(img) => ui.set_after(picture(img)),
                            Content::Text(text) => ui.set_translated_text(text.as_str().into()),
                        }
                        ui.set_status(
                            match product.route {
                                "local-fallback" => "在线请求失败，已使用本地译文",
                                "online" => "在线翻译完成",
                                "glossary" => "已按术语表替换",
                                _ => "本地翻译完成",
                            }
                            .into(),
                        );
                        if let Ok(mut guard) = result_store.lock() {
                            *guard = Some(product);
                            ui.set_can_save(can_save);
                        }
                    }
                    Err(message) => ui.set_status(
                        match message.as_str() {
                            "translation cancelled" => "已取消",
                            "translation timed out" | "online translation timed out" => "翻译超时",
                            _ => "翻译失败，请检查输入、模型或接口配置",
                        }
                        .into(),
                    ),
                }
            });
        });
        *jobs.borrow_mut() = Some(Job {
            cancel: Some(cancel),
            stopped,
            thread,
        });
    });
    let jobs = running.clone();
    ui.on_cancel(move || {
        if let Some(job) = jobs.borrow_mut().as_mut() {
            job.stop();
        }
    });
    let status = ui.run();
    if let Some(mut job) = running.borrow_mut().take() {
        job.stop();
        let _ = job.thread.join();
    }
    status?;
    Ok(())
}
