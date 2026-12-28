//! On-demand LinuxToolKit font settings window.
use clap::Parser;
use ltk_core::{AppPaths, ConfigStore, CoreError, SingleInstanceLock};
use ltk_fonts::{
    catalog::{slant_name, stretch_name, weight_name},
    exec::{executable_exists, run_bounded},
    gnome::{
        apply_for_profile_with_undo, canonical_weight, restore_for_profile, FontResize,
        GnomeFontSlot, GnomeFontUndo, ANTIALIASING_VALUES, HINTING_VALUES, RGBA_ORDER_VALUES,
    },
    gnome_watch::GnomeFontWatch,
    profile::{FontProfile, WidthRequest},
    read_settings, AdvancedStatus, ExternalRuleKind, FontCatalog, FontFace, FontSelection,
    FontsWidthScope, GnomeFontSettings, GnomeSettingsPatch, ImportedFont, FONTS_MODULE_ID,
    PREVIEW_TEXT_EN, PREVIEW_TEXT_ZH,
};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::{ComponentHandle, Image, ModelRc, PhysicalSize, Rgba8Pixel, SharedPixelBuffer, Timer};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

mod bindings {
    #![allow(missing_docs)]
    slint::slint! {
        #[edition = "1.19"]
        import { FontSettings, PreviewSample } from "font_settings.slint";
        export { FontSettings, PreviewSample }
    }
}
use bindings::{FontSettings, PreviewSample};

#[derive(Parser)]
struct Options {
    #[arg(long)]
    portable: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
struct Preview {
    family: String,
    size: f32,
    weight: i32,
    italic: bool,
    spacing: f32,
}

struct PreviewPlatform;

impl Platform for PreviewPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
    }
}

type Pixels = SharedPixelBuffer<Rgba8Pixel>;

struct PreviewWorker {
    requests: SyncSender<Preview>,
    frames: Receiver<Result<Pixels, String>>,
}

impl PreviewWorker {
    fn start() -> std::io::Result<Self> {
        let (requests, rx) = mpsc::sync_channel(1);
        let (tx, frames) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("font-preview".into())
            .spawn(move || preview_worker(rx, tx))?;
        Ok(Self { requests, frames })
    }
}

fn preview_worker(requests: Receiver<Preview>, frames: SyncSender<Result<Pixels, String>>) {
    let run = || -> Result<(), String> {
        slint::platform::set_platform(Box::new(PreviewPlatform)).map_err(|e| e.to_string())?;
        let sample = PreviewSample::new().map_err(|e| e.to_string())?;
        sample.window().set_size(PhysicalSize::new(600, 144));
        sample.set_english(PREVIEW_TEXT_EN.into());
        sample.set_chinese(PREVIEW_TEXT_ZH.into());
        sample.show().map_err(|e| e.to_string())?;
        while let Ok(request) = requests.recv() {
            sample.set_family(request.family.into());
            sample.set_size(request.size);
            sample.set_weight(request.weight);
            sample.set_italic(request.italic);
            sample.set_spacing(request.spacing);
            let frame = sample.window().take_snapshot().map_err(|e| e.to_string());
            if frames.send(frame).is_err() {
                break;
            }
        }
        Ok(())
    };
    if let Err(error) = run() {
        let _ = frames.send(Err(error));
    }
}

enum Request {
    Reload,
    Watch,
    Enable,
    Apply(Box<(GnomeSettingsPatch, GnomeFontSettings)>),
    Undo(GnomeFontUndo),
    PickFont,
    Import(PathBuf),
    Remove(String),
    Advanced(Box<AdvancedEdit>),
    TakeoverExternal { file: String, sha256: String },
    RestoreExternal { file: String },
}

struct ExternalConflictSummary {
    warning: String,
    takeover_file: String,
    takeover_sha: String,
    takeover_simple: bool,
    restore_file: String,
}

fn summarize_external_conflicts(
    paths: &AppPaths,
    status: &AdvancedStatus,
) -> ExternalConflictSummary {
    let config_home = if paths.portable {
        paths.data_dir.join("font-xdg-config")
    } else {
        match ltk_fonts::xdg_config_home() {
            Ok(home) => home,
            Err(_) => {
                return ExternalConflictSummary {
                    warning: String::new(),
                    takeover_file: String::new(),
                    takeover_sha: String::new(),
                    takeover_simple: false,
                    restore_file: String::new(),
                };
            }
        }
    };
    let rules = ltk_fonts::inspect_external_matrix_rules(&config_home);
    let takeovers = ltk_fonts::list_takeovers(&config_home).unwrap_or_default();
    let restore_file = takeovers
        .first()
        .map(|m| m.original_name.clone())
        .unwrap_or_default();
    if rules.is_empty() && restore_file.is_empty() {
        return ExternalConflictSummary {
            warning: String::new(),
            takeover_file: String::new(),
            takeover_sha: String::new(),
            takeover_simple: false,
            restore_file: String::new(),
        };
    }
    let effective = ltk_fonts::effective_width_percent(&status.fontconfig, &rules);
    let first_simple = rules.iter().find(|r| {
        matches!(
            r.kind,
            ExternalRuleKind::SimpleFamilyWidth | ExternalRuleKind::SimpleGlobalWidth
        )
    });
    let mut parts = Vec::new();
    if !rules.is_empty() {
        let names: Vec<_> = rules.iter().map(|r| r.file.as_str()).collect();
        parts.push(format!("检测到外部字宽规则（{}）", names.join(", ")));
        if let Some(eff) = effective {
            parts.push(format!(
                "当前受管 {}%，按规则顺序实际生效 {}%",
                status.fontconfig.width_percent, eff
            ));
        }
        if first_simple.is_some() {
            parts.push("可保留外部规则，或确认后备份并接管迁移".into());
        } else {
            parts.push("含复杂规则，不自动接管，请手动检查".into());
        }
    }
    if !restore_file.is_empty() {
        parts.push(format!(
            "存在已备份接管规则（{restore_file}），可随时撤销恢复"
        ));
    }
    ExternalConflictSummary {
        warning: parts.join("；"),
        takeover_file: first_simple.map(|r| r.file.clone()).unwrap_or_default(),
        takeover_sha: first_simple.map(|r| r.sha256.clone()).unwrap_or_default(),
        takeover_simple: first_simple.is_some(),
        restore_file,
    }
}

enum Response {
    Catalog(FontCatalog),
    State(Result<(Option<Box<GnomeFontSettings>>, bool), String>, bool),
    Write(Result<(), String>),
    Applied(Result<(Box<GnomeFontSettings>, GnomeFontUndo), String>),
    Restored(Result<Box<GnomeFontSettings>, String>),
    Imported(Result<Vec<ImportedFont>, String>),
    Advanced(Result<(Box<AdvancedStatus>, ExternalConflictSummary), String>),
    LocalWrite(Result<String, String>),
    Picked(Result<Option<String>, String>),
}

struct AdvancedEdit {
    spacing: Option<u16>,
    width: Option<WidthRequest>,
    baseline: AdvancedStatus,
}

const ZENITY: &str = "/usr/bin/zenity";

fn pick_font() -> Result<Option<String>, String> {
    let output = run_bounded(
        ZENITY,
        &[
            "--file-selection",
            "--title=选择字体文件",
            "--file-filter=字体文件 | *.[Tt][Tt][Ff] *.[Oo][Tt][Ff] *.[Tt][Tt][Cc] *.[Oo][Tt][Cc]",
            "--timeout=120",
        ],
        Duration::from_secs(125),
        8192,
    )?;
    if !output.success {
        return if output.stderr.trim().is_empty() {
            Ok(None)
        } else {
            Err(format!(
                "文件选择器不可用，请填写字体文件的绝对路径。{}",
                output.stderr.trim()
            ))
        };
    }
    let path = output.stdout.strip_suffix('\n').unwrap_or(&output.stdout);
    if !Path::new(path).is_absolute() {
        return Err("文件选择器没有返回本地文件路径。".into());
    }
    Ok(Some(path.into()))
}

fn refresh_catalog(responses: &mpsc::Sender<Response>) -> bool {
    FontCatalog::scan().map_or(true, |catalog| {
        responses.send(Response::Catalog(catalog)).is_ok()
    })
}

fn font_notice(message: String, cache_refreshed: bool, cache_error: Option<&str>) -> String {
    if cache_refreshed {
        message
    } else if let Some(err) = cache_error {
        format!("{message}（字体缓存未刷新：{err}）")
    } else {
        format!("{message}（字体缓存未刷新）")
    }
}

fn settings_worker(
    paths: AppPaths,
    requests: Receiver<Request>,
    responses: mpsc::Sender<Response>,
) {
    let config_path = paths.config_file();
    let store = ConfigStore::new(&config_path);
    let profile = FontProfile::new(&paths, &config_path);
    if !refresh_catalog(&responses) {
        return;
    }
    while let Ok(request) = requests.recv() {
        let response = match request {
            Request::Enable => Response::Write((|| {
                let _lock =
                    SingleInstanceLock::acquire(paths.runtime_dir.join("font-advanced.lock"))
                        .map_err(message)?;
                let mut cfg = store.load().map_err(message)?.config;
                cfg.fonts.enabled = true;
                cfg.modules
                    .entry(FONTS_MODULE_ID.into())
                    .or_default()
                    .enabled = true;
                store.save(&cfg).map_err(message)
            })()),
            Request::Apply(edit) => {
                let (patch, baseline) = *edit;
                Response::Applied(
                    apply_for_profile_with_undo(&paths, &config_path, &patch, Some(&baseline))
                        .map(|(settings, undo)| (Box::new(settings), undo))
                        .map_err(message),
                )
            }
            Request::Undo(undo) => Response::Restored(
                restore_for_profile(&paths, &config_path, &undo)
                    .map(Box::new)
                    .map_err(message),
            ),
            Request::Reload | Request::Watch => {
                let reload = matches!(request, Request::Reload);
                if reload
                    && (responses
                        .send(Response::Imported(profile.imported().map_err(message)))
                        .is_err()
                        || responses
                            .send(Response::Advanced(
                                profile
                                    .advanced_status()
                                    .map(|s| {
                                        let summary = summarize_external_conflicts(&paths, &s);
                                        (Box::new(s), summary)
                                    })
                                    .map_err(message),
                            ))
                            .is_err())
                {
                    return;
                }
                Response::State(
                    profile
                        .settings()
                        .map(|cfg| (read_settings().ok().map(Box::new), cfg.enabled))
                        .map_err(message),
                    reload,
                )
            }
            Request::PickFont => Response::Picked(pick_font()),
            Request::Import(path) => {
                let result = profile
                    .import(&path)
                    .map(|result| {
                        if let Some(name) = result.duplicate_of {
                            format!("该字体已导入：{name}")
                        } else {
                            font_notice(
                                format!("已导入 {}", result.font.file),
                                result.cache_refreshed,
                                result.cache_error.as_deref(),
                            )
                        }
                    })
                    .map_err(message);
                if result.is_ok()
                    && (!refresh_catalog(&responses)
                        || responses
                            .send(Response::Imported(profile.imported().map_err(message)))
                            .is_err())
                {
                    return;
                }
                Response::LocalWrite(result)
            }
            Request::Remove(hash) => {
                let result = profile
                    .remove(&hash)
                    .map(|result| {
                        font_notice(
                            format!("已卸载 {}", result.removed.file),
                            result.cache_refreshed,
                            result.cache_error.as_deref(),
                        )
                    })
                    .map_err(message);
                if result.is_ok()
                    && (!refresh_catalog(&responses)
                        || responses
                            .send(Response::Imported(profile.imported().map_err(message)))
                            .is_err())
                {
                    return;
                }
                Response::LocalWrite(result)
            }
            Request::Advanced(edit) => {
                let has_width = edit.width.is_some();
                let result = profile
                    .apply_advanced_scoped(edit.spacing, edit.width.as_ref(), Some(&edit.baseline))
                    .map(|updated| {
                        if paths.portable {
                            "已保存到便携目录。".into()
                        } else if has_width && !updated.cache_refreshed {
                            if let Some(err) = &updated.cache_error {
                                format!(
                                    "已保存高级设置。字体缓存未刷新（{err}），可能需要重启应用。"
                                )
                            } else {
                                "已保存高级设置。字体缓存未刷新，可能需要重启应用。".into()
                            }
                        } else {
                            "已保存高级设置，可能需要重启应用。".into()
                        }
                    })
                    .map_err(message);
                if result.is_ok()
                    && responses
                        .send(Response::Advanced(
                            profile
                                .advanced_status()
                                .map(|s| {
                                    let summary = summarize_external_conflicts(&paths, &s);
                                    (Box::new(s), summary)
                                })
                                .map_err(message),
                        ))
                        .is_err()
                {
                    return;
                }
                Response::LocalWrite(result)
            }
            Request::TakeoverExternal { file, sha256 } => {
                let config_home = if paths.portable {
                    Ok(paths.data_dir.join("font-xdg-config"))
                } else {
                    ltk_fonts::xdg_config_home()
                };
                let result = (|| -> Result<String, String> {
                    if !profile.settings().map_err(message)?.enabled {
                        return Err(ltk_fonts::FontError::Disabled.to_string());
                    }
                    let home = config_home.map_err(message)?;
                    let taken =
                        ltk_fonts::takeover_external_width_rule(&home, &file, Some(&sha256))
                            .map_err(message)?;
                    let mut full = store.load().map_err(message)?.config;
                    full.fonts.width_percent = taken.status.width_percent;
                    full.fonts.width_scope = taken.status.scope;
                    full.fonts.width_families = taken.status.families.clone();
                    if let Err(err) = store.save(&full) {
                        let _ = ltk_fonts::restore_external_width_rule(&home, &file);
                        return Err(format!("保存配置失败（已恢复原规则）：{err}"));
                    }
                    let cache_note = if !paths.portable {
                        match ltk_fonts::refresh_fontconfig_cache() {
                            Ok(()) => "",
                            Err(_) => "（字体缓存未刷新）",
                        }
                    } else {
                        ""
                    };
                    Ok(format!(
                        "已备份并接管 {file}（{}%），可随时撤销恢复。{cache_note}",
                        taken.status.width_percent
                    ))
                })();
                if result.is_ok()
                    && responses
                        .send(Response::Advanced(
                            profile
                                .advanced_status()
                                .map(|s| {
                                    let summary = summarize_external_conflicts(&paths, &s);
                                    (Box::new(s), summary)
                                })
                                .map_err(message),
                        ))
                        .is_err()
                {
                    return;
                }
                Response::LocalWrite(result)
            }
            Request::RestoreExternal { file } => {
                let config_home = if paths.portable {
                    Ok(paths.data_dir.join("font-xdg-config"))
                } else {
                    ltk_fonts::xdg_config_home()
                };
                let result = (|| -> Result<String, String> {
                    let home = config_home.map_err(message)?;
                    let restored =
                        ltk_fonts::restore_external_width_rule(&home, &file).map_err(message)?;
                    let mut full = store.load().map_err(message)?.config;
                    full.fonts.width_percent = restored.status.width_percent;
                    full.fonts.width_scope = restored.status.scope;
                    full.fonts.width_families = restored.status.families.clone();
                    store.save(&full).map_err(message)?;
                    let cache_note = if !paths.portable {
                        match ltk_fonts::refresh_fontconfig_cache() {
                            Ok(()) => "",
                            Err(_) => "（字体缓存未刷新）",
                        }
                    } else {
                        ""
                    };
                    Ok(format!(
                        "已恢复原始外部规则 {}（SHA-256 校验通过）。{cache_note}",
                        restored.restored_file
                    ))
                })();
                if result.is_ok()
                    && responses
                        .send(Response::Advanced(
                            profile
                                .advanced_status()
                                .map(|s| {
                                    let summary = summarize_external_conflicts(&paths, &s);
                                    (Box::new(s), summary)
                                })
                                .map_err(message),
                        ))
                        .is_err()
                {
                    return;
                }
                Response::LocalWrite(result)
            }
        };
        if responses.send(response).is_err() {
            break;
        }
    }
}

fn message(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[derive(Default)]
struct Editor {
    catalog: FontCatalog,
    visible_faces: Vec<FontFace>,
    baseline: Option<GnomeFontSettings>,
    undo: Option<GnomeFontUndo>,
    last_preview: Option<Preview>,
    font_changed: bool,
    slant: Option<String>,
    imported: Vec<ImportedFont>,
    advanced: Option<AdvancedStatus>,
}

fn font_slot(index: i32) -> GnomeFontSlot {
    match index {
        1 => GnomeFontSlot::Document,
        2 => GnomeFontSlot::Monospace,
        3 => GnomeFontSlot::Titlebar,
        _ => GnomeFontSlot::Interface,
    }
}

const WEIGHTS: &[(&str, i32)] = &[
    ("Thin", 100),
    ("Ultra-Light", 200),
    ("Light", 300),
    ("Semi-Light", 350),
    ("Book", 380),
    ("Regular", 400),
    ("Medium", 500),
    ("Semi-Bold", 600),
    ("Bold", 700),
    ("Ultra-Bold", 800),
    ("Heavy", 900),
    ("Ultra-Heavy", 950),
];

fn weight_number(name: Option<&str>) -> i32 {
    let name = name.and_then(canonical_weight);
    WEIGHTS
        .iter()
        .find(|(keyword, _)| Some(*keyword) == name)
        .map_or(400, |(_, number)| *number)
}

fn weight_keyword(value: i32) -> Option<String> {
    WEIGHTS
        .iter()
        .find(|(_, number)| *number == value && value != 400)
        .map(|(name, _)| (*name).to_owned())
}

fn choice_index(choices: &[&str], value: &str) -> i32 {
    choices
        .iter()
        .position(|choice| *choice == value)
        .map_or(-1, |n| n as i32)
}

fn show_baseline(ui: &FontSettings, editor: &mut Editor) {
    let Some(settings) = editor.baseline.as_ref() else {
        return;
    };
    let face = font_slot(ui.get_slot()).spec(settings);
    ui.set_family(face.family.as_str().into());
    ui.set_size_text(face.size_pt.unwrap_or(12.).to_string().into());
    ui.set_size_in_px(face.size_is_absolute);
    ui.set_weight(weight_number(face.weight.as_deref()));
    ui.set_italic(face.slant.is_some());
    ui.set_face_stretch(face.stretch.as_deref().unwrap_or_default().into());
    ui.set_text_scale(settings.text_scaling_percent.into());
    ui.set_antialias(choice_index(ANTIALIASING_VALUES, &settings.antialiasing));
    ui.set_hinting(choice_index(HINTING_VALUES, &settings.hinting));
    ui.set_rgba_order(choice_index(RGBA_ORDER_VALUES, &settings.rgba_order));
    ui.set_face_index(-1);
    ui.set_dirty(false);
    editor.font_changed = false;
    editor.slant.clone_from(&face.slant);
}

const SEARCH_LIMIT: usize = 120;

fn format_face_label(face: &FontFace, query: &str) -> String {
    let needle = query.trim().to_lowercase();
    let matched_alias = (!needle.is_empty())
        .then(|| {
            face.families.iter().find(|alias| {
                !alias.eq_ignore_ascii_case(&face.family) && alias.to_lowercase().contains(&needle)
            })
        })
        .flatten();
    let family_label = match matched_alias {
        Some(alias) => format!("{alias} ({})", face.family),
        None => face.family.clone(),
    };
    if face.is_collection {
        format!("{family_label} · {} · #{}", face.style, face.index)
    } else {
        format!("{family_label} · {}", face.style)
    }
}

fn show_search(ui: &FontSettings, editor: &mut Editor) {
    let query = ui.get_query();
    let mut matches = editor.catalog.search(query.as_str(), SEARCH_LIMIT + 1);
    let truncated = matches.len() > SEARCH_LIMIT;
    matches.truncate(SEARCH_LIMIT);
    editor.visible_faces = matches;
    let labels: Vec<slint::SharedString> = editor
        .visible_faces
        .iter()
        .map(|face| format_face_label(face, query.as_str()).into())
        .collect();
    ui.set_faces(ModelRc::from(labels.as_slice()));
    ui.set_faces_truncated(truncated);
    ui.set_face_index(-1);
}

fn make_patch(ui: &FontSettings, editor: &Editor) -> Result<GnomeSettingsPatch, String> {
    let baseline = editor
        .baseline
        .as_ref()
        .ok_or("无法读取 GNOME 字体设置。")?;
    let slot = font_slot(ui.get_slot());
    let previous = slot.spec(baseline);
    let size: f64 = ui.get_size_text().parse().map_err(|_| "请输入有效字号。")?;
    let mut patch = GnomeSettingsPatch::default();
    if editor.font_changed {
        let font = FontSelection {
            family: ui.get_family().to_string(),
            size_pt: size,
            weight: weight_keyword(ui.get_weight()),
            slant: editor.slant.clone(),
            stretch: (!ui.get_face_stretch().is_empty()).then(|| ui.get_face_stretch().to_string()),
        };
        ltk_fonts::validate_selection(&font).map_err(message)?;
        match slot {
            GnomeFontSlot::Interface => patch.interface = Some(font),
            GnomeFontSlot::Document => patch.document = Some(font),
            GnomeFontSlot::Monospace => patch.monospace = Some(font),
            GnomeFontSlot::Titlebar => patch.titlebar = Some(font),
        }
    } else if previous.size_pt.unwrap_or(12.) != size {
        patch.resize = Some(FontResize { slot, size });
    }
    let scale = ui.get_text_scale() as u16;
    if scale != baseline.text_scaling_percent {
        patch.text_scaling_percent = Some(scale);
    }
    if let Some(&choice) = ANTIALIASING_VALUES.get(ui.get_antialias() as usize) {
        if choice != baseline.antialiasing {
            patch.antialiasing = Some(choice.into());
        }
    }
    if let Some(&choice) = HINTING_VALUES.get(ui.get_hinting() as usize) {
        if choice != baseline.hinting {
            patch.hinting = Some(choice.into());
        }
    }
    if let Some(&choice) = RGBA_ORDER_VALUES.get(ui.get_rgba_order() as usize) {
        if choice != baseline.rgba_order {
            patch.rgba_order = Some(choice.into());
        }
    }
    Ok(patch)
}

fn attach_editor(ui: &FontSettings, state: &Rc<RefCell<Editor>>, tx: &SyncSender<Request>) {
    let editor = state.clone();
    let window = ui.as_weak();
    ui.on_find(move || {
        if let Some(ui) = window.upgrade() {
            show_search(&ui, &mut editor.borrow_mut());
        }
    });

    let editor = state.clone();
    let window = ui.as_weak();
    ui.on_choose(move |index| {
        let Some(ui) = window.upgrade() else { return };
        let mut state = editor.borrow_mut();
        let Some(face) = state.visible_faces.get(index as usize).cloned() else {
            return;
        };
        if ui.get_size_in_px() {
            if let Ok(pixels) = ui.get_size_text().parse::<f64>() {
                ui.set_size_text((pixels * 0.75).to_string().into());
            }
            ui.set_size_in_px(false);
        }
        ui.set_family(face.family.as_str().into());
        ui.set_weight(weight_number(Some(weight_name(face.weight))));
        state.slant = slant_name(face.slant).map(str::to_owned);
        ui.set_italic(state.slant.is_some());
        ui.set_face_stretch(stretch_name(face.width).unwrap_or_default().into());
        state.font_changed = true;
        ui.set_dirty(true);
    });

    let editor = state.clone();
    let window = ui.as_weak();
    ui.on_select_slot(move || {
        if let Some(ui) = window.upgrade() {
            show_baseline(&ui, &mut editor.borrow_mut());
        }
    });
    let window = ui.as_weak();
    ui.on_changed(move || {
        if let Some(ui) = window.upgrade() {
            ui.set_dirty(true);
        }
    });

    let requests = tx.clone();
    let window = ui.as_weak();
    ui.on_reload(move || {
        if let Some(ui) = window.upgrade() {
            send(&ui, &requests, Request::Reload);
        }
    });
    let requests = tx.clone();
    let window = ui.as_weak();
    ui.on_enable_fonts(move || {
        if let Some(ui) = window.upgrade() {
            send(&ui, &requests, Request::Enable);
        }
    });

    let requests = tx.clone();
    let window = ui.as_weak();
    let editor = state.clone();
    ui.on_apply(move || {
        let Some(ui) = window.upgrade() else { return };
        let editor = editor.borrow();
        let Some(baseline) = editor.baseline.clone() else {
            return;
        };
        match make_patch(&ui, &editor) {
            Ok(patch) if patch.is_empty() => ui.set_dirty(false),
            Ok(patch) => send(&ui, &requests, Request::Apply(Box::new((patch, baseline)))),
            Err(error) => ui.set_status(error.into()),
        }
    });

    let requests = tx.clone();
    let window = ui.as_weak();
    let editor = state.clone();
    ui.on_undo(move || {
        let Some(ui) = window.upgrade() else { return };
        if let Some(undo) = editor.borrow().undo.clone() {
            send(&ui, &requests, Request::Undo(undo));
        }
    });

    let requests = tx.clone();
    let window = ui.as_weak();
    ui.on_pick_font(move || {
        if let Some(ui) = window.upgrade() {
            send(&ui, &requests, Request::PickFont);
        }
    });
    let requests = tx.clone();
    let window = ui.as_weak();
    ui.on_import_font(move || {
        let Some(ui) = window.upgrade() else { return };
        let path = PathBuf::from(ui.get_import_path().as_str());
        if path.is_absolute() {
            send(&ui, &requests, Request::Import(path));
        } else {
            ui.set_status("请输入字体文件的绝对路径。".into());
        }
    });
    let requests = tx.clone();
    let window = ui.as_weak();
    let editor = state.clone();
    ui.on_remove_font(move |index| {
        let Some(ui) = window.upgrade() else { return };
        if let Some(font) = editor.borrow().imported.get(index as usize) {
            send(&ui, &requests, Request::Remove(font.sha256.clone()));
        }
    });

    let requests = tx.clone();
    let window = ui.as_weak();
    let editor = state.clone();
    ui.on_save_advanced(move || {
        if let Some(ui) = window.upgrade() {
            save_advanced(&ui, &requests, &editor.borrow(), false);
        }
    });
    let requests = tx.clone();
    let window = ui.as_weak();
    let editor = state.clone();
    ui.on_reset_advanced(move || {
        if let Some(ui) = window.upgrade() {
            save_advanced(&ui, &requests, &editor.borrow(), true);
        }
    });
    let requests = tx.clone();
    let window = ui.as_weak();
    ui.on_takeover_external(move |file, sha256| {
        if let Some(ui) = window.upgrade() {
            send(
                &ui,
                &requests,
                Request::TakeoverExternal {
                    file: file.to_string(),
                    sha256: sha256.to_string(),
                },
            );
        }
    });
    let requests = tx.clone();
    let window = ui.as_weak();
    ui.on_restore_external(move |file| {
        if let Some(ui) = window.upgrade() {
            send(
                &ui,
                &requests,
                Request::RestoreExternal {
                    file: file.to_string(),
                },
            );
        }
    });
}

fn parse_width_families_input(raw: &str) -> Vec<String> {
    raw.split([',', '，', ';', '；'])
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

fn scope_to_index(scope: FontsWidthScope) -> i32 {
    match scope {
        FontsWidthScope::Families => 0,
        FontsWidthScope::Global => 1,
    }
}

fn index_to_scope(index: i32) -> FontsWidthScope {
    if index == 1 {
        FontsWidthScope::Global
    } else {
        FontsWidthScope::Families
    }
}

fn advanced_values(ui: &FontSettings) -> (u16, u8, FontsWidthScope, Vec<String>) {
    let scope = index_to_scope(ui.get_width_scope());
    let families = if scope == FontsWidthScope::Families {
        parse_width_families_input(ui.get_width_families().as_str())
    } else {
        Vec::new()
    };
    (
        (ui.get_spacing() * 10.).round() as u16,
        ui.get_width_percent().round() as u8,
        scope,
        families,
    )
}

fn width_dirty(ui: &FontSettings, advanced: &AdvancedStatus) -> bool {
    let (_, width, scope, families) = advanced_values(ui);
    if width != advanced.fontconfig.width_percent {
        return true;
    }
    if width < 100 {
        let normalized = ltk_fonts::normalize_width_families(&families).unwrap_or(families);
        return scope != advanced.fontconfig.scope || normalized != advanced.fontconfig.families;
    }
    false
}

fn save_advanced(ui: &FontSettings, requests: &SyncSender<Request>, editor: &Editor, reset: bool) {
    let Some(baseline) = &editor.advanced else {
        return;
    };
    let (spacing, width, scope, families) = if reset {
        (0, 100, FontsWidthScope::Global, Vec::new())
    } else {
        advanced_values(ui)
    };
    let spacing = (spacing != baseline.gtk.letter_spacing_tenths_px
        || baseline.gtk.gtk4_legacy_selector)
        .then_some(spacing);
    let width_changed = if reset {
        baseline.fontconfig.width_percent != 100 || baseline.fontconfig.config_present
    } else {
        width != baseline.fontconfig.width_percent
            || (width < 100
                && (scope != baseline.fontconfig.scope || families != baseline.fontconfig.families))
    };
    if !reset && width_changed && width < 100 && scope == FontsWidthScope::Families {
        if families.is_empty() {
            ui.set_status("请至少填写一个字体家族名称，或改用“全局字体”模式。".into());
            return;
        }
        if let Err(err) = ltk_fonts::normalize_width_families(&families) {
            ui.set_status(err.to_string().into());
            return;
        }
    }
    let width_req = width_changed.then_some(WidthRequest {
        percent: width,
        scope,
        families,
    });
    if spacing.is_none() && width_req.is_none() {
        ui.set_spacing(baseline.gtk.letter_spacing_tenths_px as f32 / 10.);
        ui.set_width_percent(baseline.fontconfig.width_percent as f32);
        return;
    }
    send(
        ui,
        requests,
        Request::Advanced(Box::new(AdvancedEdit {
            spacing,
            width: width_req,
            baseline: baseline.clone(),
        })),
    );
}

fn send(ui: &FontSettings, requests: &SyncSender<Request>, request: Request) {
    if requests.try_send(request).is_ok() {
        ui.set_busy(true);
    } else {
        ui.set_status("字体后端正忙，请稍后重试。".into());
    }
}

fn update_state(
    ui: &FontSettings,
    editor: &mut Editor,
    response: Response,
    requests: &SyncSender<Request>,
) {
    match response {
        Response::Catalog(catalog) => {
            editor.catalog = catalog;
            show_search(ui, editor);
        }
        Response::State(Ok((settings, enabled)), reload) => {
            ui.set_enabled(enabled);
            ui.set_ready(settings.is_some());
            let Some(settings) = settings else {
                if reload {
                    ui.set_status("当前无法读取 GNOME 系统字体，导入与高级设置仍可用。".into());
                    ui.set_busy(false);
                }
                return;
            };
            if reload || !ui.get_dirty() {
                if reload || editor.baseline.as_ref() != Some(settings.as_ref()) {
                    editor.baseline = Some(*settings);
                    show_baseline(ui, editor);
                }
                if reload {
                    let status = if ui.get_portable() {
                        "便携模式 · GNOME 系统设置只读，导入与高级设置写入便携目录。"
                    } else {
                        "字体与高级设置分别保存。"
                    };
                    ui.set_status(status.into());
                }
            } else if editor.baseline.as_ref() != Some(settings.as_ref()) {
                ui.set_status(
                    "GNOME 字体设置在编辑期间已变化。应用时会检查冲突，也可以重新读取。".into(),
                );
            }
            if reload {
                ui.set_busy(false);
            }
        }
        Response::State(Err(error), true)
        | Response::Write(Err(error))
        | Response::Applied(Err(error))
        | Response::Restored(Err(error)) => {
            ui.set_status(error.into());
            ui.set_busy(false);
        }
        Response::State(Err(_), false) => {}
        Response::Write(Ok(())) => {
            send(ui, requests, Request::Reload);
        }
        Response::Applied(Ok((settings, undo))) => {
            editor.baseline = Some(*settings);
            show_baseline(ui, editor);
            if !undo.is_empty() {
                editor.undo = Some(undo);
            }
            ui.set_can_undo(editor.undo.is_some());
            ui.set_busy(false);
            ui.set_status("系统字体设置已应用。".into());
        }
        Response::Restored(Ok(settings)) => {
            editor.baseline = Some(*settings);
            editor.undo = None;
            ui.set_can_undo(false);
            show_baseline(ui, editor);
            ui.set_busy(false);
            ui.set_status("已撤销本次应用的系统字体设置。".into());
        }
        Response::Imported(Ok(fonts)) => {
            let labels: Vec<slint::SharedString> =
                fonts.iter().map(|font| font.file.as_str().into()).collect();
            ui.set_imported_fonts(ModelRc::from(labels.as_slice()));
            ui.set_imported_index(-1);
            ui.set_confirm_remove(false);
            editor.imported = fonts;
        }
        Response::Advanced(Ok((status, conflict_summary))) => {
            let conflict = status.gtk.conflict || status.fontconfig.conflict;
            ui.set_advanced_ready(!conflict);
            ui.set_advanced_error(if conflict {
                "高级字体配置存在冲突。".into()
            } else if status.gtk.gtk4_legacy_selector {
                "重新保存字距可更新 GTK4 文本框规则。".into()
            } else {
                "".into()
            });
            ui.set_spacing(status.gtk.letter_spacing_tenths_px as f32 / 10.);
            ui.set_width_percent(status.fontconfig.width_percent as f32);
            let display_scope = if status.fontconfig.config_present {
                status.fontconfig.scope
            } else {
                FontsWidthScope::Families
            };
            ui.set_width_scope(scope_to_index(display_scope));
            ui.set_width_families(status.fontconfig.families.join(", ").into());
            ui.set_external_matrix_warning(conflict_summary.warning.into());
            ui.set_external_takeover_file(conflict_summary.takeover_file.into());
            ui.set_external_takeover_sha(conflict_summary.takeover_sha.into());
            ui.set_external_takeover_simple(conflict_summary.takeover_simple);
            ui.set_external_restore_file(conflict_summary.restore_file.into());
            ui.set_confirm_takeover(false);
            editor.advanced = Some(*status);
        }
        Response::Imported(Err(error)) => {
            editor.imported.clear();
            ui.set_imported_fonts(ModelRc::default());
            ui.set_imported_index(-1);
            ui.set_confirm_remove(false);
            ui.set_status(error.into());
        }
        Response::Advanced(Err(error)) => {
            editor.advanced = None;
            ui.set_advanced_ready(false);
            ui.set_advanced_error(error.into());
        }
        Response::LocalWrite(result) => {
            ui.set_busy(false);
            ui.set_status(result.unwrap_or_else(|error| error).into());
        }
        Response::Picked(result) => {
            ui.set_busy(false);
            match result {
                Ok(Some(path)) => ui.set_import_path(path.into()),
                Ok(None) => {}
                Err(error) => ui.set_status(error.into()),
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    run(Options::parse().portable.as_deref())
}

fn run(portable: Option<&Path>) -> Result<(), Box<dyn std::error::Error>> {
    let paths = AppPaths::resolve_with_portable(portable)?;
    let _lock = match SingleInstanceLock::acquire(paths.runtime_dir.join("font-settings.lock")) {
        Ok(lock) => lock,
        Err(CoreError::AlreadyRunning { .. }) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    slint::BackendSelector::new().select()?;
    slint::set_xdg_app_id("org.linuxtoolkit.FontSettings")?;
    let ui = FontSettings::new()?;
    ui.set_portable(paths.portable);
    ui.set_file_picker(executable_exists(ZENITY));
    let (requests, backend_rx) = mpsc::sync_channel(1);
    let (backend_tx, responses) = mpsc::channel();
    thread::Builder::new()
        .name("font-settings".into())
        .spawn(move || settings_worker(paths, backend_rx, backend_tx))?;
    let mut preview_worker = PreviewWorker::start()?;

    let editor = Rc::new(RefCell::new(Editor::default()));
    attach_editor(&ui, &editor, &requests);
    let monitor = GnomeFontWatch::start().ok();
    send(&ui, &requests, Request::Reload);
    let window = ui.as_weak();
    let timer = Timer::default();
    let mut last_watch = Instant::now();
    // Recheck once after subscription startup to cover a change while the children connect.
    let mut startup_check = Some(last_watch + Duration::from_secs(1));
    let mut watching = false;
    let mut pending_watch = false;
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(40),
        move || {
            let Some(ui) = window.upgrade() else { return };
            let mut editor = editor.borrow_mut();
            while let Ok(response) = responses.try_recv() {
                if matches!(response, Response::State(_, false)) {
                    watching = false;
                }
                if let Response::Catalog(catalog) = &response {
                    if !editor.catalog.faces.is_empty() && editor.catalog != *catalog {
                        match PreviewWorker::start() {
                            Ok(worker) => {
                                preview_worker = worker;
                                editor.last_preview = None;
                            }
                            Err(error) => {
                                ui.set_status(format!("无法刷新字体预览：{error}").into())
                            }
                        }
                    }
                }
                update_state(&ui, &mut editor, response, &requests);
            }
            pending_watch |= monitor.as_ref().is_some_and(GnomeFontWatch::take_changed);
            if startup_check.is_some_and(|deadline| Instant::now() >= deadline) {
                startup_check = None;
                pending_watch = true;
            }
            if !monitor.as_ref().is_some_and(GnomeFontWatch::is_running)
                && last_watch.elapsed() >= Duration::from_secs(2)
            {
                pending_watch = true;
            }
            if !ui.get_busy()
                && !watching
                && pending_watch
                && requests.try_send(Request::Watch).is_ok()
            {
                pending_watch = false;
                watching = true;
                last_watch = Instant::now();
            }
            for frame in preview_worker.frames.try_iter() {
                match frame {
                    Ok(frame) => ui.set_preview(Image::from_rgba8(frame)),
                    Err(error) => ui.set_status(format!("字体预览无法渲染：{error}").into()),
                }
            }
            ui.set_preview_ratio(ui.get_width_percent() / 100.);
            if let Some(advanced) = &editor.advanced {
                let (spacing, _, _, _) = advanced_values(&ui);
                ui.set_advanced_dirty(
                    advanced.gtk.gtk4_legacy_selector
                        || spacing != advanced.gtk.letter_spacing_tenths_px
                        || width_dirty(&ui, advanced),
                );
            }
            if let Ok(size) = ui.get_size_text().parse::<f32>() {
                let points = if ui.get_size_in_px() {
                    size * 0.75
                } else {
                    size
                };
                if (4. ..=72.).contains(&points) {
                    let request = Preview {
                        family: ui.get_family().to_string(),
                        size: (points * 96. / 72. * ui.get_text_scale() as f32 / 100.).min(70.),
                        weight: ui.get_weight(),
                        italic: ui.get_italic(),
                        spacing: ui.get_spacing(),
                    };
                    if editor.last_preview.as_ref() != Some(&request)
                        && preview_worker.requests.try_send(request.clone()).is_ok()
                    {
                        editor.last_preview = Some(request);
                    }
                }
            }
        },
    );
    ui.run()?;
    Ok(())
}
