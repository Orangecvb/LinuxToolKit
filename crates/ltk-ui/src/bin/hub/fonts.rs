// SPDX-License-Identifier: GPL-3.0-only
use super::{background, HubWindow};
use ltk_core::AppPaths;
use ltk_fonts::gnome::{FontResize, GnomeFontSlot};
use ltk_fonts::{
    apply_for_profile_with_undo, restore_for_profile, FontCatalog, FontProfile, FontSelection,
    GnomeFontSettings, GnomeFontUndo, GnomeSettingsPatch,
};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{Arc, Mutex},
};

const AA: [&str; 3] = ["none", "grayscale", "rgba"];
const HINT: [&str; 4] = ["none", "slight", "medium", "full"];
const RGBA: [&str; 5] = ["none", "rgba", "bgr", "vrgb", "vbgr"];

#[derive(Default)]
struct Fonts {
    catalog: Option<FontCatalog>,
    current: Option<GnomeFontSettings>,
    undo: Option<GnomeFontUndo>,
}

fn slot(index: i32) -> GnomeFontSlot {
    match index {
        1 => GnomeFontSlot::Document,
        2 => GnomeFontSlot::Monospace,
        3 => GnomeFontSlot::Titlebar,
        _ => GnomeFontSlot::Interface,
    }
}

fn index(values: &[&str], selection: &str) -> i32 {
    values
        .iter()
        .position(|value| *value == selection)
        .map_or(-1, |idx| idx as i32)
}

fn filter(window: &HubWindow, fonts: &Fonts) {
    let Some(catalog) = &fonts.catalog else {
        return;
    };
    let query = window.get_font_query().trim().to_lowercase();
    let spec = fonts
        .current
        .as_ref()
        .map(|c| slot(window.get_font_slot()).spec(c));
    let candidates = match window.get_font_filter_mode() {
        1 => catalog.filter_chinese(),
        2 => catalog.filter_monospace(),
        _ => catalog.faces.iter().collect(),
    };
    let mut families = BTreeSet::new();
    for candidate in candidates {
        if candidate
            .families
            .iter()
            .any(|family| family.to_lowercase().contains(&query))
            || candidate.family.to_lowercase().contains(&query)
        {
            families.insert(candidate.family.as_str());
        }
    }
    let matched: Vec<SharedString> = families
        .into_iter()
        .take(500)
        .map(SharedString::from)
        .collect();
    let selected = spec
        .and_then(|spec| matched.iter().position(|name| name.as_str() == spec.family))
        .map_or(-1, |idx| idx as i32);
    window.set_font_families(ModelRc::new(VecModel::from(matched)));
    window.set_font_family_index(selected);
}

fn show_current(window: &HubWindow, fonts: &Fonts) {
    if let Some(current) = &fonts.current {
        let spec = slot(window.get_font_slot()).spec(current);
        window.set_font_current_summary(format!("当前设置 · {}", spec.raw).into());
        window.set_font_size_text(spec.size_pt.unwrap_or(11.0).to_string().into());
        window.set_font_scale(i32::from(current.text_scaling_percent));
        window.set_font_aa(index(&AA, &current.antialiasing));
        window.set_font_hinting(index(&HINT, &current.hinting));
        window.set_font_rgba(index(&RGBA, &current.rgba_order));
        window.set_font_loaded(true);
    } else {
        window.set_font_loaded(false);
    }
    window.set_font_can_undo(fonts.undo.is_some());
    filter(window, fonts);
}

fn changed_option(values: &[&str], selected: i32, before: &str) -> Option<String> {
    values
        .get(selected as usize)
        .filter(|&&value| value != before)
        .map(ToString::to_string)
}

pub(super) fn wire(window: &HubWindow, paths: AppPaths, config: PathBuf) {
    let state = Arc::new(Mutex::new(Fonts::default()));
    let weak = window.as_weak();
    let status_state = Arc::clone(&state);
    let status_paths = paths.clone();
    let status_config = config.clone();
    window.on_font_load(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let (state, paths, config) = (
            Arc::clone(&status_state),
            status_paths.clone(),
            status_config.clone(),
        );
        background(
            &window,
            move || {
                let profile = FontProfile::new(&paths, &config);
                let advanced = profile.advanced_status().map_err(|err| err.to_string());
                let gnome = ltk_fonts::read_settings().ok();
                let catalog = FontCatalog::scan().map_err(|err| err.to_string())?;
                Ok((catalog, gnome, advanced))
            },
            move |window, (catalog, gnome, advanced)| {
                let Ok(mut fonts) = state.lock() else {
                    return;
                };
                fonts.catalog = Some(catalog);
                fonts.current = gnome;
                if fonts.current.is_none() {
                    window.set_font_current_summary("当前会话没有可读取的 GNOME 字体设置".into());
                }
                show_current(window, &fonts);
                let status = match advanced {
                    Ok(report) => format!(
                        "GTK 字距 {:.1} px · 字宽 {}%{}",
                        f64::from(report.gtk.letter_spacing_tenths_px) / 10.0,
                        report.fontconfig.width_percent,
                        if report.fontconfig.conflict || report.gtk.conflict {
                            " · 检测到配置冲突"
                        } else {
                            ""
                        }
                    ),
                    Err(err) => err,
                };
                window.set_font_conflict_summary(status.into());
            },
        );
    });

    let weak = window.as_weak();
    let model = Arc::clone(&state);
    window.on_font_find(move || {
        if let (Some(window), Ok(fonts)) = (weak.upgrade(), model.lock()) {
            filter(&window, &fonts);
        }
    });
    let weak = window.as_weak();
    let model = Arc::clone(&state);
    window.on_font_slot_changed(move |_| {
        if let (Some(window), Ok(fonts)) = (weak.upgrade(), model.lock()) {
            show_current(&window, &fonts);
        }
    });

    let weak = window.as_weak();
    let model = Arc::clone(&state);
    let apply_paths = paths.clone();
    let apply_config = config.clone();
    window.on_font_apply(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        if window.get_portable_mode() {
            return;
        }
        let Some(current) = model.lock().ok().and_then(|fonts| fonts.current.clone()) else {
            return;
        };
        let font_slot = slot(window.get_font_slot());
        let spec = font_slot.spec(&current);
        let Ok(size) = window.get_font_size_text().parse::<f64>() else {
            window.set_status_bar("请输入有效字号".into());
            return;
        };
        let chosen = window
            .get_font_families()
            .row_data(window.get_font_family_index() as usize);
        let mut patch = GnomeSettingsPatch {
            text_scaling_percent: u16::try_from(window.get_font_scale())
                .ok()
                .filter(|scale| *scale != current.text_scaling_percent),
            antialiasing: changed_option(&AA, window.get_font_aa(), &current.antialiasing),
            hinting: changed_option(&HINT, window.get_font_hinting(), &current.hinting),
            rgba_order: changed_option(&RGBA, window.get_font_rgba(), &current.rgba_order),
            ..Default::default()
        };
        if let Some(family) = chosen.filter(|family| family.as_str() != spec.family) {
            let selection = Some(FontSelection {
                family: family.to_string(),
                size_pt: size,
                weight: None,
                slant: None,
                stretch: None,
            });
            match font_slot {
                GnomeFontSlot::Interface => patch.interface = selection,
                GnomeFontSlot::Document => patch.document = selection,
                GnomeFontSlot::Monospace => patch.monospace = selection,
                GnomeFontSlot::Titlebar => patch.titlebar = selection,
            }
        } else if spec.size_pt != Some(size) {
            patch.resize = Some(FontResize {
                slot: font_slot,
                size,
            });
        }
        if patch.is_empty() {
            return;
        }
        let (paths, config, state) = (
            apply_paths.clone(),
            apply_config.clone(),
            Arc::clone(&model),
        );
        background(
            &window,
            move || {
                apply_for_profile_with_undo(&paths, &config, &patch, Some(&current))
                    .map_err(|err| err.to_string())
            },
            move |window, (current, undo)| {
                let Ok(mut fonts) = state.lock() else {
                    return;
                };
                fonts.current = Some(current);
                fonts.undo = Some(undo);
                show_current(window, &fonts);
                window.set_status_bar("已应用字体设置".into());
            },
        );
    });

    let weak = window.as_weak();
    window.on_font_undo(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        if window.get_portable_mode() {
            return;
        }
        let Some(undo) = state.lock().ok().and_then(|fonts| fonts.undo.clone()) else {
            return;
        };
        let (paths, config, state) = (paths.clone(), config.clone(), Arc::clone(&state));
        background(
            &window,
            move || restore_for_profile(&paths, &config, &undo).map_err(|err| err.to_string()),
            move |window, current| {
                let Ok(mut fonts) = state.lock() else {
                    return;
                };
                fonts.current = Some(current);
                fonts.undo = None;
                show_current(window, &fonts);
                window.set_status_bar("已撤销上次字体应用".into());
            },
        );
    });
}
