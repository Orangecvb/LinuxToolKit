// SPDX-License-Identifier: GPL-3.0-only
use super::{background, HubWindow, NativeCommands, RuleRowData};
use ltk_platform::{
    apply_gnome_touchpad_patch, probe_touchpad_report, read_gnome_touchpad_settings,
    GnomeTouchpadSettings, TouchpadSettingsPatch,
};
use serde::Deserialize;
use serde_json::Value;
use slint::{ComponentHandle, ModelRc, VecModel};
use std::path::PathBuf;
use std::rc::Rc;

#[derive(Deserialize)]
struct RuleEntry {
    index: i32,
    rule: Value,
}

fn render_rules(window: &HubWindow, entries: Vec<RuleEntry>) {
    let rows = entries
        .into_iter()
        .map(|entry| {
            let trigger = &entry.rule["trigger"];
            let summary = match trigger["kind"].as_str() {
                Some("swipe") => {
                    format!("{} 指滑动 · {}", trigger["fingers"], trigger["direction"])
                }
                Some("shortcut") => format!("快捷键 · {}", trigger["accelerator"]),
                Some("button") => format!("鼠标按键 · {}", trigger["button"]),
                _ => "手势规则".into(),
            };
            let scope = entry.rule["application"].as_str().unwrap_or("全局");
            RuleRowData {
                index: entry.index,
                summary: format!("{summary} · {scope}").into(),
                action: entry.rule["action"].as_str().unwrap_or("").into(),
                expected: entry.rule.to_string().into(),
            }
        })
        .collect::<Vec<_>>();
    window.set_tp_rules(ModelRc::new(VecModel::from(rows)));
}

fn display_touchpad(window: &HubWindow, current: GnomeTouchpadSettings) {
    window.set_tp_natural_scroll(current.natural_scroll);
    window.set_tp_tap_to_click(current.tap_to_click);
    window.set_tp_tap_and_drag(current.tap_and_drag);
    window.set_tp_dwt(current.disable_while_typing);
    window.set_tp_two_finger(current.two_finger_scrolling_enabled);
    window.set_tp_edge_scroll(current.edge_scrolling_enabled);
    window.set_tp_middle_emu(current.middle_click_emulation);
    window.set_tp_speed(current.speed as f32);
    window.set_tp_accel_index(match current.accel_profile.as_str() {
        "flat" => 1,
        "adaptive" => 2,
        _ => 0,
    });
    window.set_tp_click_index(match current.click_method.as_str() {
        "fingers" => 1,
        "areas" => 2,
        _ => 0,
    });
    window.set_tp_loaded(true);
}

fn gesture_rules(commands: &NativeCommands) -> Result<Vec<RuleEntry>, String> {
    commands.json(&["desktop", "rules"])
}

pub(super) fn wire(window: &HubWindow, commands: &NativeCommands, state_dir: PathBuf) {
    let weak = window.as_weak();
    let cli = commands.clone();
    window.on_tp_load(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let cli = cli.clone();
        background(
            &window,
            move || {
                let report = probe_touchpad_report();
                let names = report
                    .devices
                    .iter()
                    .map(|device| device.name.as_str())
                    .collect::<Vec<_>>()
                    .join("、");
                let names = if names.is_empty() {
                    "未发现触摸板".into()
                } else {
                    names
                };
                Ok((
                    names,
                    read_gnome_touchpad_settings().map_err(|e| e.to_string()),
                    gesture_rules(&cli),
                ))
            },
            |window, (names, settings, rules)| {
                window.set_tp_devices_summary(names.into());
                window.set_tp_loaded(false);
                if let Ok(settings) = settings {
                    display_touchpad(window, settings);
                }
                match rules {
                    Ok(rules) => render_rules(window, rules),
                    Err(err) => window.set_status_bar(err.into()),
                }
            },
        );
    });

    let weak = window.as_weak();
    window.on_tp_apply(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        if window.get_portable_mode() || !window.get_tp_loaded() {
            return;
        }
        let patch = TouchpadSettingsPatch {
            natural_scroll: Some(window.get_tp_natural_scroll()),
            tap_to_click: Some(window.get_tp_tap_to_click()),
            tap_and_drag: Some(window.get_tp_tap_and_drag()),
            disable_while_typing: Some(window.get_tp_dwt()),
            two_finger_scrolling_enabled: Some(window.get_tp_two_finger()),
            edge_scrolling_enabled: Some(window.get_tp_edge_scroll()),
            middle_click_emulation: Some(window.get_tp_middle_emu()),
            speed: Some(f64::from(window.get_tp_speed())),
            accel_profile: ["default", "flat", "adaptive"]
                .get(window.get_tp_accel_index() as usize)
                .map(|value| (*value).into()),
            click_method: ["default", "fingers", "areas"]
                .get(window.get_tp_click_index() as usize)
                .map(|value| (*value).into()),
            ..Default::default()
        };
        background(
            &window,
            move || apply_gnome_touchpad_patch(&patch).map_err(|err| err.to_string()),
            |window, current| {
                display_touchpad(window, current);
                window.set_status_bar("已应用 GNOME 触摸板设置".into());
            },
        );
    });

    let snapshot = Rc::new(state_dir.join("touchpad-snapshot.json"));
    window.set_tp_has_snapshot(snapshot.is_file());
    let weak = window.as_weak();
    let cli = commands.clone();
    let path = Rc::clone(&snapshot);
    window.on_tp_snapshot(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let (cli, path) = (cli.clone(), (*path).clone());
        background(
            &window,
            move || {
                cli.json::<Value>(&[
                    "touchpad",
                    "snapshot",
                    path.to_str().ok_or("快照路径不是 UTF-8")?,
                ])
            },
            |window, _| {
                window.set_tp_has_snapshot(true);
                window.set_status_bar("已保存触摸板快照".into());
            },
        );
    });
    let weak = window.as_weak();
    let cli = commands.clone();
    window.on_tp_restore(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        if window.get_portable_mode() {
            return;
        }
        let (cli, path) = (cli.clone(), (*snapshot).clone());
        background(
            &window,
            move || {
                cli.json(&[
                    "touchpad",
                    "restore",
                    path.to_str().ok_or("快照路径不是 UTF-8")?,
                ])
            },
            |window, current| {
                display_touchpad(window, current);
                window.set_status_bar("已恢复触摸板快照".into());
            },
        );
    });

    let weak = window.as_weak();
    let cli = commands.clone();
    window.on_tp_add_rule(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let fingers = if window.get_new_rule_fingers() == 1 {
            "4"
        } else {
            "3"
        };
        let Some(&direction) =
            ["left", "right", "up", "down"].get(window.get_new_rule_dir() as usize)
        else {
            return;
        };
        let Some(&action) = [
            "tile_left",
            "tile_right",
            "previous_workspace",
            "next_workspace",
        ]
        .get(window.get_new_rule_action() as usize) else {
            return;
        };
        let application = window.get_new_rule_app().trim().to_owned();
        let cli = cli.clone();
        background(
            &window,
            move || {
                let mut args = vec![
                    "desktop",
                    "add-rule",
                    "--swipe-fingers",
                    fingers,
                    "--swipe-direction",
                    direction,
                    "--action",
                    action,
                ];
                if !application.is_empty() {
                    args.extend(["--application", application.as_str()]);
                }
                cli.output(&args)?;
                gesture_rules(&cli)
            },
            render_rules,
        );
    });
    let weak = window.as_weak();
    let cli = commands.clone();
    window.on_tp_remove_rule(move |index, expected| {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let cli = cli.clone();
        let expected = expected.to_string();
        background(
            &window,
            move || {
                cli.output(&[
                    "desktop",
                    "remove-rule",
                    &index.to_string(),
                    "--expected",
                    &expected,
                ])?;
                gesture_rules(&cli)
            },
            render_rules,
        );
    });

    let weak = window.as_weak();
    let cli = commands.clone();
    window.on_tray_load(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let cli = cli.clone();
        background(
            &window,
            move || {
                let settings = cli.json::<Value>(&["desktop", "config"])?;
                let list = cli.json::<Value>(&["tray", "list"]).map(|value| {
                    value["items"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|entry| entry["registration"].as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                });
                Ok((settings, list))
            },
            |window, (settings, list)| {
                window.set_tray_icon_size(settings["icon_size"].as_i64().unwrap_or(16) as i32);
                window.set_tray_spacing(settings["spacing"].as_i64().unwrap_or(6) as i32);
                window.set_tray_columns(settings["columns"].as_i64().unwrap_or(5) as i32);
                window.set_tray_loaded(true);
                window.set_tray_items_summary(match list {
                    Ok(items) if items.is_empty() => "当前会话没有注册托盘图标".into(),
                    Ok(items) => items.into(),
                    Err(err) => err.into(),
                });
            },
        );
    });
    let weak = window.as_weak();
    let cli = commands.clone();
    window.on_tray_save_layout(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        if !window.get_tray_loaded() {
            return;
        }
        let size = window.get_tray_icon_size().to_string();
        let spacing = window.get_tray_spacing().to_string();
        let columns = window.get_tray_columns().to_string();
        let cli = cli.clone();
        background(
            &window,
            move || {
                cli.output(&[
                    "desktop",
                    "set-tray",
                    "--icon-size",
                    &size,
                    "--spacing",
                    &spacing,
                    "--columns",
                    &columns,
                ])
            },
            |window, _| window.set_tray_desktop_summary("已保存托盘布局".into()),
        );
    });
}
