//! Generated bindings for the Slint preview window.
#![allow(missing_docs)] // Only Slint-generated types and accessors.
#[cfg(feature = "desktop-gui")]
slint::slint! {
    #[edition = "1.19"]
    import { Button, ScrollView, TextEdit } from "std-widgets.slint";
    export component Preview inherits Window {
        title: "LinuxToolKit · Preview";
        preferred-width: 720px;
        preferred-height: 520px;
        in property <image> picture;
        in property <string> contents;
        in property <bool> document;
        property <float> zoom: 1;
        callback window-menu();
        VerticalLayout {
            spacing: 6px;
            padding: 8px;
            HorizontalLayout {
                spacing: 8px;
                Rectangle {
                    preferred-width: 190px;
                    min-height: 36px;
                    background: menu.has-hover ? #3584e4 : #1c71d8;
                    border-radius: 9px;
                    Text { text: "置顶菜单 · Alt+Space"; color: white; font-weight: 600; horizontal-alignment: center; vertical-alignment: center; }
                    menu := TouchArea {
                        pointer-event(e) => {
                            if e.kind == PointerEventKind.down && e.button == PointerEventButton.left {
                                root.window-menu();
                            }
                        }
                    }
                }
                Button { text: "−"; clicked => {root.zoom = max(0.25,root.zoom / 1.25);} }
                Button { text: round(root.zoom * 100) + "%"; clicked => {root.zoom = 1;} }
                Button { text: "+"; clicked => {root.zoom = min(4,root.zoom * 1.25);} }
            }
            if root.document: TextEdit { text: root.contents; read-only: true; font-size: 16px * root.zoom; }
            if !root.document: ScrollView {
                content-width: max(self.visible-width,root.picture.width * 1px * root.zoom);
                content-height: max(self.visible-height,root.picture.height * 1px * root.zoom);
                Image {
                    source: root.picture;
                    width: root.picture.width * 1px * root.zoom;
                    height: root.picture.height * 1px * root.zoom;
                }
            }
        }
    }
}

#[cfg(feature = "desktop-gui")]
slint::slint! {
    #[edition = "1.19"]
    import { Button, TextEdit, Palette } from "std-widgets.slint";

    component Pane inherits Rectangle {
        in property <string> label;
        in property <bool> readonly;
        in property <bool> picture-mode;
        in property <image> picture;
        in-out property <string> contents;
        background: Palette.alternate-background;
        border-radius: 10px;
        border-color: Palette.border;
        border-width: 1px;
        VerticalLayout {
            padding: 14px;
            spacing: 10px;
            Text { text: root.label; color: Palette.alternate-foreground; font-size: 15px; font-weight: 600; }
            Rectangle { height: 1px; background: Palette.border; }
            if !root.picture-mode: TextEdit {
                text <=> root.contents;
                read-only: root.readonly;
                font-size: 18px;
                wrap: word-wrap;
            }
            if root.picture-mode: Image { source: root.picture; image-fit: contain; }
        }
    }

    export component Workbench inherits Window {
        title: "LinuxToolKit · 翻译工作台";
        public function use-dark-mode(dark: bool) {
            Palette.color-scheme = dark ? ColorScheme.dark : ColorScheme.light;
        }
        preferred-width: 1020px;
        preferred-height: 570px;
        min-width: 740px;
        min-height: 420px;
        background: Palette.background;
        in property <bool> picture-mode;
        in property <bool> online;
        in property <bool> busy;
        in property <bool> can-save;
        in property <string> source-language;
        in property <string> target-language;
        in property <string> destination;
        in property <string> status;
        in-out property <string> source-text;
        in-out property <string> translated-text;
        in property <image> before;
        in property <image> after;
        property <string> original;
        changed source-text => {
            if !root.busy && root.source-text != root.original {
                root.translated-text = "";
            }
        }
        callback translate-now();
        callback cancel();
        callback save();
        VerticalLayout {
            padding: 22px;
            spacing: 14px;
            HorizontalLayout {
                spacing: 12px;
                Text { text: root.picture-mode ? "截图翻译" : "文本翻译"; font-size: 24px; font-weight: 700; color: Palette.foreground; }
                Rectangle { horizontal-stretch: 1; }
                Text { text: root.destination; color: Palette.color-scheme == ColorScheme.dark ? (root.online ? #ffc986 : #78e5be) : (root.online ? #963e06 : #066b56); font-size: 14px; overflow: elide; }
            }
            HorizontalLayout {
                spacing: 14px;
                Pane {
                    label: "原文  ·  " + root.source-language;
                    contents <=> root.source-text;
                    picture-mode: root.picture-mode;
                    picture: root.before;
                    readonly: root.busy;
                    horizontal-stretch: 1;
                }
                Pane {
                    label: "译文  ·  " + root.target-language;
                    contents <=> root.translated-text;
                    picture-mode: root.picture-mode;
                    picture: root.after;
                    readonly: true;
                    horizontal-stretch: 1;
                }
            }
            HorizontalLayout {
                spacing: 10px;
                Text { text: root.status; color: Palette.foreground; font-size: 14px; horizontal-stretch: 1; wrap: word-wrap; }
                Button { text: "保存结果"; enabled: root.can-save && !root.busy && root.source-text == root.original && (root.picture-mode || root.translated-text != ""); clicked => { root.save(); } }
                if root.busy: Button { text: "取消"; clicked => { root.cancel(); } }
                if !root.busy: Button {
                    text: root.online ? (root.picture-mode ? "同意发送识别文本并翻译" : "同意发送文本并翻译") : "开始翻译";
                    primary: true;
                    clicked => { root.original = root.source-text; root.translate-now(); }
                }
            }
        }
    }
}

#[cfg(all(test, feature = "desktop-gui"))]
mod tests {
    use super::Workbench;
    use slint::{
        platform::{
            software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
            Platform, WindowAdapter,
        },
        ComponentHandle, PhysicalSize, PlatformError,
    };
    use std::rc::Rc;
    struct Headless;
    impl Platform for Headless {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
        }
    }

    #[test]
    fn translated_text_contrasts_with_both_themes() -> Result<(), Box<dyn std::error::Error>> {
        slint::platform::set_platform(Box::new(Headless))?;
        let ui = Workbench::new()?;
        ui.window().set_size(PhysicalSize::new(1020, 570));
        ui.show()?;
        for dark in [true, false] {
            ui.invoke_use_dark_mode(dark);
            ui.set_translated_text("".into());
            let blank = ui.window().take_snapshot()?;
            ui.set_translated_text("Readable translation".into());
            let rendered = ui.window().take_snapshot()?;
            let changed = blank
                .as_slice()
                .iter()
                .zip(rendered.as_slice())
                .filter(|(bg, fg)| {
                    if dark {
                        bg.r < 100 && fg.r > 180
                    } else {
                        bg.r > 180 && fg.r < 100
                    }
                })
                .count();
            assert!(
                changed > 40,
                "insufficient contrast for dark={dark}: {changed} pixels"
            );
            let corner = rendered.as_slice()[0].r;
            assert_eq!(corner < 128, dark);
        }
        ui.hide()?;
        Ok(())
    }
}
