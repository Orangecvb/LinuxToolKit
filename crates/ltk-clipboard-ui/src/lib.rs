//! Generated Slint bindings for the clipboard history panel and tray.
#![allow(missing_docs)]

#[cfg(feature = "desktop-gui")]
slint::slint! {

    #[edition = "1.19"]
    import { Button, ComboBox, LineEdit, TextEdit, ScrollView, Palette } from "std-widgets.slint";

    export struct ClipboardRow {
        ident: string,
        kind: string,
        preview: string,
        label: string,
        source: string,
        detail: string,
        favorite: bool,
    }

    export component ClipboardPanel inherits Window {
        title: "LinuxToolKit · 剪贴板历史";
        preferred-width: 1080px;
        preferred-height: 680px;
        min-width: 840px;
        min-height: 520px;
        background: Palette.background;

        in-out property <[ClipboardRow]> rows;
        in-out property <int> selected-index: -1;
        in-out property <string> search-text;
        in-out property <bool> regex-mode;
        in-out property <int> kind-filter;
        in-out property <bool> favorites-only;
        in-out property <bool> recycle-mode;
        in-out property <bool> private-mode;
        in-out property <string> selected-kind;
        in-out property <string> selected-text;
        in-out property <string> selected-label;
        in-out property <string> selected-meta;
        in-out property <bool> selected-favorite;
        in-out property <bool> selected-sensitive;
        in-out property <image> preview-image;
        in-out property <string> status: "就绪";
        in-out property <string> import-path;
        in-out property <string> export-path;

        callback search();
        callback select-index(int);
        callback select-prev();
        callback select-next();
        callback toggle-favorite();
        callback save-text();
        callback save-label();
        callback copy-selected();
        callback delete-selected();
        callback restore-selected();
        callback clear-history();
        callback toggle-private();
        callback import-history();
        callback export-history();
        callback close-panel();

        public function focus-edit() {
            text-edit.focus();
        }
        public function focus-list() {
            list-focus.focus();
        }
        public function focus-label() {
            label-field.focus();
        }
        public function focus-search() {
            search-field.focus();
        }

        FocusScope {
            width: 100%;
            height: 100%;
            capture-key-pressed(event) => {
                if (event.modifiers.control && (event.text == "f" || event.text == "F")) {
                    search-field.focus();
                    return accept;
                }
                if (event.text == Key.Escape) {
                    root.close-panel();
                    return accept;
                }
                return reject;
            }

            VerticalLayout {
            padding: 18px;
            spacing: 12px;

            HorizontalLayout {
                spacing: 10px;
                Text { text: "剪贴板历史"; color: Palette.foreground; font-size: 22px; font-weight: 800; vertical-alignment: center; }
                Rectangle {
                    background: root.private-mode ? #fde8e8 : #e3f5ec;
                    border-radius: 10px;
                    height: 24px;
                    HorizontalLayout {
                        padding-left: 10px;
                        padding-right: 10px;
                        Text {
                            text: root.private-mode ? "私密模式 · 历史已隐藏" : "本地加密 · 正常模式";
                            color: root.private-mode ? #b33a3a : #1f8a58;
                            font-size: 11.5px;
                            font-weight: 700;
                            vertical-alignment: center;
                        }
                    }
                }
                Rectangle { horizontal-stretch: 1; }
                Button { text: root.private-mode ? "退出私密模式" : "进入私密模式"; clicked => { root.toggle-private(); } }
                Button { text: "清空非收藏"; enabled: !root.recycle-mode && !root.private-mode; clicked => { root.clear-history(); } }
                Button { text: "刷新"; clicked => { root.search(); } }
            }

            HorizontalLayout {
                spacing: 8px;
                search-field := LineEdit {
                    text <=> root.search-text;
                    placeholder-text: "搜索文本、标签、来源（子串或正则）";
                    accepted => { root.search(); }
                }
                Button { text: root.regex-mode ? "正则：开" : "正则：关"; clicked => { root.regex-mode = !root.regex-mode; root.search(); } }
                Button { text: "搜索"; primary: true; clicked => { root.search(); } }
            }

            HorizontalLayout {
                spacing: 8px;
                ComboBox {
                    model: ["全部类型", "文本", "图片", "文件链接"];
                    current-index <=> root.kind-filter;
                    enabled: !root.private-mode;
                    selected(_) => { root.search(); }
                }
                Button { text: root.favorites-only ? "显示所有条目" : "仅显示收藏"; enabled: !root.private-mode; clicked => { root.favorites-only = !root.favorites-only; root.search(); } }
                Button { text: root.recycle-mode ? "查看历史" : "查看回收站"; enabled: !root.private-mode; clicked => { root.recycle-mode = !root.recycle-mode; root.search(); } }
            }

            HorizontalLayout {
                spacing: 14px;
                list-focus := FocusScope {
                    width: 340px;
                    height: 100%;
                    key-pressed(event) => {
                        if (event.text == Key.UpArrow) { root.select-prev(); return accept; }
                        if (event.text == Key.DownArrow) { root.select-next(); return accept; }
                        if (event.text == Key.Return) {
                            if (root.recycle-mode) { root.restore-selected(); } else { root.copy-selected(); }
                            return accept;
                        }
                        if (event.text == Key.Delete && !root.recycle-mode) { root.delete-selected(); return accept; }
                        if (event.text == Key.F2 && !root.recycle-mode) { root.save-text(); return accept; }
                        if (!root.recycle-mode && (event.text == "p" || event.text == "P")) { root.toggle-favorite(); return accept; }
                        if (event.text == "e" || event.text == "E") { root.focus-edit(); return accept; }
                        if (event.text == "l" || event.text == "L") { root.focus-label(); return accept; }
                        return reject;
                    }
                    ScrollView {
                        for row[idx] in root.rows : Rectangle {
                            height: 78px;
                            width: parent.width;
                            background: idx == root.selected-index ? Palette.selection-background : Palette.alternate-background;
                            border-radius: 10px;
                            border-width: 1px;
                            border-color: idx == root.selected-index ? #3584e4 : Palette.border;
                            Rectangle {
                                x: 0px;
                                y: 10px;
                                width: 4px;
                                height: parent.height - 20px;
                                border-radius: 2px;
                                background: idx == root.selected-index ? #3584e4 : transparent;
                            }
                            VerticalLayout {
                                padding-left: 12px;
                                padding-right: 10px;
                                padding-top: 8px;
                                padding-bottom: 8px;
                                spacing: 3px;
                                HorizontalLayout {
                                    spacing: 6px;
                                    Text { text: row.ident; color: Palette.foreground; font-size: 13px; font-weight: 700; }
                                    Text { text: "[" + row.kind + "]"; color: Palette.foreground; opacity: 0.75; font-size: 11px; vertical-alignment: center; }
                                    Rectangle { horizontal-stretch: 1; }
                                    Text { text: row.favorite ? "★" : ""; color: #d99a00; font-size: 14px; }
                                }
                                Text { text: row.label == "" ? row.preview : row.label + " · " + row.preview; color: Palette.foreground; font-size: 13.5px; overflow: elide; }
                                Text { text: row.source + " · " + row.detail; color: Palette.foreground; font-size: 11px; opacity: 0.72; overflow: elide; }
                            }
                            TouchArea {
                                clicked => { root.selected-index = idx; root.select-index(idx); list-focus.focus(); }
                            }
                        }
                    }
                }

                VerticalLayout {
                    horizontal-stretch: 1;
                    spacing: 8px;
                    Text { text: root.selected-meta; color: Palette.foreground; font-size: 13px; overflow: elide; }
                    if root.selected-sensitive: Text { text: "敏感条目内容已隐藏，默认不可编辑或复制"; color: #b33a3a; font-size: 12px; }
                    Rectangle {
                        visible: root.selected-kind == "image";
                        height: 260px;
                        background: Palette.alternate-background;
                        border-radius: 6px;
                        Image { source: root.preview-image; image-fit: contain; width: 100%; height: 100%; }
                    }
                    text-edit := TextEdit {
                        visible: root.selected-kind != "image";
                        text <=> root.selected-text;
                        read-only: root.selected-kind != "text" || root.selected-sensitive || root.recycle-mode;
                        min-height: 220px;
                        font-size: 15px;
                        wrap: word-wrap;
                    }
                    HorizontalLayout {
                        spacing: 8px;
                        label-field := LineEdit { text <=> root.selected-label; placeholder-text: "自定义标签（最多 128 字符）"; enabled: !root.recycle-mode; }
                        Button { text: "保存标签"; enabled: root.selected-index >= 0 && !root.recycle-mode; clicked => { root.save-label(); } }
                    }
                    HorizontalLayout {
                        spacing: 8px;
                        if !root.recycle-mode: Button { text: root.selected-favorite ? "取消置顶" : "置顶"; enabled: root.selected-index >= 0; clicked => { root.toggle-favorite(); } }
                        if !root.recycle-mode: Button { text: "保存文本"; enabled: root.selected-kind == "text" && !root.selected-sensitive; clicked => { root.save-text(); } }
                        if !root.recycle-mode: Button { text: "复制并提示粘贴"; primary: true; enabled: root.selected-index >= 0 && !root.selected-sensitive; clicked => { root.copy-selected(); } }
                        if !root.recycle-mode: Button { text: "移入回收站"; enabled: root.selected-index >= 0; clicked => { root.delete-selected(); } }
                        if root.recycle-mode: Button { text: "还原所选条目"; primary: true; enabled: root.selected-index >= 0; clicked => { root.restore-selected(); } }
                    }
                }
            }

            HorizontalLayout {
                spacing: 8px;
                LineEdit { text <=> root.import-path; placeholder-text: "导入 JSON 路径"; }
                Button { text: "导入"; clicked => { root.import-history(); } }
                LineEdit { text <=> root.export-path; placeholder-text: "导出 JSON 路径（私有 0600）"; }
                Button { text: "导出"; clicked => { root.export-history(); } }
            }

            Rectangle {
                height: 30px;
                background: Palette.alternate-background;
                border-radius: 8px;
                border-width: 1px;
                border-color: Palette.border;
                HorizontalLayout {
                    padding-left: 10px;
                    padding-right: 10px;
                    Text { text: root.status; color: Palette.foreground; font-size: 12px; vertical-alignment: center; wrap: word-wrap; }
                }
            }
            }
        }
    }

    export component ClipboardTray inherits SystemTrayIcon {
        in property <image> tray-icon;
        in property <string> private-label: "进入私密模式";
        callback toggle-panel();
        callback toggle-private();
        callback quit();
        icon: root.tray-icon;
        tooltip: "LinuxToolKit 剪贴板历史";
        title: "LinuxToolKit Clipboard";
        clicked => { root.toggle-panel(); }
        Menu {
            MenuItem { title: "打开/隐藏剪贴板历史"; activated => { root.toggle-panel(); } }
            MenuItem { title: root.private-label; activated => { root.toggle-private(); } }
            MenuSeparator {}
            MenuItem { title: "退出"; activated => { root.quit(); } }
        }
    }

}

#[cfg(all(test, feature = "desktop-gui"))]
mod tests {
    use super::*;
    use slint::platform::{
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
        Platform, WindowAdapter,
    };
    use slint::{
        ComponentHandle, ModelRc, PhysicalSize, PlatformError, Rgba8Pixel, SharedPixelBuffer,
        VecModel,
    };
    use std::rc::Rc;

    struct Headless;
    impl Platform for Headless {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
        }
    }

    #[test]
    fn clipboard_panel_renders_rows_and_image_preview() -> Result<(), Box<dyn std::error::Error>> {
        slint::platform::set_platform(Box::new(Headless))?;
        let ui = ClipboardPanel::new()?;
        ui.window().set_size(PhysicalSize::new(1080, 680));
        let rows = Rc::new(VecModel::from(vec![
            ClipboardRow {
                ident: "#1".into(),
                kind: "text".into(),
                preview: "alpha preview".into(),
                label: "工作".into(),
                source: "org.gnome.Terminal".into(),
                detail: "12-27 10:00 · 12 B".into(),
                favorite: true,
            },
            ClipboardRow {
                ident: "#2".into(),
                kind: "image".into(),
                preview: "[image image/png 2x2 16B]".into(),
                label: "".into(),
                source: "screenshot".into(),
                detail: "12-27 10:01 · 16 B".into(),
                favorite: false,
            },
        ]));
        ui.set_rows(ModelRc::from(rows));
        ui.set_selected_index(0);
        ui.set_selected_kind("text".into());
        ui.set_selected_text("alpha preview".into());
        ui.set_selected_label("工作".into());
        ui.set_selected_meta("#1 · text".into());
        ui.set_selected_favorite(true);
        ui.show()?;
        let text_frame = ui.window().take_snapshot()?;
        assert!(!text_frame.as_slice().is_empty());

        ui.set_selected_index(1);
        ui.set_selected_kind("image".into());
        ui.set_selected_favorite(false);
        ui.set_selected_meta("#2 · image".into());
        let pixels = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
            &[
                255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255,
            ],
            2,
            2,
        );
        ui.set_preview_image(slint::Image::from_rgba8(pixels));
        let image_frame = ui.window().take_snapshot()?;
        assert!(!image_frame.as_slice().is_empty());
        ui.hide()?;
        Ok(())
    }
}
