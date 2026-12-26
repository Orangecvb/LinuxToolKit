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
                    preferred-width: 186px;
                    min-height: 34px;
                    background: menu.has-hover ? #3367aa : #255388;
                    border-radius: 5px;
                    Text { text: "置顶菜单 · Alt+Space"; color: white; horizontal-alignment: center; vertical-alignment: center; }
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
