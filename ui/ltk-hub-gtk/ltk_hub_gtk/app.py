# SPDX-License-Identifier: GPL-3.0-only
"""Main Adw.Application and responsive NavigationSplitView window."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Optional

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("Gdk", "4.0")
gi.require_version("Gio", "2.0")

from gi.repository import Adw, Gdk, Gio, Gtk

from . import __version__
from .backend import BackendBridge, resolve_profile_paths
from .pages import (
    ClipboardPage,
    FontsPage,
    HomePage,
    HubContext,
    ImagePreviewPage,
    ModulesPage,
    SearchPage,
    SettingsPage,
    TodoPage,
    TouchpadPage,
    TrayPage,
)

NAV_ITEMS = [
    ("home", "概览首页", "go-home-symbolic"),
    ("modules", "模块中心", "application-x-addon-symbolic"),
    ("fonts", "字体管理", "preferences-desktop-font-symbolic"),
    ("clipboard", "剪贴板", "edit-paste-symbolic"),
    ("tray", "托盘与桌面", "preferences-desktop-display-symbolic"),
    ("touchpad", "触摸板与手势", "input-touchpad-symbolic"),
    ("search", "搜索与启动", "system-search-symbolic"),
    ("todo", "自动化与待办", "view-list-symbolic"),
    ("image", "图像与本地预览", "image-x-generic-symbolic"),
    ("settings", "设置与诊断", "preferences-system-symbolic"),
]


class HubWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application, bridge: BackendBridge, initial_tab: int = 0) -> None:
        super().__init__(application=app, title="LinuxToolKit · 原生效率工具箱")
        self.add_css_class("ltk-hub-window")
        self.set_default_size(1160, 760)
        self.set_size_request(860, 580)
        self.bridge = bridge

        self._toast_overlay = Adw.ToastOverlay()
        self.set_content(self._toast_overlay)

        self._split = Adw.NavigationSplitView()
        self._split.set_min_sidebar_width(220)
        self._split.set_max_sidebar_width(270)
        self._toast_overlay.set_child(self._split)

        # Responsive breakpoint for narrower windows
        bp = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 820sp"))
        bp.add_setter(self._split, "collapsed", True)
        self.add_breakpoint(bp)

        # Sidebar
        sb_toolbar = Adw.ToolbarView()
        sb_header = Adw.HeaderBar()
        sb_header.set_show_end_title_buttons(False)
        sb_title = Gtk.Label(label="LinuxToolKit")
        sb_title.add_css_class("heading")
        sb_header.set_title_widget(sb_title)
        sb_toolbar.add_top_bar(sb_header)

        sb_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        brand = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        brand.add_css_class("ltk-sidebar-brand")
        b_sub = Gtk.Label(
            label="便携配置模式" if bridge.paths.portable else f"纯 Rust 核心 · v{__version__}",
            xalign=0,
        )
        b_sub.add_css_class("ltk-brand-subtitle")
        brand.append(b_sub)
        sb_box.append(brand)

        self._nav_list = Gtk.ListBox()
        self._nav_list.add_css_class("ltk-nav-list")
        self._nav_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        for key, label, icon_name in NAV_ITEMS:
            row_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row_box.append(Gtk.Image.new_from_icon_name(icon_name))
            row_box.append(Gtk.Label(label=label, xalign=0))
            row = Gtk.ListBoxRow()
            row.set_child(row_box)
            row.ltk_key = key  # type: ignore[attr-defined]
            self._nav_list.append(row)
        self._nav_list.connect("row-selected", self._on_nav_selected)

        sc = Gtk.ScrolledWindow()
        sc.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        sc.set_vexpand(True)
        sc.set_child(self._nav_list)
        sb_box.append(sc)

        footer = Gtk.Label(label="MTA 互传：已完成 · 维护中", xalign=0)
        footer.add_css_class("ltk-brand-subtitle")
        footer.set_margin_start(14)
        footer.set_margin_bottom(10)
        sb_box.append(footer)

        sb_toolbar.set_content(sb_box)
        self._split.set_sidebar(Adw.NavigationPage.new(sb_toolbar, "导航"))

        # Content area
        content_toolbar = Adw.ToolbarView()
        self._content_header = Adw.HeaderBar()
        self._page_title = Adw.WindowTitle(title="概览首页", subtitle="LinuxToolKit 原生效率工具箱")
        self._content_header.set_title_widget(self._page_title)

        theme_btn = Gtk.Button(icon_name="weather-clear-night-symbolic", tooltip_text="切换浅色/深色主题")
        theme_btn.connect("clicked", lambda *_: self._toggle_color_scheme())
        self._content_header.pack_end(theme_btn)

        search_jump = Gtk.Button(icon_name="system-search-symbolic", tooltip_text="快速搜索 (Ctrl+K)")
        search_jump.connect("clicked", lambda *_: self._jump_search())
        self._content_header.pack_end(search_jump)
        content_toolbar.add_top_bar(self._content_header)

        content_vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._stack = Gtk.Stack()
        self._stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self._stack.set_transition_duration(140)
        self._stack.set_vexpand(True)
        content_vbox.append(self._stack)

        self._status_lbl = Gtk.Label(label="就绪", xalign=0, ellipsize=3)
        self._status_lbl.add_css_class("ltk-status-bar")
        content_vbox.append(self._status_lbl)

        content_toolbar.set_content(content_vbox)
        self._split.set_content(Adw.NavigationPage.new(content_toolbar, "内容"))

        ctx = HubContext(
            window=self,
            bridge=bridge,
            toast_cb=self.show_toast,
            status_cb=self.set_status,
            navigate_cb=self.navigate_to,
            apply_theme_cb=self.apply_theme,
        )
        self._pages = {
            "home": HomePage(ctx),
            "modules": ModulesPage(ctx),
            "fonts": FontsPage(ctx),
            "clipboard": ClipboardPage(ctx),
            "tray": TrayPage(ctx),
            "touchpad": TouchpadPage(ctx),
            "search": SearchPage(ctx),
            "todo": TodoPage(ctx),
            "image": ImagePreviewPage(ctx),
            "settings": SettingsPage(ctx),
        }
        for key, page in self._pages.items():
            self._stack.add_named(page, key)

        # Keyboard shortcut Ctrl+K -> Search
        key_ctrl = Gtk.EventControllerKey()
        key_ctrl.connect("key-pressed", self._on_key_pressed)
        self.add_controller(key_ctrl)

        idx = max(0, min(len(NAV_ITEMS) - 1, initial_tab))
        self._nav_list.select_row(self._nav_list.get_row_at_index(idx))

    def show_toast(self, msg: str) -> None:
        toast = Adw.Toast.new(msg)
        toast.set_timeout(3)
        self._toast_overlay.add_toast(toast)
        self.set_status(msg)

    def set_status(self, msg: str) -> None:
        self._status_lbl.set_text(msg)

    def apply_theme(self, mode: str) -> None:
        mgr = Adw.StyleManager.get_default()
        if mode == "dark":
            mgr.set_color_scheme(Adw.ColorScheme.FORCE_DARK)
        elif mode == "light":
            mgr.set_color_scheme(Adw.ColorScheme.FORCE_LIGHT)
        else:
            mgr.set_color_scheme(Adw.ColorScheme.DEFAULT)

    def _toggle_color_scheme(self) -> None:
        mgr = Adw.StyleManager.get_default()
        if mgr.get_dark():
            mgr.set_color_scheme(Adw.ColorScheme.FORCE_LIGHT)
            self.show_toast("已切换到浅色外观")
        else:
            mgr.set_color_scheme(Adw.ColorScheme.FORCE_DARK)
            self.show_toast("已切换到深色外观")

    def _jump_search(self) -> None:
        self.navigate_to("search")
        page = self._pages["search"]
        if isinstance(page, SearchPage):
            page.focus_query()

    def _on_key_pressed(self, _ctrl: Gtk.EventControllerKey, keyval: int, _keycode: int, state: Gdk.ModifierType) -> bool:
        if (state & Gdk.ModifierType.CONTROL_MASK) and keyval in (Gdk.KEY_k, Gdk.KEY_K):
            self._jump_search()
            return True
        return False

    def navigate_to(self, key: str) -> None:
        for idx, (k, _, _) in enumerate(NAV_ITEMS):
            if k == key:
                self._nav_list.select_row(self._nav_list.get_row_at_index(idx))
                return

    def _on_nav_selected(self, _lb: Gtk.ListBox, row: Optional[Gtk.ListBoxRow]) -> None:
        if row is None:
            return
        key = getattr(row, "ltk_key", "home")
        label = next((lbl for k, lbl, _ in NAV_ITEMS if k == key), key)
        self._page_title.set_title(label)
        self._stack.set_visible_child_name(key)
        self._split.set_show_content(True)
        page = self._pages.get(key)
        if hasattr(page, "refresh"):
            page.refresh()  # type: ignore[union-attr]


class HubApplication(Adw.Application):
    def __init__(self, portable: Optional[str], initial_tab: int) -> None:
        super().__init__(
            application_id="org.linuxtoolkit.Hub",
            flags=Gio.ApplicationFlags.NON_UNIQUE,
        )
        self._portable = portable
        self._initial_tab = initial_tab
        self._bridge: Optional[BackendBridge] = None

    def do_startup(self) -> None:
        Adw.Application.do_startup(self)
        css_path = Path(__file__).with_name("style.css")
        if css_path.is_file():
            provider = Gtk.CssProvider()
            provider.load_from_path(str(css_path))
            display = Gdk.Display.get_default()
            if display is not None:
                Gtk.StyleContext.add_provider_for_display(
                    display,
                    provider,
                    Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
                )
        icon_theme = Gtk.IconTheme.get_for_display(Gdk.Display.get_default())
        for icon_dir in (
            Path(__file__).resolve().parents[3] / "desktop/icons",
            Path("/usr/share/icons/hicolor/scalable/apps"),
        ):
            if icon_dir.is_dir():
                icon_theme.add_search_path(str(icon_dir))

    def do_activate(self) -> None:
        paths = resolve_profile_paths(self._portable)
        self._bridge = BackendBridge(paths)
        win = HubWindow(self, self._bridge, self._initial_tab)
        win.present()

    def do_shutdown(self) -> None:
        if self._bridge is not None:
            self._bridge.shutdown()
        Adw.Application.do_shutdown(self)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="ltk-hub-gtk", description="LinuxToolKit native GTK4/Libadwaita hub")
    parser.add_argument("--portable", default=None, help="Isolated portable root directory (absolute path)")
    parser.add_argument("--tab", type=int, default=0, help="Initial page index (0..9)")
    parser.add_argument("--dump-json", action="store_true", help="Print UI & backend snapshot JSON without opening GUI")
    args = parser.parse_args(argv)

    paths = resolve_profile_paths(args.portable)
    if args.dump_json:
        bridge = BackendBridge(paths)
        payload = {
            "ui": "gtk4-libadwaita",
            "version": __version__,
            "portable": paths.portable is not None,
            "pages": [k for k, _, _ in NAV_ITEMS],
            "socket_exists": paths.socket_path.exists(),
        }
        try:
            payload["diagnostics"] = bridge.run_json(["diagnostics"])
        except Exception as exc:  # noqa: BLE001
            payload["diagnostics_error"] = str(exc)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        bridge.shutdown()
        return 0

    app = HubApplication(portable=args.portable, initial_tab=args.tab)
    return app.run([])


if __name__ == "__main__":
    sys.exit(main())
