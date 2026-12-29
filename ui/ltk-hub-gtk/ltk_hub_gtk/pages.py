# SPDX-License-Identifier: GPL-3.0-only
"""All 10 native Libadwaita pages for the LinuxToolKit desktop hub."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Optional

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("Gdk", "4.0")
gi.require_version("Gio", "2.0")
gi.require_version("GLib", "2.0")

from gi.repository import Adw, Gdk, Gio, GLib, Gtk

from .backend import BackendBridge

MODULE_CATALOG = [
    ("core.health", "核心健康守护", "维护守护进程生命周期、健康探针与版本化 IPC 服务。", "核心与搜索", "核心", "无额外桌面权限", False, None),
    ("search.index", "文件搜索与快速启动", "授权目录增量索引、全文检索、应用/命令/书签与本地 stdio MCP。", "核心与搜索", "按需", "仅读取显式授权的本地目录", True, None),
    ("clipboard.manager", "剪贴板与文本效率", "本地 ChaCha20-Poly1305 加密剪贴板历史、隐私排除与文本扩展。", "剪贴板与文本", "按需", "读取当前桌面剪贴板（支持私密模式）", True, ("打开剪贴板面板", "ltk-clipboard", ["panel"])),
    ("fonts.manager", "系统字体与高级排版", "GNOME 字体读写、中英文筛选、字距/横向压缩与冲突接管。", "字体与外观", "按需", "修改当前用户 GSettings 与 Fontconfig", True, ("打开高级字体窗口", "ltk-font-settings", [])),
    ("tray.enhanced", "系统托盘增强", "基于 GNOME 46 桥接扩展的 SNI 托盘布局、图标大小与折叠管理。", "桌面与输入", "按需", "依赖可选 GNOME Shell 扩展", True, None),
    ("desktop.windows", "窗口分区与快捷键", "统一窗口分区、工作区切换与快捷键冲突检查。", "桌面与输入", "按需", "依赖可选 GNOME Shell 扩展", True, None),
    ("input.gestures", "触摸板与多指手势", "只读 sysfs 探测、可回滚 GNOME 触摸板设置与手势规则映射。", "桌面与输入", "按需", "读写当前用户触摸板 GSettings，不打开 evdev", True, None),
    ("image.tools", "截图、OCR 与本地预览", "只读本地预览、Portal 截图、离线 OCR、翻译与演播室导出。", "图像与媒体", "按需", "按用户显式选择打开本地文件或请求 Portal", True, None),
    ("automation.engine", "自动化与待办提醒", "纯 Rust DAG 工作流引擎、受限 Lua 沙箱与本地时区待办。", "自动化", "按需", "读写本地工作流与待办存储", True, None),
    ("nearby.mta", "MTA 原生跨品牌互传", "跨品牌 Wi-Fi Direct 不断网互传（已完成·维护中）。", "设备与互传", "维护中", "蓝牙/受限 root 助手（按需显式触发）", True, ("查看互传状态", "ltk-daemon", ["nearby", "status"])),
]


def make_pill(text: str, style: str = "muted") -> Gtk.Label:
    lbl = Gtk.Label(label=text)
    lbl.add_css_class("ltk-pill")
    lbl.add_css_class(f"ltk-pill-{style}")
    lbl.set_valign(Gtk.Align.CENTER)
    return lbl


def clear_box(box: Gtk.Box) -> None:
    child = box.get_first_child()
    while child is not None:
        nxt = child.get_next_sibling()
        box.remove(child)
        child = nxt


def clear_listbox(lb: Gtk.ListBox) -> None:
    child = lb.get_first_child()
    while child is not None:
        nxt = child.get_next_sibling()
        lb.remove(child)
        child = nxt


def wrap_scrolled(child: Gtk.Widget) -> Gtk.ScrolledWindow:
    sc = Gtk.ScrolledWindow()
    sc.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    sc.set_vexpand(True)
    sc.set_hexpand(True)
    sc.set_child(child)
    return sc


def clamped(child: Gtk.Widget, max_w: int = 980) -> Adw.Clamp:
    c = Adw.Clamp()
    c.set_maximum_size(max_w)
    c.set_tightening_threshold(640)
    c.set_margin_top(20)
    c.set_margin_bottom(24)
    c.set_margin_start(20)
    c.set_margin_end(20)
    c.set_child(child)
    return c


class HubContext:
    def __init__(
        self,
        window: Adw.ApplicationWindow,
        bridge: BackendBridge,
        toast_cb: Callable[[str], None],
        status_cb: Callable[[str], None],
        navigate_cb: Callable[[str], None],
        apply_theme_cb: Callable[[str], None],
    ) -> None:
        self.window = window
        self.bridge = bridge
        self.toast = toast_cb
        self.set_status = status_cb
        self.navigate = navigate_cb
        self.apply_theme = apply_theme_cb
        self.portable = bridge.paths.portable is not None


# ---------------------------------------------------------------------------
# Page 0: Overview Home
# ---------------------------------------------------------------------------
class HomePage(Gtk.Box):
    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.ctx = ctx

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)

        # Hero banner
        hero = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        hero.add_css_class("ltk-hero-card")
        icon = Gtk.Image.new_from_icon_name("org.linuxtoolkit.Hub")
        icon.set_pixel_size(56)
        hero.append(icon)

        hero_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        hero_text.set_hexpand(True)
        title_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        title_lbl = Gtk.Label(label="LinuxToolKit 工具箱", xalign=0)
        title_lbl.add_css_class("ltk-hero-title")
        title_row.append(title_lbl)
        title_row.append(make_pill("内测版 0.1.0-beta", "accent"))
        if ctx.portable:
            title_row.append(make_pill("便携隔离模式", "warn"))
        hero_text.append(title_row)

        sub = Gtk.Label(
            label="纯 Rust 核心驱动 · 原生 GTK4 / Libadwaita 界面 · 默认最小权限与本地优先",
            xalign=0,
            wrap=True,
        )
        sub.add_css_class("ltk-hero-sub")
        hero_text.append(sub)
        hero.append(hero_text)

        refresh_btn = Gtk.Button(label="刷新状态")
        refresh_btn.add_css_class("suggested-action")
        refresh_btn.add_css_class("pill")
        refresh_btn.set_valign(Gtk.Align.CENTER)
        refresh_btn.connect("clicked", lambda *_: self.refresh())
        hero.append(refresh_btn)
        root.append(hero)

        # Metrics grid
        metrics = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12, homogeneous=True)
        self.m_session = self._metric_card("运行环境", "正在探测桌面会话…")
        self.m_daemon = self._metric_card("守护进程", "等待探测")
        self.m_ext = self._metric_card("GNOME 扩展", "等待探测")
        for card, _ in (self.m_session, self.m_daemon, self.m_ext):
            metrics.append(card)
        root.append(metrics)

        # Quick launch tiles
        sec = Gtk.Label(label="常用功能直达", xalign=0)
        sec.add_css_class("title-4")
        root.append(sec)

        flow = Gtk.FlowBox()
        flow.set_selection_mode(Gtk.SelectionMode.NONE)
        flow.set_column_spacing(12)
        flow.set_row_spacing(12)
        flow.set_max_children_per_line(4)
        flow.set_min_children_per_line(2)
        flow.set_homogeneous(True)

        tiles = [
            ("preferences-desktop-font-symbolic", "字体管理", "GNOME 字体与实时预览", lambda: ctx.navigate("fonts")),
            ("edit-paste-symbolic", "剪贴板历史", "本地加密历史与图文预览", lambda: ctx.navigate("clipboard")),
            ("preferences-desktop-display-symbolic", "托盘与桌面", "布局间距与 SNI 托盘项", lambda: ctx.navigate("tray")),
            ("input-touchpad-symbolic", "触摸板与手势", "设备探测与多指规则", lambda: ctx.navigate("touchpad")),
            ("system-search-symbolic", "搜索与启动", "应用、命令、书签与文件", lambda: ctx.navigate("search")),
            ("view-list-symbolic", "自动化与待办", "本地待办与 DAG 工作流", lambda: ctx.navigate("todo")),
            ("image-x-generic-symbolic", "图像与本地预览", "只读图片与纯文本预览", lambda: ctx.navigate("image")),
            ("network-wireless-symbolic", "MTA 互传状态", "查看跨品牌互传（维护中）", self._check_nearby),
        ]
        for icon_name, title, desc, action in tiles:
            flow.append(self._tile(icon_name, title, desc, action))
        root.append(flow)

        # Console output card
        out_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        out_lbl = Gtk.Label(label="诊断与快捷命令输出", xalign=0)
        out_lbl.add_css_class("title-4")
        out_lbl.set_hexpand(True)
        out_hdr.append(out_lbl)
        root.append(out_hdr)

        self.console_lbl = Gtk.Label(
            label="模块启动配置与实际守护进程运行状态已分离显示；点击上方任意功能或前往“模块中心”管理实时状态。",
            xalign=0,
            yalign=0,
            wrap=True,
            selectable=True,
        )
        self.console_lbl.add_css_class("ltk-console-box")
        root.append(self.console_lbl)

        self.append(wrap_scrolled(clamped(root)))

    def _metric_card(self, label: str, value: str) -> tuple[Gtk.Box, Gtk.Label]:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        box.add_css_class("ltk-metric-card")
        l1 = Gtk.Label(label=label, xalign=0)
        l1.add_css_class("ltk-metric-label")
        l2 = Gtk.Label(label=value, xalign=0, wrap=True)
        l2.add_css_class("ltk-metric-value")
        box.append(l1)
        box.append(l2)
        return box, l2

    def _tile(self, icon_name: str, title: str, desc: str, action: Callable[[], None]) -> Gtk.Button:
        btn = Gtk.Button()
        btn.add_css_class("flat")
        btn.add_css_class("ltk-tile-btn")
        inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        img = Gtk.Image.new_from_icon_name(icon_name)
        img.set_pixel_size(24)
        inner.append(img)
        col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        t = Gtk.Label(label=title, xalign=0)
        t.add_css_class("ltk-tile-title")
        d = Gtk.Label(label=desc, xalign=0, wrap=True)
        d.add_css_class("ltk-tile-desc")
        col.append(t)
        col.append(d)
        inner.append(col)
        btn.set_child(inner)
        btn.connect("clicked", lambda *_: action())
        return btn

    def refresh(self) -> None:
        self.ctx.set_status("正在刷新系统诊断与守护状态…")

        def _work() -> dict[str, Any]:
            diag = self.ctx.bridge.run_json(["diagnostics"])
            daemon = None
            try:
                daemon = self.ctx.bridge.ipc_request({"op": "get_status"}, timeout=2.5)
            except Exception as exc:  # noqa: BLE001
                daemon = {"error": str(exc)}
            return {"diag": diag, "daemon": daemon}

        def _ok(data: dict[str, Any]) -> None:
            diag = data["diag"]
            compat = diag.get("compatibility", {})
            session = compat.get("active_session", "unknown")
            desktop = compat.get("active_desktop") or "未知桌面"
            shell = diag.get("platform", {}).get("gnome_shell_version") or ""
            self.m_session[1].set_text(f"{session} · {desktop}" + (f" ({shell})" if shell else ""))

            ext = compat.get("gnome_extension", {})
            if ext.get("enabled"):
                self.m_ext[1].set_text(f"已启用 v{ext.get('installed_version', '?')}")
            elif ext.get("installed"):
                self.m_ext[1].set_text("已安装（未启用）")
            else:
                self.m_ext[1].set_text("未安装（可选）")

            d = data["daemon"]
            if d and "pid" in d:
                mods = d.get("modules", [])
                running = sum(1 for m in mods if m.get("state") == "running")
                self.m_daemon[1].set_text(f"运行中 · PID {d['pid']}（{running}/{len(mods)} 活跃）")
            else:
                self.m_daemon[1].set_text("未连接守护进程")
            self.ctx.set_status("概览状态已刷新")

        self.ctx.bridge.submit(_work, _ok, lambda e: self.ctx.set_status(f"探测失败：{e}"))

    def _check_nearby(self) -> None:
        self.ctx.set_status("正在查询 MTA 互传状态…")
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", ["nearby", "status"]),
            lambda out: (self.console_lbl.set_text(out.strip()), self.ctx.toast("已更新 MTA 互传状态")),
            lambda err: (self.console_lbl.set_text(err), self.ctx.toast(f"查询失败：{err}")),
        )


# ---------------------------------------------------------------------------
# Page 1: Modules (Runtime + Startup Config)
# ---------------------------------------------------------------------------
class ModulesPage(Gtk.Box):
    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.ctx = ctx
        self._config: dict[str, Any] = {}

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        title = Gtk.Label(label="模块中心", xalign=0)
        title.add_css_class("ltk-section-title")
        title.set_hexpand(True)
        hdr.append(title)

        self.stack = Adw.ViewStack()
        switcher = Adw.ViewSwitcher()
        switcher.set_stack(self.stack)
        switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        hdr.append(switcher)

        ref_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="刷新状态")
        ref_btn.connect("clicked", lambda *_: self.refresh())
        hdr.append(ref_btn)
        root.append(hdr)

        # Runtime subpage
        rt_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.rt_summary = Gtk.Label(label="点击刷新读取当前实例守护进程实际运行状态", xalign=0, wrap=True)
        self.rt_summary.add_css_class("dim-label")
        rt_box.append(self.rt_summary)
        self.rt_list = Gtk.ListBox()
        self.rt_list.add_css_class("boxed-list")
        self.rt_list.set_selection_mode(Gtk.SelectionMode.NONE)
        rt_box.append(self.rt_list)
        p_rt = self.stack.add_titled(rt_box, "runtime", "运行状态")
        p_rt.set_icon_name("media-playback-start-symbolic")

        # Startup config subpage
        cfg_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        filter_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.cfg_search = Gtk.SearchEntry()
        self.cfg_search.set_placeholder_text("筛选模块名称或关键词…")
        self.cfg_search.set_hexpand(True)
        self.cfg_search.connect("search-changed", lambda *_: self._render_config())
        filter_row.append(self.cfg_search)
        cfg_box.append(filter_row)

        self.cfg_list = Gtk.ListBox()
        self.cfg_list.add_css_class("boxed-list")
        self.cfg_list.set_selection_mode(Gtk.SelectionMode.NONE)
        cfg_box.append(self.cfg_list)
        p_cfg = self.stack.add_titled(cfg_box, "config", "启动配置")
        p_cfg.set_icon_name("emblem-system-symbolic")

        root.append(self.stack)
        self.append(wrap_scrolled(clamped(root)))

    def refresh(self) -> None:
        self.refresh_runtime()
        self.refresh_config()

    def refresh_runtime(self) -> None:
        def _work() -> dict[str, Any]:
            return self.ctx.bridge.ipc_request({"op": "get_status"}, timeout=4.0)

        def _ok(status: dict[str, Any]) -> None:
            clear_listbox(self.rt_list)
            mods = status.get("modules", [])
            self.rt_summary.set_text(
                f"守护进程 PID {status.get('pid')} · 协议 v{status.get('protocol_version')} · 共注册 {len(mods)} 个模块"
            )
            for m in mods:
                desc = m.get("descriptor", {})
                mid = desc.get("id", "")
                state = m.get("state", "stopped")
                row = Adw.ActionRow()
                row.set_title(f"{desc.get('display_name', mid)}")
                row.set_subtitle(mid)

                pill_map = {
                    "running": ("运行中", "ok"),
                    "stopped": ("已停止", "muted"),
                    "starting": ("启动中", "accent"),
                    "stopping": ("停止中", "warn"),
                    "failed": ("失败", "danger"),
                }
                lbl, style = pill_map.get(state, (state, "muted"))
                row.add_suffix(make_pill(lbl, style))

                if mid in ("search.index", "clipboard.manager") or (mid == "core.health" and state != "running"):
                    if state != "running":
                        btn = Gtk.Button(label="启动")
                        btn.add_css_class("suggested-action")
                        btn.set_valign(Gtk.Align.CENTER)
                        btn.connect("clicked", lambda _, mod_id=mid: self._module_op(mod_id, True))
                        row.add_suffix(btn)
                    elif mid != "core.health":
                        btn = Gtk.Button(label="停止")
                        btn.add_css_class("destructive-action")
                        btn.set_valign(Gtk.Align.CENTER)
                        btn.connect("clicked", lambda _, mod_id=mid: self._module_op(mod_id, False))
                        row.add_suffix(btn)
                self.rt_list.append(row)

        def _err(msg: str) -> None:
            clear_listbox(self.rt_list)
            self.rt_summary.set_text(msg)
            st = Adw.StatusPage()
            st.set_icon_name("network-offline-symbolic")
            st.set_title("守护进程未运行")
            st.set_description("可使用 ltk-daemon run 或 systemd 用户服务启动后台守护进程。")
            self.rt_list.append(st)

        self.ctx.bridge.submit(_work, _ok, _err)

    def _module_op(self, module_id: str, start: bool) -> None:
        op = "start_module" if start else "stop_module"
        self.ctx.set_status(f"正在{'启动' if start else '停止'} {module_id}…")
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.ipc_request({"op": op, "module_id": module_id}, timeout=15.0),
            lambda _: (self.ctx.toast(f"{module_id} 已{'启动' if start else '停止'}"), self.refresh_runtime()),
            lambda err: self.ctx.toast(f"操作失败：{err}"),
        )

    def refresh_config(self) -> None:
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_json(["settings", "show"]),
            lambda res: (setattr(self, "_config", res.get("config", res) if isinstance(res, dict) else {}), self._render_config()),
            lambda err: self.ctx.set_status(f"读取模块配置失败：{err}"),
        )

    def _is_enabled(self, mid: str) -> bool:
        cfg = self._config
        if mid == "core.health":
            return True
        mods = cfg.get("modules", {})
        if isinstance(mods, dict) and mid in mods:
            return bool(mods[mid].get("enabled", False))
        mapping = {
            "search.index": ("search", "enabled"),
            "clipboard.manager": ("clipboard", "enabled"),
            "fonts.manager": ("fonts", "enabled"),
            "nearby.mta": ("nearby", "enabled"),
        }
        if mid in mapping:
            sec, key = mapping[mid]
            return bool(cfg.get(sec, {}).get(key, False))
        return False

    def _render_config(self) -> None:
        clear_listbox(self.cfg_list)
        q = self.cfg_search.get_text().strip().lower()
        for mid, title, desc, cat, tag, perm, toggleable, action in MODULE_CATALOG:
            if q and q not in title.lower() and q not in desc.lower() and q not in mid.lower() and q not in cat.lower():
                continue
            row = Adw.ActionRow()
            row.set_title(title)
            row.set_subtitle(f"{desc}\n权限：{perm}")
            row.add_suffix(make_pill(tag, "warn" if tag == "维护中" else "muted"))
            if action is not None:
                lbl, binary, args = action
                act_btn = Gtk.Button(label=lbl)
                act_btn.set_valign(Gtk.Align.CENTER)
                act_btn.connect("clicked", lambda _, b=binary, a=args: self._spawn(b, a))
                row.add_suffix(act_btn)
            if toggleable:
                sw = Gtk.Switch()
                sw.set_active(self._is_enabled(mid))
                sw.set_valign(Gtk.Align.CENTER)
                sw.connect("state-set", lambda s, state, m=mid: self._toggle_cfg(m, state))
                row.add_suffix(sw)
            self.cfg_list.append(row)

    def _spawn(self, binary: str, args: list[str]) -> None:
        try:
            if binary == "ltk-daemon":
                self.ctx.bridge.submit(
                    lambda: self.ctx.bridge.run_cli(binary, args),
                    lambda _: self.ctx.toast("命令已执行"),
                    lambda e: self.ctx.toast(f"执行失败：{e}"),
                )
            else:
                self.ctx.bridge.spawn_tool(binary, args)
                self.ctx.toast(f"已启动 {binary}")
        except Exception as exc:  # noqa: BLE001
            self.ctx.toast(str(exc))

    def _toggle_cfg(self, mid: str, enabled: bool) -> bool:
        val = "true" if enabled else "false"
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", ["settings", "module", mid, "--enabled", val]),
            lambda _: self.ctx.toast(f"已保存启动配置：{mid} -> {'启用' if enabled else '停用'}"),
            lambda e: (self.ctx.toast(f"保存失败：{e}"), self.refresh_config()),
        )
        return False


# ---------------------------------------------------------------------------
# Page 2: Fonts
# ---------------------------------------------------------------------------
class FontsPage(Gtk.Box):
    SLOTS = ["interface", "document", "monospace", "titlebar"]
    SLOT_LABELS = ["界面字体", "文档字体", "等宽字体", "窗口标题字体"]
    AA = ["none", "grayscale", "rgba"]
    HINT = ["none", "slight", "medium", "full"]
    RGBA = ["rgb", "bgr", "vrgb", "vbgr", "rgba"]

    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.ctx = ctx
        self._families: list[str] = []
        self._preview_css = Gtk.CssProvider()
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(),
            self._preview_css,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)

        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        t = Gtk.Label(label="系统字体管理", xalign=0)
        t.add_css_class("ltk-section-title")
        t.set_hexpand(True)
        hdr.append(t)

        adv_btn = Gtk.Button(label="高级字宽与导入…")
        adv_btn.connect("clicked", lambda *_: self._open_advanced())
        hdr.append(adv_btn)

        ref_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="重新读取")
        ref_btn.connect("clicked", lambda *_: self.refresh())
        hdr.append(ref_btn)

        self.apply_btn = Gtk.Button(label="应用到 GNOME")
        self.apply_btn.add_css_class("suggested-action")
        self.apply_btn.set_sensitive(not ctx.portable)
        self.apply_btn.connect("clicked", lambda *_: self._apply())
        hdr.append(self.apply_btn)
        root.append(hdr)

        if ctx.portable:
            banner = Adw.Banner(title="便携模式：禁止修改宿主 GNOME 字体配置，仅供预览。")
            banner.set_revealed(True)
            root.append(banner)

        # Live Pango preview canvas
        canvas = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        canvas.add_css_class("ltk-font-canvas")
        self.preview_zh = Gtk.Label(label="中文字体实时预览 · 轻盈原生的 Linux 效率工具箱 0123456789", xalign=0, wrap=True)
        self.preview_zh.add_css_class("ltk-live-font-sample")
        self.preview_en = Gtk.Label(label="The quick brown fox jumps over the lazy dog — ABCDEFG abcdefg", xalign=0, wrap=True)
        self.preview_en.add_css_class("ltk-live-font-sample")
        self.current_note = Gtk.Label(label="点击刷新加载当前 GNOME 字体与系统字体库", xalign=0, wrap=True)
        self.current_note.add_css_class("dim-label")
        canvas.append(self.preview_zh)
        canvas.append(self.preview_en)
        canvas.append(self.current_note)
        root.append(canvas)

        # Preferences group
        grp = Adw.PreferencesGroup(title="字体选择与渲染参数")
        self.slot_row = Adw.ComboRow(title="目标槽位")
        self.slot_row.set_model(Gtk.StringList.new(self.SLOT_LABELS))
        self.slot_row.connect("notify::selected", lambda *_: self._sync_slot())
        grp.add(self.slot_row)

        self.search_row = Adw.EntryRow(title="搜索字体家族（支持中英文）")
        self.search_row.connect("changed", lambda *_: self._filter_families())
        grp.add(self.search_row)

        self.family_row = Adw.ComboRow(title="字体族")
        self.family_model = Gtk.StringList.new([])
        self.family_row.set_model(self.family_model)
        self.family_row.connect("notify::selected", lambda *_: self._update_preview_css())
        grp.add(self.family_row)

        self.size_row = Adw.SpinRow.new_with_range(6.0, 48.0, 0.5)
        self.size_row.set_title("字号 (pt)")
        self.size_row.set_value(11.0)
        self.size_row.connect("notify::value", lambda *_: self._update_preview_css())
        grp.add(self.size_row)

        self.scale_row = Adw.SpinRow.new_with_range(50, 300, 5)
        self.scale_row.set_title("全局文字缩放 (%)")
        self.scale_row.set_value(100)
        grp.add(self.scale_row)

        self.aa_row = Adw.ComboRow(title="抗锯齿")
        self.aa_row.set_model(Gtk.StringList.new(["关闭", "灰阶", "子像素 (RGBA)"]))
        self.aa_row.set_selected(1)
        grp.add(self.aa_row)

        self.hint_row = Adw.ComboRow(title="微调 (Hinting)")
        self.hint_row.set_model(Gtk.StringList.new(["无", "轻微", "中等", "完整"]))
        self.hint_row.set_selected(1)
        grp.add(self.hint_row)

        self.rgba_row = Adw.ComboRow(title="子像素排列")
        self.rgba_row.set_model(Gtk.StringList.new(["RGB", "BGR", "VRGB", "VBGR", "RGBA"]))
        grp.add(self.rgba_row)

        root.append(grp)
        self._current_settings: dict[str, Any] = {}
        self.append(wrap_scrolled(clamped(root)))

    def _open_advanced(self) -> None:
        try:
            self.ctx.bridge.spawn_tool("ltk-font-settings", [])
            self.ctx.toast("已启动高级字体设置窗口")
        except Exception as exc:  # noqa: BLE001
            self.ctx.toast(str(exc))

    def refresh(self) -> None:
        self.ctx.set_status("正在扫描系统字体与读取 GNOME 设置…")

        def _work() -> dict[str, Any]:
            listed = self.ctx.bridge.run_json(["settings", "fonts", "list", "--families", "--limit", "500"])
            current = {}
            try:
                current = self.ctx.bridge.run_json(["settings", "fonts", "show"])
            except Exception:  # noqa: BLE001
                current = {}
            return {"listed": listed, "current": current}

        def _ok(data: dict[str, Any]) -> None:
            raw = data["listed"]
            if isinstance(raw, dict):
                items = raw.get("families") or raw.get("items") or []
            elif isinstance(raw, list):
                items = raw
            else:
                items = []
            names: list[str] = []
            for item in items:
                if isinstance(item, str):
                    names.append(item)
                elif isinstance(item, dict) and item.get("family"):
                    names.append(str(item["family"]))
            self._families = sorted(set(names))
            self._current_settings = data["current"] if isinstance(data["current"], dict) else {}
            self._filter_families()
            self._sync_slot()
            self.ctx.set_status(f"已加载 {len(self._families)} 个字体族")

        self.ctx.bridge.submit(_work, _ok, lambda e: self.ctx.set_status(f"字体读取失败：{e}"))

    def _filter_families(self) -> None:
        q = self.search_row.get_text().strip().lower()
        filtered = [f for f in self._families if not q or q in f.lower()][:250]
        self.family_model = Gtk.StringList.new(filtered)
        self.family_row.set_model(self.family_model)
        if filtered:
            self.family_row.set_selected(0)
        self._update_preview_css()

    def _sync_slot(self) -> None:
        cur = self._current_settings
        if not cur:
            return
        slot_key = self.SLOTS[self.slot_row.get_selected()]
        spec = cur.get(slot_key)
        if isinstance(spec, dict):
            fam = spec.get("family") or ""
            size = spec.get("size_pt") or 11.0
            self.current_note.set_text(f"当前槽位：{spec.get('raw', fam)}")
            self.size_row.set_value(float(size))
            for idx in range(self.family_model.get_n_items()):
                if self.family_model.get_string(idx) == fam:
                    self.family_row.set_selected(idx)
                    break
        if "text_scaling_percent" in cur:
            self.scale_row.set_value(int(cur["text_scaling_percent"]))
        if cur.get("antialiasing") in self.AA:
            self.aa_row.set_selected(self.AA.index(cur["antialiasing"]))
        if cur.get("hinting") in self.HINT:
            self.hint_row.set_selected(self.HINT.index(cur["hinting"]))
        if cur.get("rgba_order") in self.RGBA:
            self.rgba_row.set_selected(self.RGBA.index(cur["rgba_order"]))
        self._update_preview_css()

    def _update_preview_css(self) -> None:
        idx = self.family_row.get_selected()
        fam = self.family_model.get_string(idx) if idx != Gtk.INVALID_LIST_POSITION and idx < self.family_model.get_n_items() else ""
        sz = max(10.0, min(42.0, self.size_row.get_value() * 1.333))
        fam_escaped = fam.replace("\\", "").replace('"', "").replace(";", "").replace("{", "").replace("}", "")
        css = f'.ltk-live-font-sample {{ font-size: {sz:.1f}px;' + (f' font-family: "{fam_escaped}";' if fam_escaped else "") + " }"
        try:
            self._preview_css.load_from_string(css)
        except Exception:  # noqa: BLE001
            pass

    def _apply(self) -> None:
        if self.ctx.portable:
            self.ctx.toast("便携模式禁止修改宿主 GNOME 字体")
            return
        idx = self.family_row.get_selected()
        fam = self.family_model.get_string(idx) if idx != Gtk.INVALID_LIST_POSITION and idx < self.family_model.get_n_items() else None
        slot = self.SLOTS[self.slot_row.get_selected()]
        args = [
            "settings", "fonts", "apply",
            "--slot", slot,
            "--size", f"{self.size_row.get_value():.1f}",
            "--text-scale-percent", str(int(self.scale_row.get_value())),
            "--antialiasing", self.AA[self.aa_row.get_selected()],
            "--hinting", self.HINT[self.hint_row.get_selected()],
            "--rgba-order", self.RGBA[self.rgba_row.get_selected()],
        ]
        if fam:
            args.extend(["--family", fam])
        self.ctx.set_status("正在应用 GNOME 字体设置…")
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", args),
            lambda _: (self.ctx.toast("已应用字体设置到 GNOME"), self.refresh()),
            lambda e: self.ctx.toast(f"应用失败：{e}"),
        )


# ---------------------------------------------------------------------------
# Page 3: Clipboard History
# ---------------------------------------------------------------------------
class ClipboardPage(Gtk.Box):
    KIND_MAP = [None, "text", "image", "file_refs"]

    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.ctx = ctx
        self._items: list[dict[str, Any]] = []
        self._selected: Optional[dict[str, Any]] = None
        self._offset = 0
        self._private = False
        self.set_margin_top(18)
        self.set_margin_bottom(16)
        self.set_margin_start(20)
        self.set_margin_end(20)

        # Header
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        t = Gtk.Label(label="剪贴板管理", xalign=0)
        t.add_css_class("ltk-section-title")
        t.set_hexpand(True)
        hdr.append(t)

        self.priv_btn = Gtk.ToggleButton(label="私密模式")
        self.priv_btn.connect("toggled", self._on_toggle_private)
        hdr.append(self.priv_btn)

        panel_btn = Gtk.Button(label="独立面板")
        panel_btn.connect("clicked", lambda *_: self._open_panel())
        hdr.append(panel_btn)

        ref_btn = Gtk.Button(label="刷新")
        ref_btn.add_css_class("suggested-action")
        ref_btn.connect("clicked", lambda *_: self.refresh(reset_offset=True))
        hdr.append(ref_btn)
        self.append(hdr)

        # Filter bar
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.query_entry = Gtk.SearchEntry(placeholder_text="搜索剪贴板历史（子串或正则）…")
        self.query_entry.set_hexpand(True)
        self.query_entry.connect("activate", lambda *_: self.refresh(reset_offset=True))
        bar.append(self.query_entry)

        self.regex_chk = Gtk.CheckButton(label="正则")
        bar.append(self.regex_chk)

        self.filter_dd = Gtk.DropDown.new_from_strings(["全部", "文本", "图片", "文件", "仅收藏", "回收站"])
        self.filter_dd.connect("notify::selected", lambda *_: self.refresh(reset_offset=True))
        bar.append(self.filter_dd)
        self.append(bar)

        self.note_lbl = Gtk.Label(label="点击刷新加载本地加密剪贴板历史", xalign=0, wrap=True)
        self.note_lbl.add_css_class("dim-label")
        self.append(self.note_lbl)

        # Split pane: list + preview
        split = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        split.set_vexpand(True)
        split.set_position(400)

        left_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.listbox = Gtk.ListBox()
        self.listbox.add_css_class("ltk-clip-list")
        self.listbox.connect("row-selected", self._on_select)
        left_box.append(wrap_scrolled(self.listbox))

        pager = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.prev_btn = Gtk.Button(label="上一页")
        self.prev_btn.set_sensitive(False)
        self.prev_btn.connect("clicked", lambda *_: self._step(-20))
        self.next_btn = Gtk.Button(label="下一页")
        self.next_btn.set_sensitive(False)
        self.next_btn.connect("clicked", lambda *_: self._step(20))
        pager.append(self.prev_btn)
        pager.append(self.next_btn)
        left_box.append(pager)
        split.set_start_child(left_box)

        right_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        right_card.add_css_class("ltk-pane-card")
        right_card.set_margin_start(12)
        self.detail_meta = Gtk.Label(label="选择左侧条目查看详情", xalign=0, wrap=True)
        self.detail_meta.add_css_class("heading")
        right_card.append(self.detail_meta)

        self.thumb_pic = Gtk.Picture()
        self.thumb_pic.set_size_request(160, 160)
        self.thumb_pic.set_visible(False)
        right_card.append(self.thumb_pic)

        self.detail_text = Gtk.Label(label="", xalign=0, yalign=0, wrap=True, selectable=True)
        self.detail_text.set_vexpand(True)
        right_card.append(wrap_scrolled(self.detail_text))

        act_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.copy_btn = Gtk.Button(label="复制到剪贴板")
        self.copy_btn.add_css_class("suggested-action")
        self.copy_btn.connect("clicked", lambda *_: self._item_op("copy"))
        self.fav_btn = Gtk.Button(label="收藏")
        self.fav_btn.connect("clicked", lambda *_: self._item_op("fav"))
        self.del_btn = Gtk.Button(label="移入回收站")
        self.del_btn.add_css_class("destructive-action")
        self.del_btn.connect("clicked", lambda *_: self._item_op("del"))
        self.res_btn = Gtk.Button(label="恢复")
        self.res_btn.connect("clicked", lambda *_: self._item_op("restore"))
        for b in (self.copy_btn, self.fav_btn, self.del_btn, self.res_btn):
            b.set_sensitive(False)
            act_bar.append(b)
        right_card.append(act_bar)
        split.set_end_child(right_card)

        self.append(split)

    def _open_panel(self) -> None:
        try:
            self.ctx.bridge.spawn_tool("ltk-clipboard", ["panel"])
            self.ctx.toast("已启动独立剪贴板面板")
        except Exception as exc:  # noqa: BLE001
            self.ctx.toast(str(exc))

    def _step(self, delta: int) -> None:
        self._offset = max(0, self._offset + delta)
        self.refresh(reset_offset=False)

    def _on_toggle_private(self, btn: Gtk.ToggleButton) -> None:
        desired = btn.get_active()
        if desired == self._private:
            return
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.clipboard_rpc({"op": "set_private_mode", "enabled": desired}),
            lambda _: self.refresh(reset_offset=True),
            lambda e: (self.ctx.toast(e), self.refresh(reset_offset=False)),
        )

    def refresh(self, reset_offset: bool = False) -> None:
        if reset_offset:
            self._offset = 0
        sel = self.filter_dd.get_selected()
        req: dict[str, Any] = {
            "op": "search",
            "query": self.query_entry.get_text(),
            "regex": self.regex_chk.get_active(),
            "favorites_only": sel == 4,
            "recycle_bin": sel == 5,
            "offset": self._offset,
            "limit": 20,
        }
        if sel in (1, 2, 3):
            req["kind"] = self.KIND_MAP[sel]

        def _work() -> dict[str, Any]:
            health = self.ctx.bridge.clipboard_rpc({"op": "health"})
            if health.get("private_mode"):
                return {"private": True, "page": None}
            page = self.ctx.bridge.clipboard_rpc(req)
            return {"private": False, "page": page}

        def _ok(res: dict[str, Any]) -> None:
            clear_listbox(self.listbox)
            self._items = []
            self._selected = None
            self.thumb_pic.set_visible(False)
            self._private = bool(res["private"])
            self.priv_btn.set_active(self._private)
            if self._private:
                self.note_lbl.set_text("私密模式已开启：已隐藏历史记录并暂停捕获。")
                self.detail_meta.set_text("私密保护中")
                self.detail_text.set_text("")
                self._sync_buttons()
                return
            page = res["page"]
            items = page.get("items", [])
            self._items = items
            self.prev_btn.set_sensitive(self._offset > 0)
            self.next_btn.set_sensitive(bool(page.get("truncated")) and len(items) > 0)
            self.note_lbl.set_text(f"共匹配 {page.get('total_matched', len(items))} 条，当前展示 {len(items)} 条")
            kind_zh = {"text": "文本", "image": "图片", "file_refs": "文件"}
            for item in items:
                box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
                top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
                top.append(make_pill(kind_zh.get(item.get("kind", ""), "项"), "accent"))
                if item.get("favorite"):
                    top.append(make_pill("★ 收藏", "warn"))
                if item.get("is_sensitive"):
                    top.append(make_pill("敏感", "danger"))
                meta = Gtk.Label(label=f"{item.get('byte_len', 0)} B", xalign=1)
                meta.set_hexpand(True)
                meta.add_css_class("dim-label")
                top.append(meta)
                box.append(top)
                prev = "[敏感内容已隐藏]" if item.get("is_sensitive") else (item.get("preview") or "")
                lbl = Gtk.Label(label=prev, xalign=0, ellipsize=3)
                box.append(lbl)
                row = Gtk.ListBoxRow()
                row.set_child(box)
                self.listbox.append(row)
            self._sync_buttons()

        def _err(msg: str) -> None:
            clear_listbox(self.listbox)
            self.note_lbl.set_text(msg)
            self._sync_buttons()

        self.ctx.bridge.submit(_work, _ok, _err)

    def _on_select(self, _lb: Gtk.ListBox, row: Optional[Gtk.ListBoxRow]) -> None:
        if row is None:
            self._selected = None
            self._sync_buttons()
            return
        idx = row.get_index()
        if idx < 0 or idx >= len(self._items):
            return
        item = self._items[idx]
        self._selected = item
        self.thumb_pic.set_visible(False)
        if item.get("is_sensitive"):
            self.detail_meta.set_text(f"#{item['id']} · 敏感条目")
            self.detail_text.set_text("敏感条目内容默认隐藏，不在此页明文展示。")
        else:
            self.detail_meta.set_text(f"#{item['id']} · {item.get('kind')} · {item.get('byte_len', 0)} 字节")
            self.detail_text.set_text(item.get("preview", ""))
            if item.get("kind") == "image" and item.get("deleted_at") is None:
                self._load_thumb(int(item["id"]))
        self._sync_buttons()

    def _load_thumb(self, item_id: int) -> None:
        def _work() -> tuple[int, int, bytes]:
            resp = self.ctx.bridge.clipboard_rpc({"op": "image_thumbnail", "id": item_id})
            return self.ctx.bridge.decode_thumbnail_rgba(resp)

        def _ok(data: tuple[int, int, bytes]) -> None:
            w, h, raw = data
            tex = Gdk.MemoryTexture.new(w, h, Gdk.MemoryFormat.R8G8B8A8, GLib.Bytes.new(raw), w * 4)
            self.thumb_pic.set_paintable(tex)
            self.thumb_pic.set_visible(True)

        self.ctx.bridge.submit(_work, _ok, lambda e: self.ctx.set_status(f"缩略图加载失败：{e}"))

    def _sync_buttons(self) -> None:
        it = self._selected
        active = it is not None and not self._private
        deleted = active and it.get("deleted_at") is not None
        sensitive = active and bool(it.get("is_sensitive"))
        self.copy_btn.set_sensitive(active and not deleted and not sensitive)
        self.fav_btn.set_sensitive(active and not deleted)
        self.fav_btn.set_label("取消收藏" if (active and it.get("favorite")) else "收藏")
        self.del_btn.set_sensitive(active and not deleted)
        self.res_btn.set_sensitive(deleted)

    def _item_op(self, action: str) -> None:
        if not self._selected:
            return
        iid = int(self._selected["id"])
        req_map = {
            "copy": {"op": "copy_back", "id": iid, "allow_sensitive": False},
            "fav": {"op": "set_favorite", "id": iid, "favorite": not bool(self._selected.get("favorite"))},
            "del": {"op": "delete", "id": iid},
            "restore": {"op": "restore", "id": iid},
        }
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.clipboard_rpc(req_map[action]),
            lambda _: (self.ctx.toast("操作已完成"), self.refresh(reset_offset=False)),
            lambda e: self.ctx.toast(e),
        )


# ---------------------------------------------------------------------------
# Page 4: Tray & Desktop
# ---------------------------------------------------------------------------
class TrayPage(Gtk.Box):
    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.ctx = ctx

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        t = Gtk.Label(label="托盘与桌面布局", xalign=0)
        t.add_css_class("ltk-section-title")
        t.set_hexpand(True)
        hdr.append(t)
        ref = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="刷新")
        ref.connect("clicked", lambda *_: self.refresh())
        hdr.append(ref)
        save = Gtk.Button(label="保存布局")
        save.add_css_class("suggested-action")
        save.connect("clicked", lambda *_: self._save())
        hdr.append(save)
        root.append(hdr)

        grp = Adw.PreferencesGroup(title="全局托盘外观", description="原子写入 desktop.json，需配合可选 GNOME 46 扩展生效。")
        self.icon_sz = Adw.SpinRow.new_with_range(12, 32, 1)
        self.icon_sz.set_title("图标大小 (px)")
        self.icon_sz.set_value(16)
        grp.add(self.icon_sz)

        self.spacing_row = Adw.SpinRow.new_with_range(0, 24, 1)
        self.spacing_row.set_title("图标间距 (px)")
        self.spacing_row.set_value(6)
        grp.add(self.spacing_row)

        self.cols_row = Adw.SpinRow.new_with_range(1, 8, 1)
        self.cols_row.set_title("折叠区每行列数")
        self.cols_row.set_value(5)
        grp.add(self.cols_row)
        root.append(grp)

        sni_grp = Adw.PreferencesGroup(title="当前会话 StatusNotifierItem 托盘项")
        self.sni_label = Gtk.Label(label="点击刷新查看当前会话 SNI 托盘项", xalign=0, wrap=True, selectable=True)
        self.sni_label.add_css_class("ltk-console-box")
        sni_grp.add(self.sni_label)
        root.append(sni_grp)

        self.append(wrap_scrolled(clamped(root)))

    def refresh(self) -> None:
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", ["tray", "list"]),
            lambda out: self.sni_label.set_text(out.strip() or "当前会话无可见 SNI 托盘项"),
            lambda e: self.sni_label.set_text(f"读取失败：{e}"),
        )

    def _save(self) -> None:
        args = [
            "desktop", "set-tray",
            "--icon-size", str(int(self.icon_sz.get_value())),
            "--spacing", str(int(self.spacing_row.get_value())),
            "--columns", str(int(self.cols_row.get_value())),
        ]
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", args),
            lambda _: self.ctx.toast("已保存托盘布局配置"),
            lambda e: self.ctx.toast(f"保存失败：{e}"),
        )


# ---------------------------------------------------------------------------
# Page 5: Touchpad & Gestures
# ---------------------------------------------------------------------------
class TouchpadPage(Gtk.Box):
    ACCEL = ["default", "flat", "adaptive"]
    CLICK = ["default", "fingers", "areas"]

    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.ctx = ctx
        self._snapshot = ctx.bridge.paths.state_dir / "touchpad-snapshot.json"

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        t = Gtk.Label(label="触摸板与手势", xalign=0)
        t.add_css_class("ltk-section-title")
        t.set_hexpand(True)
        hdr.append(t)

        ref = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="探测与刷新")
        ref.connect("clicked", lambda *_: self.refresh())
        hdr.append(ref)

        snap = Gtk.Button(label="保存快照")
        snap.connect("clicked", lambda *_: self._snapshot_op(False))
        hdr.append(snap)

        rest = Gtk.Button(label="恢复快照")
        rest.set_sensitive(not ctx.portable)
        rest.connect("clicked", lambda *_: self._snapshot_op(True))
        hdr.append(rest)

        apply_btn = Gtk.Button(label="应用到 GNOME")
        apply_btn.add_css_class("suggested-action")
        apply_btn.set_sensitive(not ctx.portable)
        apply_btn.connect("clicked", lambda *_: self._apply())
        hdr.append(apply_btn)
        root.append(hdr)

        self.dev_lbl = Gtk.Label(label="点击刷新执行只读 sysfs 触摸板探测", xalign=0, wrap=True)
        self.dev_lbl.add_css_class("ltk-metric-card")
        root.append(self.dev_lbl)

        grp = Adw.PreferencesGroup(title="GNOME 触摸板偏好设置")
        self.sw_nat = Adw.SwitchRow(title="自然滚动", active=True)
        self.sw_tap = Adw.SwitchRow(title="轻触点击", active=True)
        self.sw_drag = Adw.SwitchRow(title="轻触并拖拽", active=True)
        self.sw_dwt = Adw.SwitchRow(title="打字时防误触 (DWT)", active=True)
        self.sw_two = Adw.SwitchRow(title="双指滚动", active=True)
        self.sw_edge = Adw.SwitchRow(title="边缘滚动", active=False)
        self.sw_mid = Adw.SwitchRow(title="中键模拟", active=False)
        for sw in (self.sw_nat, self.sw_tap, self.sw_drag, self.sw_dwt, self.sw_two, self.sw_edge, self.sw_mid):
            grp.add(sw)

        self.speed_row = Adw.SpinRow.new_with_range(-1.0, 1.0, 0.05)
        self.speed_row.set_title("指针速度 (-1.0 ~ 1.0)")
        self.speed_row.set_digits(2)
        self.speed_row.set_value(0.0)
        grp.add(self.speed_row)

        self.accel_row = Adw.ComboRow(title="指针加速曲线")
        self.accel_row.set_model(Gtk.StringList.new(["默认 (default)", "平坦 (flat)", "自适应 (adaptive)"]))
        grp.add(self.accel_row)

        self.click_row = Adw.ComboRow(title="点击区域模式")
        self.click_row.set_model(Gtk.StringList.new(["默认 (default)", "多指 (fingers)", "分区 (areas)"]))
        grp.add(self.click_row)
        root.append(grp)

        # Gesture rules
        g_grp = Adw.PreferencesGroup(title="多指手势规则", description="写入 desktop.json，保护应急停止键 Super+Shift+F12。")
        add_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.r_fingers = Gtk.DropDown.new_from_strings(["3 指", "4 指"])
        self.r_dir = Gtk.DropDown.new_from_strings(["左滑", "右滑", "上滑", "下滑"])
        self.r_act = Gtk.DropDown.new_from_strings(["左半屏", "右半屏", "上一工作区", "下一工作区"])
        self.r_app = Gtk.Entry(placeholder_text="可选应用 ID（留空=全局）")
        self.r_app.set_hexpand(True)
        add_btn = Gtk.Button(label="添加规则")
        add_btn.add_css_class("suggested-action")
        add_btn.connect("clicked", lambda *_: self._add_rule())
        for w in (self.r_fingers, self.r_dir, self.r_act, self.r_app, add_btn):
            add_bar.append(w)
        g_grp.add(add_bar)

        self.rules_list = Gtk.ListBox()
        self.rules_list.add_css_class("boxed-list")
        self.rules_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self.rules_list.set_margin_top(8)
        g_grp.add(self.rules_list)
        root.append(g_grp)

        self.append(wrap_scrolled(clamped(root)))

    def refresh(self) -> None:
        def _work() -> dict[str, Any]:
            probe = self.ctx.bridge.run_json(["touchpad", "probe"])
            rules = self.ctx.bridge.run_json(["desktop", "rules"])
            show = {}
            if not self.ctx.portable:
                try:
                    show = self.ctx.bridge.run_json(["touchpad", "show"])
                except Exception:  # noqa: BLE001
                    show = {}
            return {"probe": probe, "show": show, "rules": rules}

        def _ok(data: dict[str, Any]) -> None:
            devs = data["probe"].get("devices", [])
            names = "、".join(d.get("name", "未知设备") for d in devs) or "未探测到触摸板设备"
            self.dev_lbl.set_text(f"已探测硬件：{names}")
            s = data["show"]
            if isinstance(s, dict) and s:
                self.sw_nat.set_active(bool(s.get("natural_scroll", True)))
                self.sw_tap.set_active(bool(s.get("tap_to_click", True)))
                self.sw_drag.set_active(bool(s.get("tap_and_drag", True)))
                self.sw_dwt.set_active(bool(s.get("disable_while_typing", True)))
                self.sw_two.set_active(bool(s.get("two_finger_scrolling_enabled", True)))
                self.sw_edge.set_active(bool(s.get("edge_scrolling_enabled", False)))
                self.sw_mid.set_active(bool(s.get("middle_click_emulation", False)))
                self.speed_row.set_value(float(s.get("speed", 0.0)))
                if s.get("accel_profile") in self.ACCEL:
                    self.accel_row.set_selected(self.ACCEL.index(s["accel_profile"]))
                if s.get("click_method") in self.CLICK:
                    self.click_row.set_selected(self.CLICK.index(s["click_method"]))
            self._render_rules(data["rules"])

        self.ctx.bridge.submit(_work, _ok, lambda e: self.ctx.set_status(f"触摸板刷新失败：{e}"))

    def _render_rules(self, entries: list[dict[str, Any]]) -> None:
        clear_listbox(self.rules_list)
        if not entries:
            row = Adw.ActionRow(title="暂无自定义手势规则", subtitle="可在上方添加 3 指或 4 指滑动规则。")
            self.rules_list.append(row)
            return
        for entry in entries:
            rule = entry.get("rule", {})
            trig = rule.get("trigger", {})
            desc = f"{trig.get('fingers', '?')} 指 · {trig.get('direction', '')}" if trig.get("kind") == "swipe" else str(trig.get("kind", "规则"))
            scope = rule.get("application") or "全局"
            row = Adw.ActionRow(title=f"{desc} · {scope}", subtitle=f"动作：{rule.get('action', '')}")
            rm = Gtk.Button(icon_name="user-trash-symbolic", tooltip_text="删除规则")
            rm.add_css_class("flat")
            rm.set_valign(Gtk.Align.CENTER)
            expected = json.dumps(rule, ensure_ascii=False, separators=(",", ":"))
            rm.connect("clicked", lambda _, idx=int(entry["index"]), exp=expected: self._remove_rule(idx, exp))
            row.add_suffix(rm)
            self.rules_list.append(row)

    def _apply(self) -> None:
        args = [
            "touchpad", "apply",
            "--natural-scroll", str(self.sw_nat.get_active()).lower(),
            "--tap-to-click", str(self.sw_tap.get_active()).lower(),
            "--tap-and-drag", str(self.sw_drag.get_active()).lower(),
            "--disable-while-typing", str(self.sw_dwt.get_active()).lower(),
            "--two-finger-scrolling", str(self.sw_two.get_active()).lower(),
            "--edge-scrolling", str(self.sw_edge.get_active()).lower(),
            "--middle-click-emulation", str(self.sw_mid.get_active()).lower(),
            "--speed", f"{self.speed_row.get_value():.2f}",
            "--accel-profile", self.ACCEL[self.accel_row.get_selected()],
            "--click-method", self.CLICK[self.click_row.get_selected()],
        ]
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", args),
            lambda _: self.ctx.toast("已应用 GNOME 触摸板设置"),
            lambda e: self.ctx.toast(f"应用失败：{e}"),
        )

    def _snapshot_op(self, restore: bool) -> None:
        op = "restore" if restore else "snapshot"
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", ["touchpad", op, str(self._snapshot)]),
            lambda _: (self.ctx.toast("已恢复快照" if restore else "已保存触摸板快照"), self.refresh()),
            lambda e: self.ctx.toast(f"操作失败：{e}"),
        )

    def _add_rule(self) -> None:
        fingers = "4" if self.r_fingers.get_selected() == 1 else "3"
        direction = ["left", "right", "up", "down"][self.r_dir.get_selected()]
        action = ["tile_left", "tile_right", "previous_workspace", "next_workspace"][self.r_act.get_selected()]
        app_id = self.r_app.get_text().strip()
        args = ["desktop", "add-rule", "--swipe-fingers", fingers, "--swipe-direction", direction, "--action", action]
        if app_id:
            args.extend(["--application", app_id])
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", args),
            lambda _: (self.ctx.toast("已添加手势规则"), self.refresh()),
            lambda e: self.ctx.toast(f"添加失败：{e}"),
        )

    def _remove_rule(self, index: int, expected: str) -> None:
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", ["desktop", "remove-rule", str(index), "--expected", expected]),
            lambda _: (self.ctx.toast("已删除手势规则"), self.refresh()),
            lambda e: self.ctx.toast(f"删除失败：{e}"),
        )


# ---------------------------------------------------------------------------
# Page 6: Search & Launcher
# ---------------------------------------------------------------------------
class SearchPage(Gtk.Box):
    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.ctx = ctx
        self.set_margin_top(18)
        self.set_margin_bottom(16)
        self.set_margin_start(20)
        self.set_margin_end(20)

        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        t = Gtk.Label(label="搜索与快速启动", xalign=0)
        t.add_css_class("ltk-section-title")
        t.set_hexpand(True)
        hdr.append(t)
        self.append(hdr)

        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.scope_dd = Gtk.DropDown.new_from_strings(["综合搜索", "应用", "文件(守护)", "命令", "书签"])
        bar.append(self.scope_dd)
        self.query_entry = Gtk.SearchEntry(placeholder_text="输入关键词搜索应用、命令、书签或已授权索引文件…")
        self.query_entry.set_hexpand(True)
        self.query_entry.connect("activate", lambda *_: self.run_search())
        bar.append(self.query_entry)
        self.content_chk = Gtk.CheckButton(label="全文")
        bar.append(self.content_chk)
        go_btn = Gtk.Button(label="搜索")
        go_btn.add_css_class("suggested-action")
        go_btn.connect("clicked", lambda *_: self.run_search())
        bar.append(go_btn)
        self.append(bar)

        self.summary_lbl = Gtk.Label(label="仅检索已授权目录与应用入口，结果通过本地 IPC 安全返回。", xalign=0)
        self.summary_lbl.add_css_class("dim-label")
        self.append(self.summary_lbl)

        self.hit_list = Gtk.ListBox()
        self.hit_list.add_css_class("boxed-list")
        self.hit_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self.append(wrap_scrolled(self.hit_list))

        self.preview_lbl = Gtk.Label(label="", xalign=0, yalign=0, wrap=True, selectable=True)
        self.preview_lbl.add_css_class("ltk-console-box")
        self.preview_lbl.set_visible(False)
        self.append(self.preview_lbl)

    def focus_query(self) -> None:
        self.query_entry.grab_focus()

    def run_search(self) -> None:
        q = self.query_entry.get_text().strip()
        scope = self.scope_dd.get_selected()
        fulltext = self.content_chk.get_active()
        self.ctx.set_status("正在检索…")

        def _work() -> list[tuple[str, str, str, Optional[str]]]:
            hits: list[tuple[str, str, str, Optional[str]]] = []
            if scope in (0, 1):
                r = self.ctx.bridge.ipc_request({"op": "list_apps", "query": q, "limit": 25})
                for it in r.get("items", []):
                    hits.append(("应用", it.get("name", ""), it.get("id", ""), None))
            if scope in (0, 3):
                r = self.ctx.bridge.ipc_request({"op": "list_commands", "query": q})
                for it in r.get("items", []):
                    hits.append(("命令", it.get("title", ""), it.get("program", ""), None))
            if scope in (0, 4):
                r = self.ctx.bridge.ipc_request({"op": "list_bookmarks", "query": q})
                for it in r.get("items", []):
                    hits.append(("书签", it.get("title", ""), it.get("target", ""), None))
            if scope in (0, 2) and q:
                mode = "content" if fulltext else "fuzzy"
                r = self.ctx.bridge.ipc_request({"op": "search_files", "query": q, "mode": mode, "offset": 0, "limit": 25})
                data = json.loads(r.get("json", "{}"))
                for it in data.get("hits", []):
                    path = it.get("path", "")
                    hits.append(("文件", it.get("name", path), it.get("snippet") or path, None if it.get("is_dir") else path))
            return hits

        def _ok(hits: list[tuple[str, str, str, Optional[str]]]) -> None:
            clear_listbox(self.hit_list)
            self.preview_lbl.set_visible(False)
            self.summary_lbl.set_text(f"共找到 {len(hits)} 条结果")
            for kind, title, detail, ppath in hits:
                row = Adw.ActionRow(title=title, subtitle=detail)
                row.add_prefix(make_pill(kind, "accent" if kind == "文件" else "muted"))
                if ppath:
                    pb = Gtk.Button(label="预览")
                    pb.set_valign(Gtk.Align.CENTER)
                    pb.connect("clicked", lambda _, p=ppath: self._preview(p))
                    row.add_suffix(pb)
                self.hit_list.append(row)
            self.ctx.set_status("搜索完成")

        self.ctx.bridge.submit(_work, _ok, lambda e: (self.summary_lbl.set_text(e), self.ctx.set_status("搜索未完成")))

    def _preview(self, path: str) -> None:
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.ipc_request({"op": "preview_file", "path": path}, timeout=4.0),
            lambda r: (self.preview_lbl.set_text(r.get("content", "")[:4000]), self.preview_lbl.set_visible(True)),
            lambda e: self.ctx.toast(f"预览失败：{e}"),
        )


# ---------------------------------------------------------------------------
# Page 7: Automation & Todos
# ---------------------------------------------------------------------------
class TodoPage(Gtk.Box):
    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.ctx = ctx

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        t = Gtk.Label(label="自动化与待办", xalign=0)
        t.add_css_class("ltk-section-title")
        t.set_hexpand(True)
        hdr.append(t)
        ref = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="刷新")
        ref.connect("clicked", lambda *_: self.refresh())
        hdr.append(ref)
        root.append(hdr)

        add_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.title_entry = Gtk.Entry(placeholder_text="新建本地待办事项…")
        self.title_entry.set_hexpand(True)
        self.title_entry.connect("activate", lambda *_: self._add())
        self.prio_dd = Gtk.DropDown.new_from_strings(["低优先级", "中优先级", "高优先级"])
        self.prio_dd.set_selected(1)
        add_btn = Gtk.Button(label="添加待办")
        add_btn.add_css_class("suggested-action")
        add_btn.connect("clicked", lambda *_: self._add())
        for w in (self.title_entry, self.prio_dd, add_btn):
            add_bar.append(w)
        root.append(add_bar)

        self.wf_lbl = Gtk.Label(label="点击刷新读取待办与工作流列表", xalign=0)
        self.wf_lbl.add_css_class("dim-label")
        root.append(self.wf_lbl)

        self.todo_list = Gtk.ListBox()
        self.todo_list.add_css_class("boxed-list")
        self.todo_list.set_selection_mode(Gtk.SelectionMode.NONE)
        root.append(self.todo_list)

        self.append(wrap_scrolled(clamped(root)))

    def refresh(self) -> None:
        def _work() -> dict[str, Any]:
            todos = self.ctx.bridge.run_json(["todo", "list"])
            wfs = self.ctx.bridge.run_json(["automation", "list"])
            return {"todos": todos, "wfs": wfs}

        def _ok(data: dict[str, Any]) -> None:
            clear_listbox(self.todo_list)
            todos = data["todos"]
            wfs = data["wfs"]
            self.wf_lbl.set_text(f"共 {len(todos)} 条待办 · {len(wfs)} 个本地 DAG 工作流")
            st_map = {"open": ("待处理", "accent"), "in_progress": ("进行中", "warn"), "done": ("已完成", "ok"), "cancelled": ("已取消", "muted")}
            pr_map = {"low": "低", "medium": "中", "high": "高", "urgent": "紧急"}
            for td in todos:
                st_lbl, st_cls = st_map.get(td.get("status", ""), ("未知", "muted"))
                row = Adw.ActionRow(
                    title=f"[{pr_map.get(td.get('priority', ''), '中')}] {td.get('title', '')}",
                    subtitle=f"截止：{td['due_at']}" if td.get("due_at") else "",
                )
                row.add_prefix(make_pill(st_lbl, st_cls))
                if not td.get("recurrence") and td.get("status") in ("open", "in_progress"):
                    done_btn = Gtk.Button(label="标记完成")
                    done_btn.set_valign(Gtk.Align.CENTER)
                    done_btn.connect("clicked", lambda _, tid=td["id"]: self._complete(tid))
                    row.add_suffix(done_btn)
                self.todo_list.append(row)

        self.ctx.bridge.submit(_work, _ok, lambda e: self.wf_lbl.set_text(f"读取失败：{e}"))

    def _add(self) -> None:
        title = self.title_entry.get_text().strip()
        if not title or len(title.encode("utf-8")) > 256:
            self.ctx.toast("待办标题不能为空且不超过 256 字节")
            return
        prio = ["low", "medium", "high"][self.prio_dd.get_selected()]
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", ["todo", "add", "--priority", prio, "--", title]),
            lambda _: (self.title_entry.set_text(""), self.ctx.toast("已添加待办"), self.refresh()),
            lambda e: self.ctx.toast(f"添加失败：{e}"),
        )

    def _complete(self, tid: str) -> None:
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", ["todo", "complete-once", "--", tid]),
            lambda _: (self.ctx.toast("已标记完成"), self.refresh()),
            lambda e: self.ctx.toast(f"更新失败：{e}"),
        )


# ---------------------------------------------------------------------------
# Page 8: Local Image & Document Preview
# ---------------------------------------------------------------------------
class ImagePreviewPage(Gtk.Box):
    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.ctx = ctx

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        t = Gtk.Label(label="图像与本地预览", xalign=0)
        t.add_css_class("ltk-section-title")
        root.append(t)

        grp = Adw.PreferencesGroup(
            title="本地文件只读预览",
            description="仅打开你主动选择的 PNG、JPEG 或 UTF-8 纯文本文件，不自动扫描目录、不联网。",
        )
        self.path_row = Adw.EntryRow(title="本地文件绝对路径")
        choose_btn = Gtk.Button(icon_name="document-open-symbolic", tooltip_text="选择本地文件")
        choose_btn.set_valign(Gtk.Align.CENTER)
        choose_btn.connect("clicked", lambda *_: self._choose_file())
        self.path_row.add_suffix(choose_btn)
        grp.add(self.path_row)

        act_row = Adw.ActionRow(title="打开独立只读预览窗口", subtitle="通过纯 Rust ltk-image 校验文件边界并渲染。")
        open_btn = Gtk.Button(label="打开预览")
        open_btn.add_css_class("suggested-action")
        open_btn.set_valign(Gtk.Align.CENTER)
        open_btn.connect("clicked", lambda *_: self._open_preview())
        act_row.add_suffix(open_btn)
        grp.add(act_row)
        root.append(grp)

        portal_grp = Adw.PreferencesGroup(title="截图接口只读检查")
        p_row = Adw.ActionRow(title="探测 XDG Desktop Portal 截图接口", subtitle="仅检查接口可用性，不会触发实际截屏。")
        p_btn = Gtk.Button(label="探测接口")
        p_btn.set_valign(Gtk.Align.CENTER)
        p_btn.set_sensitive(not ctx.portable)
        p_btn.connect("clicked", lambda *_: self._probe_portal())
        p_row.add_suffix(p_btn)
        portal_grp.add(p_row)
        root.append(portal_grp)

        self.note_lbl = Gtk.Label(label="就绪。", xalign=0, wrap=True)
        self.note_lbl.add_css_class("dim-label")
        root.append(self.note_lbl)

        self.append(wrap_scrolled(clamped(root)))

    def _choose_file(self) -> None:
        dlg = Gtk.FileDialog(title="选择 PNG / JPEG / TXT 文件")
        flt = Gtk.FileFilter()
        flt.set_name("PNG / JPEG / TXT")
        for pat in ("*.png", "*.jpg", "*.jpeg", "*.txt"):
            flt.add_pattern(pat)
        store = Gio.ListStore.new(Gtk.FileFilter)
        store.append(flt)
        dlg.set_filters(store)

        def _done(dialog: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
            try:
                gfile = dialog.open_finish(res)
            except GLib.Error:
                return
            if gfile and gfile.get_path():
                self.path_row.set_text(gfile.get_path())

        dlg.open(self.ctx.window, None, _done)

    def _open_preview(self) -> None:
        raw = self.path_row.get_text().strip()
        if not raw or not os.path.isabs(raw) or "\x00" in raw or any(raw.startswith(p) for p in ("/proc", "/sys", "/dev", "/run")):
            self.ctx.toast("请选择有效的普通本地文件绝对路径")
            return
        if Path(raw).suffix.lower() not in (".png", ".jpg", ".jpeg", ".txt"):
            self.ctx.toast("本页仅支持 PNG、JPEG 或 TXT 文件")
            return
        try:
            self.ctx.bridge.spawn_tool("ltk-image", ["view", "--file", raw])
            self.note_lbl.set_text(f"已启动只读预览窗口：{raw}")
            self.ctx.toast("已打开本地只读预览窗口")
        except Exception as exc:  # noqa: BLE001
            self.ctx.toast(str(exc))

    def _probe_portal(self) -> None:
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", ["probe-platform"]),
            lambda out: (self.note_lbl.set_text(out.strip()[:600]), self.ctx.toast("截图与平台接口探测完成")),
            lambda e: self.ctx.toast(f"探测失败：{e}"),
        )


# ---------------------------------------------------------------------------
# Page 9: Settings, Backup & Compatibility Matrix
# ---------------------------------------------------------------------------
class SettingsPage(Gtk.Box):
    LANGS = ["auto", "zh-CN", "en-US"]
    THEMES = ["system", "light", "dark"]
    LOGS = ["error", "warn", "info", "debug"]

    def __init__(self, ctx: HubContext) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.ctx = ctx

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        t = Gtk.Label(label="统一设置、备份与诊断", xalign=0)
        t.add_css_class("ltk-section-title")
        t.set_hexpand(True)
        hdr.append(t)
        ref = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="重新探测")
        ref.connect("clicked", lambda *_: self.refresh())
        hdr.append(ref)
        save = Gtk.Button(label="保存设置")
        save.add_css_class("suggested-action")
        save.connect("clicked", lambda *_: self._save_general())
        hdr.append(save)
        root.append(hdr)

        grp = Adw.PreferencesGroup(title="通用偏好")
        self.lang_row = Adw.ComboRow(title="界面语言")
        self.lang_row.set_model(Gtk.StringList.new(["跟随系统", "简体中文", "English"]))
        self.lang_row.set_selected(1)
        grp.add(self.lang_row)

        self.theme_row = Adw.ComboRow(title="外观主题")
        self.theme_row.set_model(Gtk.StringList.new(["跟随系统", "浅色", "深色"]))
        self.theme_row.connect("notify::selected", lambda *_: ctx.apply_theme(self.THEMES[self.theme_row.get_selected()]))
        grp.add(self.theme_row)

        self.log_row = Adw.ComboRow(title="日志级别")
        self.log_row.set_model(Gtk.StringList.new(["error", "warn", "info", "debug"]))
        self.log_row.set_selected(2)
        grp.add(self.log_row)
        root.append(grp)

        # Backup group
        bk_grp = Adw.PreferencesGroup(
            title="配置备份",
            description="导出带 SHA-256 完整性校验的私有 0600 JSON 归档，默认不包含用户业务数据。",
        )
        self.bk_data = Adw.SwitchRow(title="同时包含本地数据（待办、工作流、互传历史、命令与书签）", active=False)
        bk_grp.add(self.bk_data)

        bk_row = Adw.ActionRow(title="立即创建备份归档", subtitle=f"输出目录：{ctx.bridge.paths.data_dir / 'backups'}")
        bk_btn = Gtk.Button(label="创建备份")
        bk_btn.add_css_class("suggested-action")
        bk_btn.set_valign(Gtk.Align.CENTER)
        bk_btn.connect("clicked", lambda *_: self._create_backup())
        bk_row.add_suffix(bk_btn)
        bk_grp.add(bk_row)
        root.append(bk_grp)

        # Compatibility matrix
        self.compat_grp = Adw.PreferencesGroup(title="跨桌面兼容矩阵（基于实时环境探测）")
        self.compat_list = Gtk.ListBox()
        self.compat_list.add_css_class("boxed-list")
        self.compat_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self.compat_grp.add(self.compat_list)
        root.append(self.compat_grp)

        self.append(wrap_scrolled(clamped(root)))

    def refresh(self) -> None:
        def _work() -> dict[str, Any]:
            cfg = self.ctx.bridge.run_json(["settings", "show"])
            diag = self.ctx.bridge.run_json(["diagnostics"])
            return {"cfg": cfg, "diag": diag}

        def _ok(data: dict[str, Any]) -> None:
            raw_cfg = data["cfg"]
            cfg_obj = raw_cfg.get("config", raw_cfg) if isinstance(raw_cfg, dict) else {}
            gen = cfg_obj.get("general", {})
            if gen.get("language") in self.LANGS:
                self.lang_row.set_selected(self.LANGS.index(gen["language"]))
            if gen.get("theme") in self.THEMES:
                self.theme_row.set_selected(self.THEMES.index(gen["theme"]))
                self.ctx.apply_theme(gen["theme"])
            if gen.get("log_level") in self.LOGS:
                self.log_row.set_selected(self.LOGS.index(gen["log_level"]))

            clear_listbox(self.compat_list)
            matrix = data["diag"].get("compatibility", {}).get("matrix", [])
            badge_map = {
                "verified_live": ("实测可用", "ok"),
                "degraded": ("受限/降级", "warn"),
                "unsupported": ("不支持", "danger"),
                "untested": ("未实测", "muted"),
            }
            for item in matrix:
                row = Adw.ActionRow(title=item.get("feature", ""), subtitle=item.get("degradation_note", ""))
                for key, prefix in (("gnome_wayland", "GNOME"), ("kde_wayland", "KDE"), ("x11", "X11")):
                    lbl, style = badge_map.get(item.get(key, "untested"), ("未实测", "muted"))
                    row.add_suffix(make_pill(f"{prefix}: {lbl}", style))
                self.compat_list.append(row)

        self.ctx.bridge.submit(_work, _ok, lambda e: self.ctx.set_status(f"设置刷新失败：{e}"))

    def _save_general(self) -> None:
        lang = self.LANGS[self.lang_row.get_selected()]
        theme = self.THEMES[self.theme_row.get_selected()]
        log = self.LOGS[self.log_row.get_selected()]
        self.ctx.apply_theme(theme)
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", ["settings", "set-general", "--language", lang, "--theme", theme, "--log-level", log]),
            lambda _: self.ctx.toast("已原子保存统一设置"),
            lambda e: self.ctx.toast(f"保存失败：{e}"),
        )

    def _create_backup(self) -> None:
        import secrets

        out_dir = self.ctx.bridge.paths.data_dir / "backups"
        out_dir.mkdir(parents=True, exist_ok=True)
        dest = out_dir / f"linuxtoolkit-backup-{secrets.token_hex(6)}.json"
        args = ["settings", "backup", str(dest)]
        if self.bk_data.get_active():
            args.append("--include-data")
        self.ctx.bridge.submit(
            lambda: self.ctx.bridge.run_cli("ltk-daemon", args),
            lambda _: self.ctx.toast(f"备份已创建：{dest.name}"),
            lambda e: self.ctx.toast(f"备份失败：{e}"),
        )
