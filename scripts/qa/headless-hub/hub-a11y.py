"""Exercise the isolated real Slint hub via AT-SPI, not Rust model callbacks."""
import json
from pathlib import Path
import subprocess
import sys
import time

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, GLib

pid = int(sys.argv[1])
mode = sys.argv[2]
Atspi.init()
Atspi.set_timeout(3000, 7000)
desktop = Atspi.get_desktop(0)


def nodes(root, depth=0):
    if depth > 16 or root is None:
        return
    yield depth, root
    try:
        children = root.get_child_count()
    except GLib.Error:  # A page transition may destroy accessible objects.
        return
    for index in range(min(children, 256)):
        try:
            child = root.get_child_at_index(index)
        except GLib.Error:
            continue
        yield from nodes(child, depth + 1)


def app():
    for index in range(desktop.get_child_count()):
        candidate = desktop.get_child_at_index(index)
        if candidate and candidate.get_process_id() == pid:
            return candidate
    return None


def until(fn, description, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        obj = fn()
        if obj is not None:
            return obj
        time.sleep(.15)
    raise RuntimeError(f"timeout: {description}")


def dump(root):
    for depth, obj in nodes(root):
        state = obj.get_state_set()
        print(" " * depth, obj.get_role_name(), repr(obj.get_name()),
              obj.get_n_actions(), state.contains(Atspi.StateType.SHOWING))


def report_apps():
    for index in range(desktop.get_child_count()):
        candidate = desktop.get_child_at_index(index)
        if candidate:
            print(f"ATSPI APP {candidate.get_process_id()} {candidate.get_name()!r}", flush=True)


try:
    root = until(app, "Hub AT-SPI registration", 20)
except RuntimeError:
    report_apps()
    raise
print("HUB REGISTERED PID", pid, "APP", root.get_name(), flush=True)
if mode == "tree":
    dump(root)
    sys.exit(0)


def find(name, button=False, prefix=False, contains=False):
    for _, obj in nodes(app()):
        try:
            value = obj.get_name()
            matched = value.startswith(name) if prefix else (name in value if contains else name == value)
            if not matched or not obj.get_state_set().contains(Atspi.StateType.SHOWING):
                continue
            if button and (obj.get_role() != Atspi.Role.PUSH_BUTTON or obj.get_n_actions() < 1):
                continue
            return obj
        except GLib.Error:
            continue
    return None


def switch(button, expected, old):
    click(button)
    until(lambda: find(expected), "page marker " + expected)
    if old and find(old):
        raise RuntimeError("previous marker still present: " + old)
    print("PAGE ACTION PASS:", button, "=>", expected, flush=True)


def click(button):
    action = until(lambda: find(button, True), "button " + button)
    if not action.do_action(0):
        raise RuntimeError("AT-SPI denied click: " + button)


home = "工具箱概览"
until(lambda: find(home), home)
if mode == "functions":
    switch("设置与诊断", "立即备份", home)
    click("保存设置")
    until(lambda: find("已原子保存统一设置"), "settings persisted marker")
    cfg = Path.home() / "portable" / "config" / "config.toml"
    if not cfg.is_file() or not cfg.stat().st_size:
        raise RuntimeError(f"isolated settings were not written: {cfg}")
    click("立即备份")
    until(lambda: find("备份成功：", prefix=True), "backup persisted marker")
    backups = list((Path.home() / "portable" / "data" / "backups").glob("linuxtoolkit-backup-*.json"))
    if len(backups) != 1:
        raise RuntimeError(f"expected one new isolated backup, got {len(backups)}")
    payload = json.loads(backups[0].read_text())
    if "files" not in payload:
        raise RuntimeError("backup manifest does not expose files")
    print("PRODUCT ACTION PASS: UI saved nonempty portable settings and created one parseable backup manifest", flush=True)
    sys.exit(0)

if mode == "clipboard":
    switch("剪贴板", "剪贴板管理", home)
    click("刷新")
    try:
        until(lambda: find("fixture-hub-history-127", contains=True), "synthetic clipboard row with known record")
    except RuntimeError:
        alive = Path(f"/proc/{pid}").is_dir()
        still_untouched = find("点击刷新加载本地加密剪贴板历史") is not None
        print("CLIPBOARD REFRESH NOT VERIFIED:", f"hub_alive={alive}", f"initial_placeholder_unchanged={still_untouched}", flush=True)
        dump(root)
        raise
    print("CLIPBOARD UI REFRESH PASS: same daemon record appeared", flush=True)

    def clipboard_cli(*args):
        socket = Path.home() / "portable" / "runtime" / "daemon.sock"
        return json.loads(subprocess.check_output(
            ["/fixture/ltk-clipboard", "--daemon-socket", str(socket), *args],
            timeout=5,
        ))

    def query_rows(*flags):
        result = clipboard_cli("list", "fixture-hub-history-127", *flags)
        return result.get("items", result.get("result", {}).get("items", []))

    def expect_body(test, reason):
        if not test:
            raise RuntimeError(reason)

    click("收藏")
    until(lambda: find("取消收藏", True), "favorite button changes")
    expect_body(any(r.get("preview") == "fixture-hub-history-127" for r in query_rows("--favorites")),
                "daemon did not expose fixture in favorite filter")
    click("取消收藏")
    until(lambda: find("收藏", True), "unfavorite button changes")
    expect_body(not query_rows("--favorites"), "daemon still exposes fixture in favorite filter")
    print("CLIPBOARD UI FAVORITE PASS: toggle persisted and CLI readback matched", flush=True)

    click("私密模式")
    until(lambda: find("退出私密", True), "private-mode button changes")
    expect_body(not find("fixture-hub-history-127", contains=True), "private mode leaked fixture row")
    private = clipboard_cli("health")
    health = private.get("health", private)
    expect_body(health.get("private_mode") is True, "daemon did not enable private mode")
    click("退出私密")
    until(lambda: find("fixture-hub-history-127", contains=True), "row restored after private mode")
    private = clipboard_cli("health")
    health = private.get("health", private)
    expect_body(health.get("private_mode") is False, "daemon did not disable private mode")
    print("CLIPBOARD UI PRIVATE MODE PASS: hid fixture; daemon reported both transitions", flush=True)

    click("移入回收站")
    until(lambda: find("当前页没有条目", contains=True), "empty active list after soft delete")
    expect_body(not query_rows(), "daemon still exposes deleted fixture in active results")
    expect_body(any(r.get("preview") == "fixture-hub-history-127" for r in query_rows("--recycle-bin")),
                "daemon did not expose fixture in recycle filter")
    print("CLIPBOARD UI RECYCLE PASS: soft delete and daemon recycle readback", flush=True)
    sys.exit(0)

markers = [
    ("字体管理", "系统字体管理"),
    ("剪贴板", "剪贴板管理"),
    ("托盘与桌面", "刷新托盘"),
    ("触摸板与手势", "自然滚动"),
    ("搜索与启动", "搜索与快速启动"),
    ("自动化与待办", "添加待办"),
    ("设置与诊断", "立即备份"),
    ("模块中心", "常驻核心"),
    ("首页", home),
]
old = home
for button, expected in markers:
    switch(button, expected, old)
    old = expected
print("HUB NAVIGATION PASSED", len(markers), flush=True)
