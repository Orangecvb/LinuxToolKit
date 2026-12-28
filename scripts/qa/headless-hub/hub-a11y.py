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
            if button and (obj.get_role() != Atspi.Role.PUSH_BUTTON or obj.get_n_actions() < 1 or not obj.get_state_set().contains(Atspi.StateType.ENABLED)):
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
if mode == "todo":
    switch("自动化与待办", "添加待办", home)
    click("刷新")
    try:
        until(lambda: find("fixture-seeded-todo-381", contains=True), "CLI seeded todo appears in Hub")
    except RuntimeError:
        print("TODO REFRESH NOT VERIFIED", flush=True)
        dump(app())
        raise
    print("TODO UI REFRESH PASS: CLI seeded row appeared", flush=True)

    def list_todos():
        return json.loads(subprocess.check_output([
            "/fixture/ltk-daemon", "--portable", str(Path.home() / "portable"), "todo", "list"
        ], timeout=5))

    def row_status(title, status):
        return any(item["title"] == title and item["status"] == status for item in list_todos())

    click("标记完成")
    until(lambda: True if row_status("fixture-seeded-todo-381", "done") else None, "CLI confirms seeded completion")
    until(lambda: find("已完成", contains=True), "seeded completed visible")
    print("TODO UI COMPLETE PASS: seeded row completed via actual control, CLI readback", flush=True)
    def title_entry():
        for _, obj in nodes(app()):
            try:
                if obj.get_role() == Atspi.Role.ENTRY and obj.get_state_set().contains(Atspi.StateType.SHOWING):
                    return obj
            except GLib.Error:
                continue
        return None

    entry = until(title_entry, "visible new todo title input")
    if not entry.set_text_contents("fixture-hub-new-todo-382"):
        raise RuntimeError("AT-SPI could not enter a synthetic title")
    click("添加待办")
    until(lambda: find("fixture-hub-new-todo-382", contains=True), "new title visible in real Hub")
    if not row_status("fixture-hub-new-todo-382", "open"):
        raise RuntimeError("new synthetic todo absent from CLI readback")
    click("标记完成")
    until(lambda: True if row_status("fixture-hub-new-todo-382", "done") else None, "CLI confirms new completion")
    print("TODO UI ADD AND COMPLETE PASS: typed real entry, added, completed, CLI readback", flush=True)

    until(lambda: find("周期待办、删除及其他操作请通过专用命令管理", contains=True),
          "visible narrow-specialized deletion guidance")
    until(lambda: True if not find("标记完成", True) else None, "completion controls gone after completing ordinary items")
    if find("删除", True):
        raise RuntimeError("unexpected direct irreversible delete in Hub")
    if not row_status("fixture-recurring-todo-383", "open"):
        raise RuntimeError("recurring item modified by ordinary completion")
    if len(list_todos()) != 3:
        raise RuntimeError("unexpected todo creation or deletion")
    print("TODO UI NONDESTRUCTIVE GUARD PASS: no direct deletion, guidance visible, all three records retained; recurring item untouched", flush=True)
    baseline = list_todos()
    for invalid in (" " * 256 + "x", "   "):
        click("刷新")
        until(lambda: find("共 3 条待办。", prefix=True), "refreshed valid baseline before invalid mutation")
        entry = until(title_entry, "visible new todo title input")
        if not entry.set_text_contents(invalid):
            raise RuntimeError("AT-SPI could not enter invalid synthetic title")
        click("添加待办")
        until(lambda: find("待办标题不能为空或超过 256 字节。"), "explicit input validation feedback")
        if list_todos() != baseline:
            raise RuntimeError("invalid title changed persisted todos")
    print("TODO UI VALIDATION PASS: rejects blank and oversized raw padded title without persistence", flush=True)
    sys.exit(0)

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
