# SPDX-License-Identifier: GPL-3.0-only
"""Trusted Rust backend bridge (IPC v1 over Unix sockets + allowlisted CLI)."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
from typing import Any, Callable, Optional

FRAME_MAGIC = b"LTKI"
PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 1024 * 1024

ALLOWLISTED_BINARIES = frozenset({
    "ltk-daemon",
    "ltk-font-settings",
    "ltk-clipboard",
    "ltk-image",
    "ltk-search",
    "ltk-hub",
})

PORTABLE_ALLOWED_DAEMON_PREFIXES = (
    ("status",),
    ("ping",),
    ("diagnostics",),
    ("desktop", "rules"),
    ("desktop", "add-rule"),
    ("desktop", "remove-rule"),
    ("desktop", "set-tray"),
    ("todo", "list"),
    ("todo", "add"),
    ("todo", "complete-once"),
    ("automation", "list"),
    ("settings", "show"),
    ("settings", "module"),
    ("settings", "set-general"),
    ("settings", "backup"),
    ("settings", "compat"),
    ("touchpad", "probe"),
    ("touchpad", "snapshot"),
    ("nearby", "status"),
)


@dataclass(frozen=True)
class ProfilePaths:
    portable: Optional[Path]
    config_dir: Path
    data_dir: Path
    cache_dir: Path
    state_dir: Path
    runtime_dir: Path

    @property
    def config_file(self) -> Path:
        return self.config_dir / "config.toml"

    @property
    def socket_path(self) -> Path:
        return self.runtime_dir / "daemon.sock"


def _validate_abs(label: str, raw: Optional[str]) -> Optional[Path]:
    if raw is None:
        return None
    if not raw or "\x00" in raw or not os.path.isabs(raw):
        raise ValueError(f"{label} 必须为绝对路径；拒绝回退到默认目录。")
    return Path(raw)


def resolve_profile_paths(cli_portable: Optional[str] = None) -> ProfilePaths:
    env_portable = os.environ.get("LTK_PORTABLE_DIR")
    portable_raw = cli_portable if cli_portable is not None else env_portable
    portable = _validate_abs("LTK_PORTABLE_DIR", portable_raw)

    if portable is not None:
        return ProfilePaths(
            portable=portable,
            config_dir=portable / "config",
            data_dir=portable / "data",
            cache_dir=portable / "cache",
            state_dir=portable / "state",
            runtime_dir=portable / "runtime",
        )

    home = Path.home()
    xdg_config = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config"))
    xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (home / ".local/share"))
    xdg_cache = Path(os.environ.get("XDG_CACHE_HOME") or (home / ".cache"))
    xdg_state = Path(os.environ.get("XDG_STATE_HOME") or (home / ".local/state"))
    xdg_runtime = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")

    cfg = _validate_abs("LTK_CONFIG_DIR", os.environ.get("LTK_CONFIG_DIR")) or (xdg_config / "linuxtoolkit")
    data = _validate_abs("LTK_DATA_DIR", os.environ.get("LTK_DATA_DIR")) or (xdg_data / "linuxtoolkit")
    cache = _validate_abs("LTK_CACHE_DIR", os.environ.get("LTK_CACHE_DIR")) or (xdg_cache / "linuxtoolkit")
    state = _validate_abs("LTK_STATE_DIR", os.environ.get("LTK_STATE_DIR")) or (xdg_state / "linuxtoolkit")
    runtime = _validate_abs("LTK_RUNTIME_DIR", os.environ.get("LTK_RUNTIME_DIR")) or (xdg_runtime / "linuxtoolkit")
    return ProfilePaths(
        portable=None,
        config_dir=cfg,
        data_dir=data,
        cache_dir=cache,
        state_dir=state,
        runtime_dir=runtime,
    )


def resolve_allowlisted_binary(name: str) -> Optional[Path]:
    if name not in ALLOWLISTED_BINARIES:
        return None
    candidates: list[Path] = []
    # 1. Explicit development build directories relative to repo layout
    pkg_root = Path(__file__).resolve().parents[3]
    for sub in ("target/release", "target/debug"):
        candidates.append(pkg_root / sub / name)
    # 2. Installed system location
    candidates.append(Path("/usr/bin") / name)

    for candidate in candidates:
        try:
            st = os.lstat(candidate)
        except OSError:
            continue
        if not os.path.isfile(candidate) or os.path.islink(candidate):
            continue
        if st.st_mode & 0o111:
            return candidate
    return None


class BackendBridge:
    """Thread-safe bridge to LinuxToolKit Rust binaries and IPC socket."""

    def __init__(self, paths: ProfilePaths) -> None:
        self.paths = paths
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ltk-ui-bg")

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)

    def submit(
        self,
        fn: Callable[[], Any],
        on_ok: Callable[[Any], None],
        on_err: Callable[[str], None],
    ) -> None:
        from gi.repository import GLib

        def _worker() -> None:
            try:
                result = fn()
            except Exception as exc:  # noqa: BLE001
                msg = str(exc) or exc.__class__.__name__
                GLib.idle_add(on_err, msg)
            else:
                GLib.idle_add(on_ok, result)

        self._pool.submit(_worker)

    def _portable_allowed(self, binary: str, args: list[str]) -> bool:
        if self.paths.portable is None:
            return True
        if binary == "ltk-image" and args[:1] == ["view"]:
            return True
        if binary == "ltk-daemon":
            for prefix in PORTABLE_ALLOWED_DAEMON_PREFIXES:
                if tuple(args[: len(prefix)]) == prefix:
                    return True
        return False

    def run_cli(
        self,
        binary: str,
        args: list[str],
        timeout: float = 15.0,
    ) -> str:
        if not self._portable_allowed(binary, args):
            raise RuntimeError("便携模式：此操作涉及真实桌面会话或系统配置，未执行。")
        exe = resolve_allowlisted_binary(binary)
        if exe is None:
            raise RuntimeError(f"未找到受信任的 {binary} 可执行程序。")
        cmd = [str(exe)]
        if binary == "ltk-daemon" and self.paths.portable is not None:
            if not args or args[0] != "tray":
                cmd.extend(["--portable", str(self.paths.portable)])
        cmd.extend(args)
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(err[:360] if err else f"{binary} 执行失败 (exit {proc.returncode})")
        return proc.stdout.decode("utf-8", errors="replace")

    def run_json(self, args: list[str], timeout: float = 15.0) -> Any:
        raw = self.run_cli("ltk-daemon", args, timeout=timeout)
        return json.loads(raw)

    def spawn_tool(self, binary: str, args: list[str]) -> None:
        if binary not in ALLOWLISTED_BINARIES:
            raise RuntimeError("未授权的组件入口。")
        exe = resolve_allowlisted_binary(binary)
        if exe is None:
            raise RuntimeError(f"未找到受信任的 {binary}。")
        cmd = [str(exe)]
        if self.paths.portable is not None and binary in ("ltk-font-settings", "ltk-clipboard", "ltk-hub"):
            cmd.extend(["--portable", str(self.paths.portable)])
        cmd.extend(args)
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def ipc_request(self, command: dict[str, Any], timeout: float = 4.0) -> dict[str, Any]:
        sock_path = self.paths.socket_path
        if not sock_path.exists():
            raise RuntimeError("当前实例未运行守护进程，请先启动 ltk-daemon。")
        envelope = {
            "id": 1,
            "protocol_version": PROTOCOL_VERSION,
            "command": command,
        }
        payload = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
        if len(payload) > MAX_FRAME_BYTES:
            raise RuntimeError("IPC 请求超出 1 MiB 帧上限。")
        header = struct.pack(">4sHI", FRAME_MAGIC, PROTOCOL_VERSION, len(payload))

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(sock_path))
            sock.sendall(header + payload)

            resp_hdr = _recv_exact(sock, 10)
            magic, proto, length = struct.unpack(">4sHI", resp_hdr)
            if magic != FRAME_MAGIC:
                raise RuntimeError("守护进程响应帧头不匹配。")
            if proto != PROTOCOL_VERSION:
                raise RuntimeError(f"IPC 协议版本不匹配 ({proto})。")
            if length > MAX_FRAME_BYTES:
                raise RuntimeError("守护进程响应超过 1 MiB 限长。")
            body = _recv_exact(sock, length)
            reply = json.loads(body.decode("utf-8"))
            if reply.get("protocol_version") != PROTOCOL_VERSION:
                raise RuntimeError("IPC 响应协议版本不一致。")
            response = reply.get("response")
            if not isinstance(response, dict):
                raise RuntimeError("IPC 响应格式无效。")
            if response.get("kind") == "error":
                code = response.get("code", "error")
                msg = response.get("message", "请求被拒绝")
                raise RuntimeError(f"{msg} ({code})")
            return response

    def clipboard_rpc(self, req: dict[str, Any], timeout: float = 4.0) -> dict[str, Any]:
        resp = self.ipc_request(
            {"op": "clipboard_call", "request_json": json.dumps(req, ensure_ascii=False)},
            timeout=timeout,
        )
        if resp.get("kind") != "clipboard_data":
            raise RuntimeError("剪贴板服务返回了意外的响应类型。")
        parsed = json.loads(resp["json"])
        if parsed.get("kind") == "error":
            code = parsed.get("code", "")
            if code == "invalid_regex":
                raise RuntimeError("正则表达式无效或超出长度限制。")
            if code == "backend_unavailable":
                raise RuntimeError("当前桌面缺少可用的安全直接复制后端。")
            raise RuntimeError("剪贴板操作未完成。")
        return parsed

    def decode_thumbnail_rgba(self, thumb: dict[str, Any]) -> tuple[int, int, bytes]:
        width = int(thumb.get("width", 0))
        height = int(thumb.get("height", 0))
        b64 = thumb.get("rgba_b64", "")
        if width <= 0 or height <= 0 or width > 128 or height > 128 or len(b64) > 90_000:
            raise RuntimeError("缩略图尺寸或体积超出安全上限。")
        raw = base64.b64decode(b64, validate=True)
        if len(raw) != width * height * 4:
            raise RuntimeError("缩略图 RGBA 数据长度不匹配。")
        return width, height, raw


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        part = sock.recv(count - len(chunks))
        if not part:
            raise RuntimeError("守护进程提前关闭了 IPC 连接。")
        chunks.extend(part)
    return bytes(chunks)
