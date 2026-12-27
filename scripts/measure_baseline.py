#!/usr/bin/env python3
"""Build-space, RSS/PSS/CPU baseline sampler, and synthetic dataset helper for LinuxToolKit."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

GIB = 1024 ** 3
BUDGET_TARGET_GIB = 10.0
BUDGET_WARN_GIB = 15.0
BUDGET_STOP_GIB = 20.0


def dir_size_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    total = 0
    seen_inodes: set[tuple[int, int]] = set()
    for root, dirs, files in os.walk(path, followlinks=False):
        for name in files:
            p = Path(root) / name
            try:
                st = p.lstat()
            except OSError:
                continue
            key = (st.st_dev, st.st_ino)
            if key in seen_inodes:
                continue
            seen_inodes.add(key)
            total += st.st_blocks * 512
    return total


def read_proc_memory_kb(pid: int) -> dict[str, int]:
    rollup = Path(f"/proc/{pid}/smaps_rollup")
    status = Path(f"/proc/{pid}/status")
    out: dict[str, int] = {}
    src = rollup if rollup.exists() else status
    if not src.exists():
        return out
    try:
        for line in src.read_text(encoding="utf-8", errors="ignore").splitlines():
            for key in ("Rss:", "Pss:", "VmRSS:", "VmSize:", "Private_Dirty:", "Shared_Clean:"):
                if line.startswith(key):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        out[key.rstrip(":")] = int(parts[1])
    except OSError:
        return out
    return out


def read_proc_cpu_ticks(pid: int) -> int | None:
    stat = Path(f"/proc/{pid}/stat")
    if not stat.exists():
        return None
    try:
        raw = stat.read_text(encoding="utf-8", errors="ignore")
        idx = raw.rfind(")")
        if idx < 0:
            return None
        fields = raw[idx + 2 :].split()
        # utime is index 11, stime is index 12 after comm
        return int(fields[11]) + int(fields[12])
    except (OSError, IndexError, ValueError):
        return None


def cmd_disk(repo_root: Path) -> dict:
    target = repo_root / "target"
    cargo_reg = Path.home() / ".cargo" / "registry"
    rustup = Path.home() / ".rustup"
    du = shutil.disk_usage(repo_root)

    target_bytes = dir_size_bytes(target)
    target_gib = target_bytes / GIB
    reserve_required_bytes = max(int(5 * GIB), int(du.total * 0.10))

    if target_gib >= BUDGET_STOP_GIB:
        budget_status = "exceeded_stop"
    elif target_gib >= BUDGET_WARN_GIB:
        budget_status = "warning"
    elif target_gib > BUDGET_TARGET_GIB:
        budget_status = "above_target"
    else:
        budget_status = "within_target"

    return {
        "repo_root": str(repo_root),
        "target_bytes": target_bytes,
        "target_gib": round(target_gib, 4),
        "budget_target_gib": BUDGET_TARGET_GIB,
        "budget_warn_gib": BUDGET_WARN_GIB,
        "budget_stop_gib": BUDGET_STOP_GIB,
        "budget_status": budget_status,
        "cargo_registry_bytes": dir_size_bytes(cargo_reg),
        "rustup_bytes": dir_size_bytes(rustup),
        "fs_total_gib": round(du.total / GIB, 2),
        "fs_free_gib": round(du.free / GIB, 2),
        "reserve_required_gib": round(reserve_required_bytes / GIB, 2),
        "reserve_ok": du.free >= reserve_required_bytes,
    }


def cmd_sample_daemon(daemon_bin: Path, worker_bin: Path, runtime_dir: Path, sample_secs: float) -> dict:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [
            str(daemon_bin),
            "--runtime-dir",
            str(runtime_dir),
            "run",
            "--worker-bin",
            str(worker_bin),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        sock = runtime_dir / "daemon.sock"
        t0 = time.monotonic()
        ready = False
        while time.monotonic() - t0 < 5.0:
            if sock.exists():
                chk = subprocess.run(
                    [str(daemon_bin), "--runtime-dir", str(runtime_dir), "ping"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
                if chk.returncode == 0:
                    ready = True
                    break
            time.sleep(0.02)
        startup_ms = round((time.monotonic() - t0) * 1000, 2)
        if not ready:
            return {"error": "daemon did not become ready in 5s", "startup_ms": startup_ms}

        mem_idle = read_proc_memory_kb(proc.pid)
        ticks_start = read_proc_cpu_ticks(proc.pid) or 0
        clk = os.sysconf("SC_CLK_TCK")
        time.sleep(sample_secs)
        ticks_end = read_proc_cpu_ticks(proc.pid) or ticks_start
        cpu_pct = round(((ticks_end - ticks_start) / clk) / max(sample_secs, 0.001) * 100.0, 3)

        # Measure 10 consecutive IPC ping latencies
        ping_latencies_ms: list[float] = []
        for _ in range(10):
            ps = time.monotonic()
            subprocess.run(
                [str(daemon_bin), "--runtime-dir", str(runtime_dir), "ping"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            ping_latencies_ms.append(round((time.monotonic() - ps) * 1000, 2))
        ping_latencies_ms.sort()

        subprocess.run(
            [str(daemon_bin), "--runtime-dir", str(runtime_dir), "shutdown"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        proc.wait(timeout=5)
        return {
            "daemon_bin": str(daemon_bin),
            "daemon_bin_bytes": daemon_bin.stat().st_size if daemon_bin.exists() else 0,
            "worker_bin_bytes": worker_bin.stat().st_size if worker_bin.exists() else 0,
            "startup_ms": startup_ms,
            "idle_sample_secs": sample_secs,
            "idle_cpu_pct": cpu_pct,
            "memory_kb": mem_idle,
            "cli_ping_p50_ms": ping_latencies_ms[len(ping_latencies_ms) // 2],
            "cli_ping_max_ms": ping_latencies_ms[-1],
        }
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(runtime_dir, ignore_errors=True)


def cmd_gen_dataset(out_dir: Path, count: int) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    exts = [".txt", ".md", ".rs", ".json", ".toml", ".log"]
    for i in range(count):
        bucket = out_dir / f"dir_{i // 100:03d}"
        bucket.mkdir(exist_ok=True)
        ext = exts[i % len(exts)]
        fp = bucket / f"item_{i:06d}{ext}"
        if not fp.exists():
            fp.write_text(f"sample document {i} keyword_{i % 50}\n", encoding="utf-8")
    return {
        "dataset_dir": str(out_dir),
        "file_count": count,
        "total_bytes": dir_size_bytes(out_dir),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_disk = sub.add_parser("disk")
    p_disk.add_argument("--repo", type=Path, default=Path.cwd())

    p_sample = sub.add_parser("sample-daemon")
    p_sample.add_argument("--daemon-bin", type=Path, required=True)
    p_sample.add_argument("--worker-bin", type=Path, required=True)
    p_sample.add_argument("--runtime-dir", type=Path, required=True)
    p_sample.add_argument("--secs", type=float, default=2.0)

    p_gen = sub.add_parser("gen-dataset")
    p_gen.add_argument("--out", type=Path, required=True)
    p_gen.add_argument("--count", type=int, default=1000)

    args = parser.parse_args()
    if args.cmd == "disk":
        data = cmd_disk(args.repo.resolve())
    elif args.cmd == "sample-daemon":
        data = cmd_sample_daemon(args.daemon_bin.resolve(), args.worker_bin.resolve(), args.runtime_dir.resolve(), args.secs)
    else:
        data = cmd_gen_dataset(args.out.resolve(), args.count)

    print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
