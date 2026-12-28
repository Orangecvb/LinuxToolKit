#!/usr/bin/env python3
"""Exercise a built ltk-daemon's todo writer using only a temporary portable store.

Usage: python3 scripts/qa/todo-writer-check.py /absolute/path/to/ltk-daemon
No daemon service, desktop integration, network, or real todo data is used.
"""
import argparse
import concurrent.futures
import datetime
import fcntl
import hashlib
import json
import pathlib
import stat
import subprocess
import tempfile


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def exercise(binary, root):
    require(stat.S_IMODE(root.stat().st_mode) == 0o700, "fixture is not private")
    command = [str(binary), "--portable", str(root), "todo"]

    def run(*args):
        return subprocess.run(
            [*command, *args], text=True, capture_output=True, timeout=8
        )

    def ok(*args):
        result = run(*args)
        require(result.returncode == 0, (args, result.stderr))
        return json.loads(result.stdout)

    seed = ok("add", "--priority", "high", "--", "--fixture-seed")
    require(seed["title"] == "--fixture-seed", "leading dashes were misparsed")
    lock = root / "data" / "automation" / "todos.lock"
    with lock.open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        blocked = run("add", "blocked-write")
        require(blocked.returncode != 0 and "busy" in blocked.stderr, "write did not reject held lock")
        require(len(ok("list")) == 1, "blocked write changed data or reader failed")
        fcntl.flock(handle, fcntl.LOCK_UN)

    def add_fixture(index):
        return index, run("add", f"fixture-{index:02d}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(add_fixture, range(20)))
    good = {f"fixture-{index:02d}" for index, result in outcomes if result.returncode == 0}
    bad = [result for _, result in outcomes if result.returncode != 0]
    require(good, "no concurrent writer succeeded")
    require(all("busy" in result.stderr for result in bad), "unexpected concurrent writer error")
    rows = ok("list")
    expected = good | {"--fixture-seed"}
    require({row["title"] for row in rows} == expected and len(rows) == len(expected),
            "lost or duplicate successful writes")

    require(ok("complete-once", seed["id"])["status"] == "done", "completion failed")
    require(run("complete-once", seed["id"]).returncode != 0, "replay unexpectedly succeeded")
    due = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).isoformat(timespec="seconds")
    recurring = ok("add", "recurring-fixture", "--due", due, "--repeat", "daily:1")
    require(run("complete-once", recurring["id"]).returncode != 0, "recurring completion unexpectedly succeeded")
    require(next(row for row in ok("list") if row["id"] == recurring["id"])["due_at"] == recurring["due_at"],
            "recurring task date changed")
    return {
        "status": "PASS",
        "checks": [
            "literal dash-prefixed title",
            "writer contention rejects no write",
            "reader works under lock",
            "all successful concurrent additions persisted",
            "complete once and replay rejected",
            "recurrence refused without advancing",
        ],
        "concurrent_success": len(good),
        "concurrent_busy": len(bad),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=pathlib.Path, help="absolute path to candidate ltk-daemon binary")
    args = parser.parse_args()
    if not args.daemon.is_absolute() or not args.daemon.is_file():
        parser.error("daemon must be an existing absolute file path")
    with args.daemon.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    with tempfile.TemporaryDirectory(prefix="ltk-todo-writer-") as temporary:
        result = exercise(args.daemon, pathlib.Path(temporary).resolve())
    result["daemon_sha256"] = digest
    print(json.dumps(result))


if __name__ == "__main__":
    main()
