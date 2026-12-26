#!/usr/bin/env python3
"""Benchmark local OCR with fixed synthetic labels. Requires Pillow and Noto Sans CJK."""

import argparse
import json
import resource
import subprocess
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

SAMPLES = [
    ("zh", [["本地文字识别测试"], ["文件搜索与快速启动"], ["截图工具支持隐私保护"]],
     ["--lang", "chi_sim"]),
    ("en", [["Local image search"], ["Open the preview window"], ["Test number 2468"]],
     ["--lang", "eng"]),
    ("mixed", [["Linux 桌面工具箱"], ["OCR 文字识别 2026"]], []),
    ("crop", [["Exclude this line"], ["Region test 2026"]],
     ["--lang", "eng", "--crop", "0,96,640,96"]),
    ("grid", [["Name", "Count"], ["Apple", "123"], ["Book", "456"]],
     ["--lang", "eng", "--grid", "3x2"]),
]


def distance(a, b):
    """Levenshtein distance on Unicode code points."""
    previous = list(range(len(b) + 1))
    for i, char in enumerate(a):
        row = [i + 1]
        for j, other in enumerate(b):
            row.append(min(row[-1] + 1, previous[j + 1] + 1, previous[j] + (char != other)))
        previous = row
    return previous[-1]


def child_cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="New output directory")
    parser.add_argument("--binary", type=Path, default=Path("target/release/ltk-image"))
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--tessdata", type=Path, required=True)
    args = parser.parse_args()
    font = ImageFont.truetype("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 40, index=2)
    args.directory.mkdir(mode=0o700)
    metrics = []
    for name, rows, flags in SAMPLES:
        image = Image.new("RGB", (640 * len(rows[0]), 96 * len(rows)), "white")
        draw = ImageDraw.Draw(image)
        for i, row in enumerate(rows):
            for j, cell in enumerate(row):
                draw.text((640 * j + 30, 96 * i + 13), cell, font=font, fill="black")
        src = args.directory / f"{name}.png"
        image.save(src)
        labels = rows[1:] if name == "crop" else rows
        reference = "\n".join("\t".join(row) for row in labels)
        (args.directory / f"{name}.ref").write_text(reference, encoding="utf-8")
        for attempt in range(3):
            out = args.directory / f"{name}-{attempt}.txt"
            cmd = [args.binary, "ocr", src, "--engine", args.engine, "--tessdata",
                   args.tessdata, "-o", out, *flags]
            start = time.perf_counter()
            cpu = child_cpu()
            subprocess.run(cmd, check=True, timeout=45)
            wall_seconds = time.perf_counter() - start
            cpu_seconds = child_cpu() - cpu
            text = out.read_text(encoding="utf-8").rstrip("\n")
            a, b = ("".join(x.split()) for x in (reference, text))
            metrics.append(dict(name=name, attempt=attempt, chars=len(a), edits=distance(a, b),
                                wall_seconds=wall_seconds, cpu_seconds=cpu_seconds,
                                exact=text == reference))
            if out.stat().st_mode & 0o077:
                raise PermissionError("OCR output visible to other users")
    (args.directory / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"{sum(item['exact'] for item in metrics)}/{len(metrics)} exact results")


if __name__ == "__main__":
    main()
