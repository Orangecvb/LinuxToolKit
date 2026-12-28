#!/usr/bin/env python3
"""Generate a deterministic JSON SBOM and license compatibility audit from `cargo metadata`."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

GPL3_COMPATIBLE_TOKENS = {
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "GPL-3.0",
    "GPL-2.0-or-later",
    "LGPL-2.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "MPL-2.0",
    "BSL-1.0",
    "CC0-1.0",
    "Unlicense",
    "OpenSSL",
    "CDLA-Permissive-2.0",
    "NCSA",
    "0BSD",
}

FORBIDDEN_MARKERS = ("MITNC", "cattysend")


ALLOWED_EXCEPTIONS = {"LLVM-exception", "GCC-exception-3.1"}


def _tokenize_spdx(expr: str) -> list[str]:
    # Normalize deprecated slash notation (e.g. "MIT/Apache-2.0") into explicit OR.
    raw_tokens = re.findall(r"\(|\)|/|[^\s()/]+", expr)
    tokens: list[str] = []
    for tok in raw_tokens:
        if tok == "/":
            tokens.append("OR")
        else:
            tokens.append(tok)
    return tokens


def _eval_spdx_tokens(tokens: list[str]) -> bool:
    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("unexpected end of SPDX expression")
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError("unclosed parenthesis in SPDX expression")
            pos += 1
            return val
        if tok in (")",) or tok.upper() in ("AND", "OR", "WITH"):
            raise ValueError(f"unexpected operator {tok}")
        pos += 1
        ok = tok in GPL3_COMPATIBLE_TOKENS
        if pos < len(tokens) and tokens[pos].upper() == "WITH":
            pos += 1
            if pos >= len(tokens):
                raise ValueError("missing exception after WITH")
            exc = tokens[pos]
            pos += 1
            ok = ok and (exc in ALLOWED_EXCEPTIONS)
        return ok

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(f"trailing token {tokens[pos]}")
    return result


def check_license_expr(expr: str | None) -> tuple[bool, str]:
    if not expr or not expr.strip():
        return False, "missing"
    for marker in FORBIDDEN_MARKERS:
        if marker.lower() in expr.lower():
            return False, f"forbidden:{marker}"
    try:
        tokens = _tokenize_spdx(expr)
        if _eval_spdx_tokens(tokens):
            return True, "ok"
        return False, f"incompatible:{expr}"
    except ValueError as err:
        return False, f"parse_error:{err}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--features", action="append", default=[],
                        help="Cargo feature or comma-separated feature list (repeatable)")
    args = parser.parse_args()

    command = [
        "cargo", "metadata", "--format-version", "1", "--filter-platform",
        "x86_64-unknown-linux-gnu", "--offline", "--locked",
    ]
    if args.features:
        command.extend(["--features", ",".join(args.features)])
    meta_raw = subprocess.check_output(
        command,
        cwd=args.repo,
        text=True,
    )
    meta = json.loads(meta_raw)
    packages = sorted(meta["packages"], key=lambda p: (p["name"], p["version"]))
    ws_members = set(meta.get("workspace_members") or [])
    ws_pkg = next(
        (p for p in packages if p["id"] in ws_members and p["name"] == "ltk-daemon"),
        None,
    )
    ws_version = (ws_pkg or {}).get("version") or "0.1.0"
    ws_msrv_str = (ws_pkg or {}).get("rust_version") or "1.95"
    ws_msrv_parts = tuple(int(x) for x in ws_msrv_str.split(".")[:2] if x.isdigit())
    if len(ws_msrv_parts) < 2:
        ws_msrv_parts = (1, 95)

    components = []
    lic_counts: Counter[str] = Counter()
    issues = []
    msrv_above_workspace = []
    msrv_max = ws_msrv_parts
    forbidden_hits = []

    for pkg in packages:
        name = pkg["name"]
        version = pkg["version"]
        lic = pkg.get("license")
        lic_file = pkg.get("license_file")
        rust_ver = pkg.get("rust_version")
        source = pkg.get("source") or "workspace"

        meta_haystack = " ".join(
            str(pkg.get(field) or "")
            for field in ("name", "repository", "description", "homepage")
        ) + " " + " ".join(str(a) for a in (pkg.get("authors") or []))
        meta_lower = meta_haystack.lower()
        if any(m.lower() in meta_lower for m in FORBIDDEN_MARKERS):
            forbidden_hits.append(f"{name}@{version}")

        if rust_ver:
            parts = rust_ver.split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                parsed_ver = (int(parts[0]), int(parts[1]))
                if parsed_ver > msrv_max:
                    msrv_max = parsed_ver
                if parsed_ver > ws_msrv_parts:
                    msrv_above_workspace.append({"package": f"{name}@{version}", "rust_version": rust_ver})

        if lic:
            ok, reason = check_license_expr(lic)
            lic_counts[lic] += 1
            if not ok:
                issues.append({"package": f"{name}@{version}", "reason": reason})
        elif lic_file:
            lic_counts[f"license-file:{lic_file}"] += 1
            issues.append({"package": f"{name}@{version}", "reason": f"manual_review:license_file:{lic_file}"})
        else:
            lic_counts["MISSING"] += 1
            issues.append({"package": f"{name}@{version}", "reason": "missing"})

        components.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:cargo/{name}@{version}",
                "license": lic or (f"file:{lic_file}" if lic_file else None),
                "rust_version": rust_ver,
                "source": "workspace" if source == "workspace" else "crates.io",
            }
        )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "name": "LinuxToolKit",
                "version": ws_version,
                "licenses": [{"expression": "GPL-3.0-only"}],
            }
        },
        "summary": {
            "total_packages": len(packages),
            "workspace_msrv": f"{ws_msrv_parts[0]}.{ws_msrv_parts[1]}",
            "msrv_max": f"{msrv_max[0]}.{msrv_max[1]}",
            "forbidden_hits": forbidden_hits,
            "license_issues": issues,
            "msrv_above_workspace_count": len(msrv_above_workspace),
            "msrv_above_workspace": msrv_above_workspace,
            "top_licenses": dict(lic_counts.most_common(20)),
        },
        "components": components,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(sbom, indent=2, ensure_ascii=False) + "\n"
    args.out.write_text(rendered, encoding="utf-8")
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    print(json.dumps({
        "sbom": str(args.out),
        "sha256": digest,
        "total_packages": len(packages),
        "workspace_msrv": f"{ws_msrv_parts[0]}.{ws_msrv_parts[1]}",
        "msrv_max": f"{msrv_max[0]}.{msrv_max[1]}",
        "forbidden_hits": len(forbidden_hits),
        "license_issues": len(issues),
        "msrv_above_workspace": len(msrv_above_workspace),
    }, ensure_ascii=False))
    return 1 if (forbidden_hits or issues) else 0


if __name__ == "__main__":
    sys.exit(main())
