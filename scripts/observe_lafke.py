#!/usr/bin/env python3
"""Run the public ``lafke sast`` command on the cases of a tree export and record what it says.

This is an integration check, not a benchmark and not a scorer. The output is a list of
observations (what the tool reported for each case). It never reads expectations.jsonl, and
nothing it writes may be used as a label. Scoring and comparison belong to lafke/benchmarks.

    python scripts/observe_lafke.py EXPORT_DIR --out observations.jsonl [--limit N]

The tool runs offline, on one case directory at a time, and only reads the files of a case.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path


def tool_version(binary: str) -> str:
    done = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30)  # noqa: S603
    return done.stdout.strip().splitlines()[0] if done.stdout.strip() else "unknown"


def observe(binary: str, case_dir: Path, timeout: int) -> dict:
    command = [
        binary,
        "sast",
        ".",
        "--format",
        "json",
        "--offline",
        "--no-cache",
        "--no-progress",
        "--no-fail",
    ]
    try:
        done = subprocess.run(  # noqa: S603
            command, cwd=case_dir, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {"exit": None, "error": "timeout", "findings": []}
    try:
        report = json.loads(done.stdout)
        findings = [
            {
                "rule": f.get("id"),
                "file": (f.get("location") or {}).get("file"),
                "line": (f.get("location") or {}).get("line"),
            }
            for f in report.get("findings", [])
        ]
    except ValueError:
        return {"exit": done.returncode, "error": "output is not JSON", "findings": []}
    return {"exit": done.returncode, "error": None, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("export", type=Path, help="a tree export directory")
    parser.add_argument("--out", type=Path, required=True, help="observations file (JSONL)")
    parser.add_argument("--limit", type=int, help="observe only the first N cases")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--binary", default="lafke")
    args = parser.parse_args(argv)

    binary = shutil.which(args.binary)
    if binary is None:
        print(f"{args.binary} is not installed", file=sys.stderr)
        return 2
    cases = args.export / "cases"
    if not cases.is_dir():
        print(f"{cases} does not exist; export with --format tree", file=sys.stderr)
        return 2
    if args.out.resolve().is_relative_to(args.export.resolve()):
        print("write the observations outside the export", file=sys.stderr)
        return 2
    version = tool_version(binary)
    ids = sorted(p.name for p in cases.iterdir() if p.is_dir())[: args.limit]
    with args.out.open("w", encoding="utf-8") as handle:
        for case_id in ids:
            record = {"case": case_id, "tool": "lafke sast", "tool_version": version}
            record.update(observe(binary, cases / case_id, args.timeout))
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    print(json.dumps({"observed": len(ids), "tool_version": version}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
