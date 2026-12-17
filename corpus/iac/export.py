"""The infrastructure fixtures as a tree: the files of each case, and the expectations apart.

    out/
      cases/<id>/<file paths>     the files of each case, and nothing else
      index.jsonl                 per case: id, format, files
      expectations.jsonl          per case: label, rule, weakness, expected locations, split
      manifest.json               versions, counts, and the sha256 of every file

It has the shape of the tree export of source cases, so that the same hand-off applies, but it is
its own format: ids are ``iac-`` ids, and no benchmark runner has been run on it. A vulnerable
case expects the line of the setting that makes it so. A safe case expects the whole of its files,
which is the claim: the rule's weakness is not in them. An unknown case expects nothing.
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Any

from corpus import __version__
from corpus.hashing import canonical_json, sha256_hex
from corpus.iac import IAC_SCHEMA_VERSION, IAC_VERSION
from corpus.iac.generate import generate_cases
from corpus.iac.validate import case_issues
from corpus.pipelines.files import atomic_write, child
from corpus.schema.case import DEFAULT_LICENSE
from corpus.validators import Issue

INDEX_FILE = "index.jsonl"
EXPECTATIONS_FILE = "expectations.jsonl"
MANIFEST_FILE = "manifest.json"
EXPORT_FILES = (INDEX_FILE, EXPECTATIONS_FILE, MANIFEST_FILE)


def files_digest(files: list[dict[str, Any]]) -> str:
    """The sha256 over one line per file, ``<path> NUL <sha256> NUL <bytes> LF``, in path order.

    It is computed as Lafke benchmarks computes the digest of a source export, so that two
    exports with the same digest hold the same bytes.
    """
    lines = (
        f"{f['path']}\0{f['sha256']}\0{f['bytes']}\n"
        for f in sorted(files, key=lambda f: f["path"])
    )
    return sha256_hex("".join(lines))


def _index(case: dict[str, Any]) -> dict[str, Any]:
    return {"id": case["id"], "format": case["format"], "files": [f["path"] for f in case["files"]]}


def _locations(case: dict[str, Any]) -> list[dict[str, Any]]:
    if case["status"] == "vulnerable":
        spot = case["location"]
        return [
            {
                "id": "setting",
                "role": "setting",
                "file": spot["file"],
                "start_line": spot["line"],
                "end_line": spot["line"],
            }
        ]
    if case["status"] == "safe":
        return [
            {
                "id": f"scope-{n}",
                "role": "scope",
                "file": f["path"],
                "start_line": 1,
                "end_line": len(f["content"].split("\n")),
            }
            for n, f in enumerate(case["files"])
        ]
    return []


def _expectation(case: dict[str, Any]) -> dict[str, Any]:
    locations = _locations(case)
    return {
        "id": case["id"],
        "rule": case["rule"],
        "format": case["format"],
        "cwe": f"CWE-{case['cwe']}" if isinstance(case["cwe"], int) else case["cwe"],
        "status": case["status"],
        "expected_locations": [loc["id"] for loc in locations],
        "locations": locations,
        "label_basis": case["label_basis"],
        "pair_id": case["pair_id"],
        "split": case["split"],
        "review_status": case["review_status"],
        "content_hash": case["content_hash"],
    }


def export_tree(out: Path) -> dict[str, Any]:
    """Write the export into ``out``, which must be new or empty, and return its manifest."""
    if out.is_symlink() or (out.exists() and (not out.is_dir() or any(out.iterdir()))):
        raise FileExistsError(f"{out} is not an empty directory")
    cases = generate_cases()
    files: list[dict[str, Any]] = []
    for case in cases:
        root = child(out, "cases", case["id"])
        for file in case["files"]:
            data = file["content"].encode("utf-8")
            atomic_write(child(root, *PurePosixPath(file["path"]).parts), data)
            files.append(
                {
                    "path": f"cases/{case['id']}/{file['path']}",
                    "sha256": sha256_hex(file["content"]),
                    "bytes": len(data),
                }
            )
    for name, make in ((INDEX_FILE, _index), (EXPECTATIONS_FILE, _expectation)):
        data = "".join(canonical_json(make(case)) + "\n" for case in cases).encode()
        atomic_write(child(out, name), data)
        files.append(
            {
                "path": name,
                "sha256": sha256_hex(data.decode()),
                "bytes": len(data),
                "cases": len(cases),
            }
        )
    manifest = {
        "kind": "iac-export",
        "format": "tree",
        "schema_version": IAC_SCHEMA_VERSION,
        "iac_version": IAC_VERSION,
        "corpus_version": __version__,
        "license": DEFAULT_LICENSE,
        "counts": {
            "cases": len(cases),
            "files": sum(len(c["files"]) for c in cases),
            "by_status": _count(cases, "status"),
            "by_rule": _count(cases, "rule"),
        },
        "splits": _count(cases, "split"),
        "files": sorted(files, key=lambda f: f["path"]),
    }
    manifest["files_digest"] = files_digest(manifest["files"])
    atomic_write(
        child(out, MANIFEST_FILE), (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    )
    return manifest


def _count(cases: list[dict[str, Any]], key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for case in cases:
        counts[case[key]] = counts.get(case[key], 0) + 1
    return dict(sorted(counts.items()))


def export_issues(root: Path) -> list[Issue]:
    """Problems of an export: its files against the manifest, then its labels against its files."""
    try:
        manifest = json.loads((root / MANIFEST_FILE).read_text(encoding="utf-8"))
        listed = {f["path"]: f for f in manifest["files"]}
    except (OSError, ValueError, KeyError, TypeError) as error:
        return [Issue("manifest", f"not an infrastructure export: {error}")]
    issues = []
    for path, entry in sorted(listed.items()):
        target = root / path
        if not target.is_file():
            issues.append(Issue("manifest", f"{path} is missing"))
        elif sha256_hex(target.read_text(encoding="utf-8")) != entry["sha256"]:
            issues.append(Issue("manifest", f"{path} differs from the manifest"))
    for found in sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()):
        if found not in listed and found != MANIFEST_FILE:
            issues.append(Issue("manifest", f"{found} is not in the manifest"))
    if manifest.get("files_digest") != files_digest(manifest["files"]):
        issues.append(Issue("manifest", "files_digest does not match the files"))
    if issues:
        return issues
    return issues + _label_issues(root)


def _label_issues(root: Path) -> list[Issue]:
    """Rebuild each case from its files and check the label with the readers of the rules."""
    issues = []
    index = {r["id"]: r for r in _read(root / INDEX_FILE)}
    for record in _read(root / EXPECTATIONS_FILE):
        entry = index.get(record["id"])
        if entry is None:
            issues.append(Issue("manifest", f"{record['id']} has no index record"))
            continue
        files = [
            {
                "path": path,
                "content": (root / "cases" / record["id"] / path).read_text(encoding="utf-8"),
            }
            for path in entry["files"]
        ]
        for file in files:
            file["sha256"] = sha256_hex(file["content"])
        spot = next((loc for loc in record["locations"] if loc["role"] == "setting"), None)
        case = {
            "schema_version": IAC_SCHEMA_VERSION,
            "kind": "iac",
            "id": record["id"],
            "format": record["format"],
            "rule": record["rule"],
            "variant": "",
            "cwe": record["cwe"],
            "status": record["status"],
            "pair_id": record["pair_id"],
            "condition": "",
            "limits": "",
            "files": files,
            "location": {"file": spot["file"], "line": spot["start_line"]} if spot else None,
            "label_basis": record["label_basis"],
            "review_status": record["review_status"],
            "provenance": {},
            "license": DEFAULT_LICENSE,
            "split": record["split"],
            "content_hash": record["content_hash"],
        }
        issues += [Issue(i.code, f"{record['id']}: {i.message}") for i in case_issues(case)]
    return issues


def _read(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]
