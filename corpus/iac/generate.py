"""Turns the catalog into records and writes them as a suite."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from corpus import __version__
from corpus.hashing import canonical_json, sha256_hex
from corpus.iac import IAC_SCHEMA_VERSION, IAC_VERSION
from corpus.iac.catalog import RULES, Rule
from corpus.pipelines.files import atomic_write, child
from corpus.schema.case import DEFAULT_LICENSE

CASES_FILE = "cases.jsonl"
MANIFEST_FILE = "manifest.json"
#: A rule is one family: all of its members share a split.
_SPLIT_CYCLE = ("development", "development", "development", "regression", "evaluation")


class SuiteExists(Exception):
    """The output directory already holds something."""


def _splits() -> dict[str, str]:
    """Rules in the order of a hash of their names, dealt round the split cycle."""
    ordered = sorted(RULES, key=lambda r: sha256_hex("iac-split\0" + r.name))
    return {r.name: _SPLIT_CYCLE[i % len(_SPLIT_CYCLE)] for i, r in enumerate(ordered)}


def _record(
    rule: Rule,
    variant: str,
    status: str,
    files: Mapping[str, str],
    pair: str | None,
    evidence: str | None,
    split: str,
) -> dict[str, Any]:
    listed = [
        {"path": path, "content": content, "sha256": sha256_hex(content)}
        for path, content in sorted(files.items())
    ]
    location = None
    if evidence:
        path, content = listed[0]["path"], listed[0]["content"]
        line = next(i for i, text in enumerate(content.split("\n"), 1) if evidence in text)
        location = {"file": path, "line": line}
    content_hash = sha256_hex(canonical_json([rule.name, [f["sha256"] for f in listed]]))
    return {
        "schema_version": IAC_SCHEMA_VERSION,
        "kind": "iac",
        "id": "iac-" + sha256_hex(f"{rule.name}\0{variant}\0{status}")[:16],
        "format": rule.format,
        "rule": rule.name,
        "variant": variant,
        "cwe": rule.cwe,
        "status": status,
        "pair_id": pair,
        "condition": rule.condition,
        "limits": rule.limits,
        "files": listed,
        "location": location,
        "label_basis": "undetermined" if status == "unknown" else "construction",
        "review_status": "unreviewed",
        "provenance": {"generator": "corpus.iac", "version": IAC_VERSION},
        "license": DEFAULT_LICENSE,
        "split": split,
        "content_hash": content_hash,
    }


def generate_cases() -> list[dict[str, Any]]:
    splits, cases = _splits(), []
    for rule in RULES:
        split = splits[rule.name]
        for pair in rule.pairs:
            pair_id = "iacp-" + sha256_hex(f"{rule.name}\0{pair.vulnerable}")[:16]
            cases.append(
                _record(
                    rule, pair.vulnerable, "vulnerable", pair.bad, pair_id, pair.evidence, split
                )
            )
            cases.append(_record(rule, pair.safe, "safe", pair.good, pair_id, None, split))
        for variant, files in rule.unknown.items():
            cases.append(_record(rule, variant, "unknown", files, None, None, split))
    return sorted(cases, key=lambda c: c["id"])


def write_suite(out: Path) -> dict[str, Any]:
    """Write every case into ``out``, which must be new or empty."""
    if out.is_symlink() or (out.exists() and (not out.is_dir() or any(out.iterdir()))):
        raise SuiteExists(f"{out} is not an empty directory")
    cases = generate_cases()
    data = "".join(canonical_json(case) + "\n" for case in cases).encode()
    manifest = {
        "kind": "iac",
        "schema_version": IAC_SCHEMA_VERSION,
        "iac_version": IAC_VERSION,
        "corpus_version": __version__,
        "license": DEFAULT_LICENSE,
        "cases": len(cases),
        "files": [{"path": CASES_FILE, "sha256": sha256_hex(data.decode()), "bytes": len(data)}],
    }
    atomic_write(child(out, CASES_FILE), data)
    atomic_write(
        child(out, MANIFEST_FILE), (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    )
    return manifest
