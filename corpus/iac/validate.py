"""Static checks of infrastructure cases and of a written suite."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Any

from corpus.hashing import sha256_hex
from corpus.iac.generate import CASES_FILE, MANIFEST_FILE
from corpus.iac.readers import PARSERS, READERS, judge
from corpus.validators import Issue
from corpus.validators.secrets import secret_issues

FIELDS = frozenset(
    [
        "schema_version",
        "kind",
        "id",
        "format",
        "rule",
        "variant",
        "cwe",
        "status",
        "pair_id",
        "condition",
        "limits",
        "files",
        "location",
        "label_basis",
        "review_status",
        "provenance",
        "license",
        "split",
        "content_hash",
    ]
)


def case_issues(case: dict[str, Any]) -> list[Issue]:
    """Every problem of one case."""
    if missing := FIELDS - set(case):
        return [Issue("schema", f"missing fields: {', '.join(sorted(missing))}")]
    if case["rule"] not in READERS or case["format"] not in PARSERS or not case["files"]:
        return [Issue("schema", "unknown rule or format, or no file")]
    issues = []
    for file in case["files"]:
        path = PurePosixPath(file["path"])
        if path.is_absolute() or ".." in path.parts:
            issues.append(Issue("path", f"{file['path']!r} leaves the case"))
        if sha256_hex(file["content"]) != file["sha256"]:
            issues.append(Issue("file-digest", f"digest of {file['path']} does not match"))
    for file in case["files"]:
        issues += secret_issues(file["content"])
    try:
        found = judge(case["rule"], case["format"], case["files"])
    except SyntaxError as error:
        return [*issues, Issue("syntax", f"the file does not parse: {error}")]
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        return [*issues, Issue("structure", f"the file lacks an expected part: {error!r}")]
    if found != case["status"]:
        issues.append(Issue("label-realization", f"the files read as {found}"))
    location = case["location"]
    if (case["status"] == "vulnerable") != (location is not None):
        issues.append(Issue("location", "only a vulnerable case has a location"))
    elif location:
        lines = {f["path"]: f["content"].split("\n") for f in case["files"]}
        if not 1 <= location["line"] <= len(lines.get(location["file"], ())):
            issues.append(Issue("location", "the location is outside the file"))
    if (case["status"] == "unknown") != (case["pair_id"] is None):
        issues.append(Issue("pair", "exactly the labelled cases belong to a pair"))
    return issues


def read_cases(root: Path) -> list[dict[str, Any]]:
    text = (root / CASES_FILE).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.split("\n") if line]


def suite_issues(root: Path) -> list[Issue]:
    """Problems of a suite directory: its manifest, then each case and the set of them."""
    try:
        manifest = json.loads((root / MANIFEST_FILE).read_text(encoding="utf-8"))
        data = (root / CASES_FILE).read_text(encoding="utf-8")
        cases = read_cases(root)
        listed = manifest["files"][0]
    except (OSError, ValueError, KeyError, IndexError) as error:
        return [Issue("manifest", f"not an infrastructure suite: {error}")]
    issues = []
    if listed["sha256"] != sha256_hex(data) or manifest["cases"] != len(cases):
        issues.append(Issue("manifest", f"{CASES_FILE} differs from the manifest"))
    for case in cases:
        issues += [Issue(i.code, f"{case.get('id', '?')}: {i.message}") for i in case_issues(case)]
    if len({c.get("id") for c in cases}) != len(cases):
        issues.append(Issue("duplicate-id", "two cases have one id"))
    return issues
