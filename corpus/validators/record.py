"""Checks of one case record that need no other case.

Checks that compare cases (duplicates, pairs, splits) are in ``corpus.validators.corpus``.
"""

from __future__ import annotations

from typing import Any

from corpus.hashing import content_hash, sha256_hex, structure_hash
from corpus.languages import LANGUAGES, manifest_language
from corpus.schema.case import DEFAULT_LICENSE, case_id, schema_errors
from corpus.validators import Issue
from corpus.validators.hints import hint_issues
from corpus.validators.paths import path_issues
from corpus.validators.secrets import secret_issues
from corpus.validators.syntax import syntax_issues

LABEL_METHOD_BY_GENERATION = {
    "template": "construction",
    "transformation": "preserved-by-transformation",
}


def _file_issues(case: dict[str, Any]) -> list[Issue]:
    issues: list[Issue] = []
    language = LANGUAGES.get(case["language"])
    extensions = language.extensions if language else ()
    seen: set[str] = set()
    for file in case["files"]:
        known = manifest_language(file["path"]) is not None
        issues += path_issues(file["path"], () if known else extensions)
        folded = file["path"].lower()
        if folded in seen:
            issues.append(Issue("path-duplicate", f"{file['path']} repeats another path"))
        seen.add(folded)
        if sha256_hex(file["content"]) != file["sha256"]:
            issues.append(Issue("file-digest", f"{file['path']}: sha256 does not match"))
    return issues


def _hash_issues(case: dict[str, Any]) -> list[Issue]:
    issues = []
    digest = content_hash(case["files"])
    if digest != case["content_hash"]:
        issues.append(Issue("content-hash", "content_hash does not match the files"))
    if case["id"] != case_id(case["language"], case["cwe"], digest):
        issues.append(Issue("id", "id is not derived from the content"))
    try:
        entry_files = [e["file"] for e in case["entrypoints"]]
        scheme = case["features"].get("hash_scheme")
        if structure_hash(case["files"], entry_files, scheme) != case["structure_hash"]:
            issues.append(Issue("structure-hash", "structure_hash does not match the files"))
    except (SyntaxError, ValueError):
        pass  # reported by the syntax validator
    return issues


def _location_issues(case: dict[str, Any]) -> list[Issue]:
    issues: list[Issue] = []
    lines = {f["path"]: len(f["content"].splitlines()) for f in case["files"]}
    ids = set()
    for loc in case["locations"]:
        ids.add(loc["id"])
        if loc["file"] not in lines:
            issues.append(Issue("location", f"{loc['id']}: file {loc['file']} is not in the case"))
        elif not 1 <= loc["start_line"] <= loc["end_line"] <= lines[loc["file"]]:
            issues.append(Issue("location", f"{loc['id']}: lines are outside {loc['file']}"))
    if len(ids) != len(case["locations"]):
        issues.append(Issue("location", "location ids are not unique"))
    for wanted in case["expected"]["locations"]:
        if wanted not in ids:
            issues.append(Issue("expected-location", f"{wanted!r} is not a location of the case"))
    for entry in case["entrypoints"]:
        if entry["file"] not in lines:
            issues.append(Issue("entrypoint", f"file {entry['file']} is not in the case"))
    return issues


def _label_issues(case: dict[str, Any]) -> list[Issue]:
    issues: list[Issue] = []
    status = case["expected"]["status"]
    method = case["verification"]["label_basis"]["method"]
    wanted = (
        "undetermined"
        if status == "unknown"
        else LABEL_METHOD_BY_GENERATION[case["generation_method"]]
    )
    if method != wanted:
        issues.append(
            Issue("label-basis", f"a {status} {case['generation_method']} case needs {wanted}")
        )
    if (status == "unknown") != (case["pair_id"] is None):
        issues.append(
            Issue("pair", "vulnerable and safe cases need a pair_id; unknown ones must not")
        )
    derived = case["generation_method"] == "transformation"
    if derived != (case["parent_id"] is not None) or derived != bool(case["transformations"]):
        issues.append(
            Issue("lineage", "parent_id and transformations must be set exactly when derived")
        )
    if (case["features"]["mitigation"] is not None) != (status == "safe"):
        issues.append(
            Issue("label-feature", "features.mitigation must be set exactly for safe cases")
        )
    return issues


def _review_issues(case: dict[str, Any]) -> list[Issue]:
    recorded = case["verification"]["human_review"] is not None
    if (case["review_status"] != "unreviewed") != recorded:
        return [Issue("review", "review_status and verification.human_review disagree")]
    return []


def case_issues(
    case: dict[str, Any],
    *,
    expected_license: str = DEFAULT_LICENSE,
    require_verified: bool = True,
) -> list[Issue]:
    """Every problem found in one case. A schema violation stops the other checks."""
    errors = schema_errors(case)
    if errors:
        return [Issue("schema", error) for error in errors]
    issues = _file_issues(case) + _hash_issues(case) + _location_issues(case)
    issues += _label_issues(case) + _review_issues(case)
    if case["license"] != expected_license:
        issues.append(
            Issue("license", f"{case['license']} is not the configured {expected_license}")
        )
    issues += syntax_issues(case["language"], case["language_version"], case["files"])
    for file in case["files"]:
        issues += secret_issues(file["content"])
    issues += secret_issues(case["description"])
    issues += hint_issues(
        case["files"],
        case["description"],
        case["language"],
        declared_only=bool(case["features"].get("hash_scheme")),
    )
    if require_verified:
        verification = case["verification"]
        if verification["syntax"] != "passed" or verification["structure"] != "passed":
            issues.append(
                Issue("unverified", "syntax and structure checks must be recorded as passed")
            )
    return issues
