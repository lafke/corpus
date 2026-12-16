"""The test case record, schema version 1.

A case is a plain JSON object. ``case.schema.json`` describes its fields and types; the rules that
span fields live in ``corpus.validators``. Expectations and analysis results are separate: a case
holds only the expectation.
"""

from __future__ import annotations

import copy
import json
from functools import cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator

from corpus.hashing import content_hash, sha256_hex, structure_hash

SCHEMA_VERSION = 1

#: The license of the generator and of the synthetic cases it writes; see LICENSE.
DEFAULT_LICENSE = "Apache-2.0"

EXPECTED_STATUSES = ("vulnerable", "safe", "unknown")
SPLITS = ("development", "regression", "evaluation", "holdout")
GENERATION_METHODS = ("template", "transformation")
REVIEW_STATUSES = ("unreviewed", "human-reviewed", "human-rejected")
LABEL_METHODS = ("construction", "preserved-by-transformation", "undetermined")
CHECK_STATES = ("passed", "failed", "not_run")
LOCATION_ROLES = ("source", "sink")


@cache
def _validator() -> Draft202012Validator:
    text = resources.files("corpus.schema").joinpath("case.schema.json").read_text("utf-8")
    schema = json.loads(text)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def schema_errors(case: Any) -> list[str]:
    """Violations of the JSON Schema, each as ``/path: message``, in a stable order."""
    errors = []
    for error in _validator().iter_errors(case):
        pointer = "/" + "/".join(str(p) for p in error.absolute_path)
        errors.append(f"{pointer}: {error.message}")
    return sorted(errors)


def case_id(language: str, cwe: str, digest: str) -> str:
    """A stable opaque id. It reveals neither the label nor the weakness."""
    return "c-" + sha256_hex(f"{language}\0{cwe}\0{digest}")[:20]


def finalize_case(draft: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of ``draft`` with file digests, hashes and the id filled in."""
    case = copy.deepcopy(draft)
    case["files"] = sorted(case["files"], key=lambda f: f["path"])
    for file in case["files"]:
        file["sha256"] = sha256_hex(file["content"])
    case["content_hash"] = content_hash(case["files"])
    entry_files = [e["file"] for e in case.get("entrypoints", [])]
    scheme = case.get("features", {}).get("hash_scheme")
    case["structure_hash"] = structure_hash(case["files"], entry_files, scheme)
    case["id"] = case_id(case["language"], case["cwe"], case["content_hash"])
    return case
