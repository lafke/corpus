"""The manifest of a corpus or of an export: versions, configuration, hashes and counts."""

from __future__ import annotations

import json
import subprocess
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from corpus import __version__
from corpus.generators.templates import TEMPLATE_VERSION
from corpus.pipelines.files import atomic_write
from corpus.pipelines.layout import Layout
from corpus.schema.case import SCHEMA_VERSION

MANIFEST_VERSION = 1
MANIFEST_FILE = "manifest.json"
NOTES = [
    "Expectations are labels fixed by construction or by a label-preserving transformation. "
    "They are not analysis results.",
    "human_reviewed counts cases a person reviewed; no case is marked reviewed by code.",
    "A published corpus is not a held-out evaluation: scores on it are not independent results.",
]


@cache
def _validator() -> Draft202012Validator:
    text = resources.files("corpus.schema").joinpath("manifest.schema.json").read_text("utf-8")
    schema = json.loads(text)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def manifest_errors(manifest: Any) -> list[str]:
    errors = []
    for error in _validator().iter_errors(manifest):
        errors.append("/" + "/".join(str(p) for p in error.absolute_path) + f": {error.message}")
    return sorted(errors)


def source_revision(repo: Path | None = None) -> dict[str, Any]:
    """The git revision of this source tree, or nulls when it is not a git checkout."""
    directory = repo or Path(__file__).resolve().parent
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607
            cwd=directory,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],  # noqa: S607
            cwd=directory,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return {"git": None, "dirty": None}
    if len(head) != 40:
        return {"git": None, "dirty": None}
    return {"git": head, "dirty": bool(status.strip())}


def build_manifest(
    layout: Layout,
    *,
    kind: str,
    format: str,
    stats: dict[str, Any],
    files: list[dict[str, Any]],
    holdout_included: bool = False,
    source: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The manifest of ``files``, which hold the cases that ``stats`` describes."""
    run = layout.run()
    return {
        "manifest_version": MANIFEST_VERSION,
        "kind": kind,
        "format": format,
        "corpus_version": __version__,
        "schema_version": SCHEMA_VERSION,
        "generator_version": run["versions"]["corpus"],
        "template_version": TEMPLATE_VERSION,
        "source_revision": source if source is not None else source_revision(),
        "config": run["config"],
        "config_hash": run["config_hash"],
        "seed": run["config"]["seed"],
        "holdout": {"key_id": run.get("holdout_key_id"), "included": holdout_included},
        "splits": stats["split"],
        "counts": {
            "cases": stats["cases"],
            "files": stats["files"],
            "by_status": stats["status"],
            "by_label_basis": stats["label_basis"],
            "by_syntax": stats["syntax"],
            "by_structure": stats["structure"],
            "by_review_status": stats["review_status"],
            "human_reviewed": stats["human_reviewed"],
        },
        "licenses": stats["license"],
        "files": sorted(files, key=lambda f: f["path"]),
        "notes": NOTES,
    }


def write_manifest(path: Path, manifest: dict[str, Any]) -> None:
    errors = manifest_errors(manifest)
    if errors:
        raise ValueError(f"the manifest is invalid: {errors[0]}")
    atomic_write(path, (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
