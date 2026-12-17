"""A source tree per case, with expectations kept apart.

    out/
      cases/<id>/<file paths>     the code of each case, and nothing else
      index.jsonl                 per case: id, language, framework, entrypoints, files
      expectations.jsonl          per case: label, locations, pair and split
      manifest.json

A tool is given ``cases/`` and, if it needs them, entrypoints from ``index.jsonl``. The
expectations stay outside the tree it reads. This layout is a description of the corpus, not a
claim that any particular benchmark runner reads it.
"""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from corpus.exporters.base import ExportError, prepare_output, require_complete
from corpus.exporters.jsonl import check_splits, selected_cases
from corpus.exporters.manifest import MANIFEST_FILE, build_manifest, write_manifest
from corpus.hashing import canonical_json, sha256_hex
from corpus.pipelines.files import AtomicWriter, atomic_write, child
from corpus.pipelines.layout import Layout
from corpus.pipelines.stats import compute_stats
from corpus.validators.leakage import index_leaks, source_leaks
from corpus.validators.paths import safe_join

KNOWN = ("cases", "index.jsonl", "expectations.jsonl")


def index_record(case: dict[str, Any]) -> dict[str, Any]:
    """What a tool may be told about a case: no label, no weakness, no pair, no split."""
    return {
        "id": case["id"],
        "language": case["language"],
        "language_version": case["language_version"],
        "framework": case["framework"],
        "entrypoints": case["entrypoints"],
        "files": [f["path"] for f in case["files"]],
    }


def expectation_record(case: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": case["id"],
        "cwe": case["cwe"],
        "category": case["category"],
        "status": case["expected"]["status"],
        "expected_locations": case["expected"]["locations"],
        "locations": case["locations"],
        "label_basis": case["verification"]["label_basis"]["method"],
        "pair_id": case["pair_id"],
        "parent_id": case["parent_id"],
        "split": case["split"],
        "review_status": case["review_status"],
    }


def export_tree(
    layout: Layout,
    out: Path,
    *,
    splits: tuple[str, ...] | None = None,
    include_holdout: bool = False,
    force: bool = False,
    source: dict[str, Any] | None = None,
) -> dict[str, Any]:
    check_splits(splits, include_holdout)
    require_complete(layout)
    prepare_output(out, known=KNOWN, force=force)
    index = AtomicWriter(child(out, "index.jsonl"))
    expectations = AtomicWriter(child(out, "expectations.jsonl"))
    files: list[dict[str, Any]] = []
    try:

        def stream() -> Iterator[dict[str, Any]]:
            for case in selected_cases(layout, splits, include_holdout):
                leaks = [*source_leaks(case), *index_leaks(index_record(case))]
                if leaks:
                    raise ExportError(f"case {case['id']}: the label leaks: {leaks[0].message}")
                root = child(out, "cases", case["id"])
                for file in case["files"]:
                    try:
                        target = safe_join(root, file["path"])
                    except ValueError as error:
                        raise ExportError(f"case {case['id']}: {error}") from error
                    data = file["content"].encode("utf-8")
                    atomic_write(target, data)
                    files.append(
                        {
                            "path": f"cases/{case['id']}/{file['path']}",
                            "sha256": sha256_hex(data),
                            "bytes": len(data),
                        }
                    )
                index.write((canonical_json(index_record(case)) + "\n").encode("utf-8"))
                expectations.write(
                    (canonical_json(expectation_record(case)) + "\n").encode("utf-8")
                )
                yield case

        stats = compute_stats(stream())
        for name, writer in (("index.jsonl", index), ("expectations.jsonl", expectations)):
            files.append(
                {
                    "path": name,
                    "sha256": writer.sha256,
                    "bytes": writer.bytes,
                    "cases": writer.lines,
                }
            )
        manifest = build_manifest(
            layout,
            kind="export",
            format="tree",
            stats=stats,
            files=files,
            holdout_included=include_holdout,
            source=source,
        )
        index.commit()
        expectations.commit()
        write_manifest(child(out, MANIFEST_FILE), manifest)
        return manifest
    except BaseException:
        index.abort()
        expectations.abort()
        shutil.rmtree(child(out, "cases"), ignore_errors=True)
        raise
