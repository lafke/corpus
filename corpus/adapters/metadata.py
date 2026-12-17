"""Evaluation metadata: what describes a case, kept apart from the source that a tool analyzes.

    out/
      eval-metadata.jsonl        per case: the axes and labels that group and explain results
      manifest.json

It is a second export of the same corpus, not a part of the tree export: the tree export is read
by benchmark runners that accept a fixed set of files, and a tool must never be given this one.
Records join to the tree export by ``id`` and ``content_hash``; the manifest has the same
``config_hash``. No analysis, scoring or tool result is stored here.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

from corpus.exporters.base import prepare_output, require_complete
from corpus.exporters.jsonl import check_splits, selected_cases
from corpus.exporters.manifest import MANIFEST_FILE, build_manifest, write_manifest
from corpus.generators.scenario.catalog import CATALOG
from corpus.hashing import canonical_json
from corpus.pipelines.files import AtomicWriter, child
from corpus.pipelines.layout import Layout
from corpus.pipelines.stats import compute_stats, family_of

METADATA_FILE = "eval-metadata.jsonl"
KNOWN = (METADATA_FILE,)

#: The fields of a record. ``null`` where an axis does not apply to a case. The file is written
#: with sorted keys, like every other export.
FIELDS = (
    "id",
    "language",
    "framework",
    "cwe",
    "category",
    "input_channel",
    "data_flow",
    "control_flow",
    "project_structure",
    "hard_negative_category",
    "scenario_family",
    "transformation",
    "unknown_reason",
    "label",
    "label_basis",
    "label_detail",
    "weakness_premise",
    "label_limits",
    "review_status",
    "generation",
    "pair_id",
    "parent_id",
    "split",
    "split_group",
    "content_hash",
    "structure_hash",
)


def project_structure(case: dict[str, Any]) -> str:
    """The layout of a scenario case; ``single`` or ``multi-file`` for a classic one."""
    layout = case["features"].get("layout")
    if layout:
        return str(layout)
    return "single" if len(case["files"]) == 1 else "multi-file"


def metadata_record(case: dict[str, Any]) -> dict[str, Any]:
    features = case["features"]
    technique = features.get("technique")
    # The premise of a weakness is written for the scenario generator; a classic case has none.
    weakness = CATALOG.get(case["cwe"]) if "technique" in features else None
    record = {
        "id": case["id"],
        "language": case["language"],
        "framework": case["framework"],
        "cwe": case["cwe"],
        "category": case["category"],
        "input_channel": features.get("input_channel"),
        "data_flow": features.get("data_flow"),
        "control_flow": features.get("control_flow"),
        "project_structure": project_structure(case),
        "hard_negative_category": technique if technique not in (None, "mitigation") else None,
        "scenario_family": family_of(case),
        "transformation": [step["rule"] for step in case["transformations"]],
        "unknown_reason": features.get("unknown_reason"),
        "label": case["expected"]["status"],
        "label_basis": case["verification"]["label_basis"]["method"],
        "label_detail": case["verification"]["label_basis"].get("detail"),
        "weakness_premise": weakness.condition if weakness else None,
        "label_limits": weakness.limits if weakness else None,
        "review_status": case["review_status"],
        "generation": case["generation_method"],
        "pair_id": case["pair_id"],
        "parent_id": case["parent_id"],
        "split": case["split"],
        "split_group": case["split_group"],
        "content_hash": case["content_hash"],
        "structure_hash": case["structure_hash"],
    }
    return {field: record[field] for field in FIELDS}


def export_metadata(
    layout: Layout,
    out: Path,
    *,
    splits: tuple[str, ...] | None = None,
    include_holdout: bool = False,
    force: bool = False,
    source: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Write ``eval-metadata.jsonl`` and the manifest, which is returned."""
    check_splits(splits, include_holdout)
    require_complete(layout)
    prepare_output(out, known=KNOWN, force=force)
    writer = AtomicWriter(child(out, METADATA_FILE))
    try:

        def stream() -> Iterator[dict[str, Any]]:
            for case in selected_cases(layout, splits, include_holdout):
                writer.write((canonical_json(metadata_record(case)) + "\n").encode("utf-8"))
                yield case

        stats = compute_stats(stream())
        files = [
            {
                "path": METADATA_FILE,
                "sha256": writer.sha256,
                "bytes": writer.bytes,
                "cases": writer.lines,
            }
        ]
        manifest = build_manifest(
            layout,
            kind="export",
            format="metadata",
            stats=stats,
            files=files,
            holdout_included=include_holdout,
            source=source,
        )
        writer.commit()
        write_manifest(child(out, MANIFEST_FILE), manifest)
        return manifest
    except BaseException:
        writer.abort()
        raise
