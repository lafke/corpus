"""JSONL export: one file per split, cases as complete records, in generation order."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

from corpus.exporters.base import ExportError, prepare_output, require_complete
from corpus.exporters.manifest import MANIFEST_FILE, build_manifest, write_manifest
from corpus.hashing import canonical_json
from corpus.pipelines.files import AtomicWriter, child
from corpus.pipelines.layout import Layout
from corpus.pipelines.stats import compute_stats
from corpus.schema.case import SPLITS

KNOWN = tuple(f"cases-{split}.jsonl" for split in SPLITS)


def selected_cases(
    layout: Layout, splits: tuple[str, ...] | None, include_holdout: bool
) -> Iterator[dict[str, Any]]:
    for case in layout.iter_cases(holdout=include_holdout):
        if splits is None or case["split"] in splits:
            yield case


def check_splits(splits: tuple[str, ...] | None, include_holdout: bool) -> None:
    for split in splits or ():
        if split not in SPLITS:
            raise ExportError(f"unknown split {split!r}; known: {', '.join(SPLITS)}")
    if "holdout" in (splits or ()) and not include_holdout:
        raise ExportError("holdout cases are exported only with --include-holdout")


def export_jsonl(
    layout: Layout,
    out: Path,
    *,
    splits: tuple[str, ...] | None = None,
    include_holdout: bool = False,
    force: bool = False,
    source: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Write ``cases-<split>.jsonl`` for each split present, and the manifest, which is returned."""
    check_splits(splits, include_holdout)
    require_complete(layout)
    prepare_output(out, known=KNOWN, force=force)
    writers: dict[str, AtomicWriter] = {}
    try:

        def stream() -> Iterator[dict[str, Any]]:
            for case in selected_cases(layout, splits, include_holdout):
                split = case["split"]
                if split not in writers:
                    writers[split] = AtomicWriter(child(out, f"cases-{split}.jsonl"))
                writers[split].write((canonical_json(case) + "\n").encode("utf-8"))
                yield case

        stats = compute_stats(stream())
        files = [
            {
                "path": f"cases-{split}.jsonl",
                "sha256": writer.sha256,
                "bytes": writer.bytes,
                "cases": writer.lines,
            }
            for split, writer in sorted(writers.items())
        ]
        manifest = build_manifest(
            layout,
            kind="export",
            format="jsonl",
            stats=stats,
            files=files,
            holdout_included=include_holdout,
            source=source,
        )
        for writer in writers.values():
            writer.commit()
        write_manifest(child(out, MANIFEST_FILE), manifest)
        return manifest
    except BaseException:
        for writer in writers.values():
            writer.abort()
        raise
