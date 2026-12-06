"""What every export needs: a complete source corpus and a safe output directory."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from corpus.exporters.manifest import MANIFEST_FILE
from corpus.pipelines.files import child
from corpus.pipelines.layout import Layout


class ExportError(RuntimeError):
    """The export cannot be made as requested."""


def require_complete(layout: Layout) -> None:
    problems = layout.problems()
    if problems:
        raise ExportError(f"{layout.root} is not a complete corpus: {problems[0]}")


def prepare_output(out: Path, *, known: tuple[str, ...], force: bool) -> None:
    """Make ``out`` ready for an export. Never touches a directory that is not a past export."""
    if out.exists() and not out.is_dir():
        raise ExportError(f"{out} exists and is not a directory")
    if not out.exists() or not any(out.iterdir()):
        out.mkdir(parents=True, exist_ok=True)
        return
    marker = out / MANIFEST_FILE
    try:
        is_export = json.loads(marker.read_text(encoding="utf-8")).get("kind") == "export"
    except (OSError, ValueError, AttributeError):
        is_export = False
    if not is_export:
        raise ExportError(f"{out} is not empty and does not hold an export; refusing to write")
    if not force:
        raise ExportError(f"{out} already holds an export; use --force to replace it")
    for name in (*known, MANIFEST_FILE):
        target = child(out, name)
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink(missing_ok=True)
