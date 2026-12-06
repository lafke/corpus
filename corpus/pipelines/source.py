"""Opening the cases of a corpus directory, an export or a single JSONL file."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from corpus.hashing import sha256_hex
from corpus.pipelines.layout import Layout


class UnsupportedSource(ValueError):
    """The path holds no cases that can be validated or counted."""


@dataclass
class Source:
    """A readable set of cases, with the reasons it is incomplete, if it is."""

    open_cases: Callable[[], Iterator[dict[str, Any]]]
    problems: list[str] = field(default_factory=list)
    kind: str = "corpus"


def _lines(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def open_source(path: Path, *, include_holdout: bool = False) -> Source:
    """A corpus directory, a JSONL export directory or one ``.jsonl`` file."""
    if path.is_file():
        if path.suffix != ".jsonl":
            raise UnsupportedSource(f"{path} is not a .jsonl file")
        return Source(lambda: _lines(path), kind="jsonl-file")
    if not path.is_dir():
        raise UnsupportedSource(f"{path} does not exist")
    layout = Layout(path)
    if layout.is_corpus():
        return Source(
            lambda: layout.iter_cases(holdout=include_holdout), layout.problems(), "corpus"
        )
    marker = path / "manifest.json"
    try:
        manifest = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = None
    if not isinstance(manifest, dict) or manifest.get("kind") != "export":
        raise UnsupportedSource(f"{path} is neither a corpus nor an export directory")
    if manifest.get("format") != "jsonl":
        raise UnsupportedSource("only a jsonl export can be read back; use the corpus directory")
    problems = []
    names = []
    for entry in manifest["files"]:
        file = path / entry["path"]
        if not file.is_file() or sha256_hex(file.read_bytes()) != entry["sha256"]:
            problems.append(f"{entry['path']} is missing or does not match the manifest")
        else:
            names.append(file)

    def cases() -> Iterator[dict[str, Any]]:
        for file in names:
            yield from _lines(file)

    return Source(cases, problems, "export")
