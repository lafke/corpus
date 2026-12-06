"""The directory a run writes, and how to read it back.

root/
  run.json                     configuration, versions, counts, status
  timing.json                  measured times; the only file that differs between equal runs
  shards/shard-00000.jsonl     accepted cases of the public splits
  shards/shard-00000.json      checkpoint: counts and sha256 of the shard; written last
  holdout/...                  the same for holdout cases, if any
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from corpus.hashing import canonical_json, sha256_hex
from corpus.pipelines.files import atomic_write, child
from corpus.validators.paths import tree_issues

RUN_FILE = "run.json"
TIMING_FILE = "timing.json"
STREAMS = ("shards", "holdout")
FORMAT_VERSION = 1


class NotACorpus(ValueError):
    """The directory has no ``run.json``."""


def shard_name(index: int) -> str:
    return f"shard-{index:05d}"


def write_json(path: Path, value: Any) -> None:
    atomic_write(path, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8"))


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def encode_cases(cases: list[dict[str, Any]]) -> bytes:
    return "".join(canonical_json(case) + "\n" for case in cases).encode("utf-8")


@dataclass
class Shard:
    stream: str
    index: int
    cases: int
    sha256: str
    bytes: int
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Layout:
    """A corpus directory: reading is read-only and never creates anything."""

    root: Path

    @property
    def run_file(self) -> Path:
        return self.root / RUN_FILE

    def is_corpus(self) -> bool:
        return self.run_file.is_file()

    def run(self) -> dict[str, Any]:
        if not self.is_corpus():
            raise NotACorpus(f"{self.root} has no {RUN_FILE}; it is not a corpus directory")
        return read_json(self.run_file)

    def data_path(self, stream: str, index: int) -> Path:
        return child(self.root, stream, shard_name(index) + ".jsonl")

    def meta_path(self, stream: str, index: int) -> Path:
        return child(self.root, stream, shard_name(index) + ".json")

    def write_shard(
        self,
        stream: str,
        index: int,
        cases: list[dict[str, Any]],
        extra: dict[str, Any] | None = None,
    ) -> Shard:
        """Write a shard and then its checkpoint. A shard without a checkpoint is incomplete."""
        data = encode_cases(cases)
        atomic_write(self.data_path(stream, index), data)
        shard = Shard(stream, index, len(cases), sha256_hex(data), len(data), extra or {})
        write_json(
            self.meta_path(stream, index),
            {
                "index": index,
                "cases": shard.cases,
                "sha256": shard.sha256,
                "bytes": shard.bytes,
                **shard.extra,
            },
        )
        return shard

    def read_shard_meta(self, stream: str, index: int) -> Shard | None:
        """The checkpoint of a shard if the shard is complete and intact, else ``None``."""
        meta, data = self.meta_path(stream, index), self.data_path(stream, index)
        if not meta.is_file() or not data.is_file():
            return None
        try:
            info = read_json(meta)
            content = data.read_bytes()
        except (OSError, ValueError):
            return None
        if sha256_hex(content) != info.get("sha256") or len(content) != info.get("bytes"):
            return None
        extra = {k: v for k, v in info.items() if k not in ("index", "cases", "sha256", "bytes")}
        return Shard(stream, index, info["cases"], info["sha256"], info["bytes"], extra)

    def iter_shard(self, stream: str, index: int) -> Iterator[dict[str, Any]]:
        with self.data_path(stream, index).open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    yield json.loads(line)

    def iter_cases(self, *, holdout: bool = False) -> Iterator[dict[str, Any]]:
        """Every case in shard order, one at a time. Holdout cases only when asked."""
        run = self.run()
        for stream in STREAMS if holdout else STREAMS[:1]:
            for index in range(run["shards"]):
                if self.data_path(stream, index).is_file():
                    yield from self.iter_shard(stream, index)

    def problems(self) -> list[str]:
        """What makes the directory an incomplete or damaged corpus. Empty when it is whole."""
        found: list[str] = []
        try:
            run = self.run()
        except NotACorpus as error:
            return [str(error)]
        except (OSError, ValueError):
            return [f"{RUN_FILE} cannot be read"]
        found += [f"{issue.code}: {issue.message}" for issue in tree_issues(self.root)]
        if run.get("status") != "complete":
            found.append(f"the run is {run.get('status', 'unknown')}, not complete")
        for stream in STREAMS:
            folder = self.root / stream
            if not folder.is_dir():
                continue
            found += [f"leftover temporary file {p.name}" for p in sorted(folder.glob("*.tmp"))]
        for index in range(run.get("shards", 0)):
            if self.read_shard_meta("shards", index) is None:
                found.append(f"public shard {shard_name(index)} is missing or damaged")
            holdout_data = self.data_path("holdout", index)
            if holdout_data.exists() and self.read_shard_meta("holdout", index) is None:
                found.append(f"holdout shard {shard_name(index)} is damaged")
        return found

    def shard_files(self, *, holdout: bool = False) -> list[Shard]:
        run = self.run()
        shards: list[Shard] = []
        for stream in STREAMS if holdout else STREAMS[:1]:
            for index in range(run["shards"]):
                shard = self.read_shard_meta(stream, index)
                if shard is not None:
                    shards.append(shard)
        return shards
