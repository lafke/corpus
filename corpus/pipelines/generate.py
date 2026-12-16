"""Generating a corpus: units in shards, checkpoints, resume, parallel workers.

The cases of a shard are a pure function of the configuration and the shard index, so any number
of workers produces the same shards. Workers return candidates; one process admits them in order
(duplicates, verification), writes each shard atomically and then its checkpoint. A resume reuses
the shards that are complete and replays the rest, which gives the same result as an unbroken run.
"""

from __future__ import annotations

import functools
import json
import shutil
import time
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import Future, ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from corpus.generators.splits import holdout_key_id
from corpus.generators.unit import unit_cases
from corpus.pipelines.config import ConfigError, RunConfig, config_hash, versions
from corpus.pipelines.dedupe import Deduper
from corpus.pipelines.files import LockHeld, child, directory_lock
from corpus.pipelines.layout import (
    FORMAT_VERSION,
    RUN_FILE,
    STREAMS,
    TIMING_FILE,
    Layout,
    write_json,
)
from corpus.pipelines.progress import Progress
from corpus.validators.realization import structure_issues
from corpus.validators.record import case_issues

MIN_KEY_BYTES = 16


class OutputError(RuntimeError):
    """The output directory cannot be used as requested."""


def load_holdout_key(path: Path) -> bytes:
    key = path.read_bytes().strip()
    if len(key) < MIN_KEY_BYTES:
        raise ConfigError(f"the holdout key in {path} must be at least {MIN_KEY_BYTES} bytes")
    return key


# ----------------------------------------------------------------------------- one unit


@dataclass
class UnitOutcome:
    """The cases of one unit after verification, and why anything was left out."""

    split: str
    generated: int
    cases: list[dict[str, Any]] = field(default_factory=list)
    rejected: Counter[str] = field(default_factory=Counter)


@functools.lru_cache(maxsize=4)
def _context(config_json: str):
    config = RunConfig.from_dict(json.loads(config_json))
    return config, config.space(), config.settings(), config.policy()


def verify(case: dict[str, Any], license_id: str) -> list[str]:
    """Codes of the problems found in ``case`` on its own. Marks the states on success."""
    issues = case_issues(case, expected_license=license_id, require_verified=False)
    if not any(i.code == "schema" for i in issues):
        issues += structure_issues(case)
    codes = sorted({issue.code for issue in issues})
    if not codes:
        case["verification"]["syntax"] = "passed"
        case["verification"]["structure"] = "passed"
    return codes


def process_unit(config_json: str, key: bytes | None, k: int) -> UnitOutcome:
    config, space, settings, policy = _context(config_json)
    spec = space.spec_at(k, config.seed)
    split = policy.assign(spec, key)
    raw = unit_cases(spec, settings, split)
    outcome = UnitOutcome(split=split, generated=len(raw))
    for case in raw:
        codes = verify(case, config.license)
        if not codes:
            outcome.cases.append(case)
            continue
        for code in codes:
            outcome.rejected[f"verify:{code}"] += 1
        if case["generation_method"] == "template":
            outcome.rejected["unit-dropped"] += len(raw)
            outcome.cases = []
            return outcome
    return outcome


def process_shard(config_json: str, key: bytes | None, index: int) -> list[UnitOutcome]:
    config = RunConfig.from_dict(json.loads(config_json))
    first = index * config.shard_units
    last = min(first + config.shard_units, config.limit)
    return [process_unit(config_json, key, k) for k in range(first, last)]


# ----------------------------------------------------------------------------- a run


@dataclass
class RunResult:
    """What a run did. ``seconds`` is measured; every other number is a count."""

    config_hash: str
    units: int = 0
    units_accepted: int = 0
    cases_generated: int = 0
    cases_written: int = 0
    holdout_cases: int = 0
    shards: int = 0
    shards_reused: int = 0
    rejected: Counter[str] = field(default_factory=Counter)
    seconds: float = 0.0
    dry_run: bool = False

    def counts(self) -> dict[str, Any]:
        return {
            "units": self.units,
            "units_accepted": self.units_accepted,
            "cases_generated": self.cases_generated,
            "cases_written": self.cases_written,
            "holdout_cases": self.holdout_cases,
            "rejected": dict(sorted(self.rejected.items())),
        }


def _prepare_output(layout: Layout, digest: str, *, resume: bool, force: bool) -> bool:
    """Decide what to do with ``layout.root``. Returns whether an earlier run is continued."""
    root = layout.root
    if not any(p.name != ".lock" for p in root.iterdir()):
        return False
    if not layout.is_corpus():
        raise OutputError(f"{root} is not empty and is not a corpus directory; refusing to write")
    earlier = layout.run()
    if force:
        _clear(layout)
        return False
    if not resume:
        raise OutputError(f"{root} already holds a corpus; use --resume to continue or --force")
    if earlier.get("config_hash") != digest:
        raise OutputError(
            f"{root} was generated with another configuration; use --force to replace it"
        )
    return True


def _clear(layout: Layout) -> None:
    """Remove what a run writes, and nothing else."""
    root = layout.root
    for stream in STREAMS:
        folder = child(root, stream)
        if folder.is_dir():
            shutil.rmtree(folder)
    for name in (RUN_FILE, TIMING_FILE, "manifest.json"):
        child(root, name).unlink(missing_ok=True)


def _reusable(
    layout: Layout, config: RunConfig, result: RunResult, deduper: Deduper, start: int
) -> int:
    """Count the complete shards from ``start`` and restore their effect. Returns the next index."""
    index = start
    while index < config.shards:
        meta = layout.read_shard_meta("shards", index)
        if meta is None or "units_accepted" not in meta.extra:
            break
        for stream in STREAMS:
            if layout.read_shard_meta(stream, index) is None:
                continue
            for case in layout.iter_shard(stream, index):
                deduper.remember(case)
        result.units += meta.extra["units"]
        result.units_accepted += meta.extra["units_accepted"]
        result.cases_generated += meta.extra["cases_generated"]
        result.cases_written += meta.cases + meta.extra.get("holdout_cases", 0)
        result.holdout_cases += meta.extra.get("holdout_cases", 0)
        result.rejected.update(meta.extra["rejected"])
        result.shards_reused += 1
        index += 1
    return index


def _windowed(
    pool: ProcessPoolExecutor | None,
    config_json: str,
    key: bytes | None,
    indices: range,
    window: int,
) -> Iterator[tuple[int, list[UnitOutcome]]]:
    """Results in index order, with at most ``window`` shards in flight."""
    if pool is None:
        for index in indices:
            yield index, process_shard(config_json, key, index)
        return
    pending: dict[int, Future[list[UnitOutcome]]] = {}
    queue = iter(indices)
    for index in queue:
        pending[index] = pool.submit(process_shard, config_json, key, index)
        if len(pending) >= window:
            break
    while pending:
        index = min(pending)
        outcome = pending.pop(index).result()
        nxt = next(queue, None)
        if nxt is not None:
            pending[nxt] = pool.submit(process_shard, config_json, key, nxt)
        yield index, outcome


def generate(
    config: RunConfig,
    out: Path,
    *,
    workers: int = 1,
    resume: bool = False,
    force: bool = False,
    dry_run: bool = False,
    holdout_key: bytes | None = None,
    progress: Progress | None = None,
) -> RunResult:
    """Generate the corpus described by ``config`` into ``out``."""
    if workers < 1:
        raise ConfigError("workers must be at least 1")
    if config.holdout_ratio > 0 and holdout_key is None:
        raise ConfigError("holdout_ratio is set: pass a holdout key file")
    if config.holdout_ratio == 0 and holdout_key is not None:
        raise ConfigError("a holdout key was given but holdout_ratio is 0")
    key_id = holdout_key_id(holdout_key) if holdout_key else None
    digest = config_hash(config, key_id)
    layout = Layout(out)
    result = RunResult(config_hash=digest, dry_run=dry_run)
    if dry_run:
        return _run(config, layout, result, workers, holdout_key, key_id, progress, write=False)
    if out.exists() and not out.is_dir():
        raise OutputError(f"{out} exists and is not a directory")
    try:
        with directory_lock(out):
            continuing = _prepare_output(layout, digest, resume=resume, force=force)
            if not continuing:
                _write_run(layout, config, digest, key_id, "running", result)
            return _run(config, layout, result, workers, holdout_key, key_id, progress, write=True)
    except LockHeld as error:
        raise OutputError(str(error)) from error


def _write_run(
    layout: Layout,
    config: RunConfig,
    digest: str,
    key_id: str | None,
    status: str,
    result: RunResult,
) -> None:
    write_json(
        layout.run_file,
        {
            "format_version": FORMAT_VERSION,
            "status": status,
            "config": config.to_dict(),
            "config_hash": digest,
            "versions": versions(config.language, config.generator),
            "holdout_key_id": key_id,
            "shards": config.shards,
            "counts": result.counts(),
        },
    )


def _run(
    config: RunConfig,
    layout: Layout,
    result: RunResult,
    workers: int,
    key: bytes | None,
    key_id: str | None,
    progress: Progress | None,
    *,
    write: bool,
) -> RunResult:
    started = time.monotonic()
    deduper = Deduper()
    result.shards = config.shards
    first = _reusable(layout, config, result, deduper, 0) if write else 0
    if progress is not None:
        progress.update(result.units, result.cases_written, force=True)
    config_json = json.dumps(config.to_dict(), sort_keys=True)
    pool = ProcessPoolExecutor(max_workers=workers) if workers > 1 else None
    try:
        for index, units in _windowed(
            pool, config_json, key, range(first, config.shards), workers * 2
        ):
            _admit_shard(layout, index, units, deduper, result, write=write)
            if progress is not None:
                progress.update(result.units, result.cases_written)
    finally:
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
    result.seconds = time.monotonic() - started
    if progress is not None:
        progress.finish()
    if write:
        _write_run(layout, config, result.config_hash, key_id, "complete", result)
        write_json(
            child(layout.root, TIMING_FILE),
            {"seconds": round(result.seconds, 3), "workers": workers},
        )
    return result


def _admit_shard(
    layout: Layout,
    index: int,
    units: list[UnitOutcome],
    deduper: Deduper,
    result: RunResult,
    *,
    write: bool,
) -> None:
    public: list[dict[str, Any]] = []
    holdout: list[dict[str, Any]] = []
    rejected: Counter[str] = Counter()
    accepted = generated = 0
    for unit in units:
        generated += unit.generated
        rejected.update(unit.rejected)
        kept, reasons = deduper.admit(unit.cases) if unit.cases else ([], Counter())
        rejected.update(reasons)
        if kept:
            accepted += 1
            (holdout if unit.split == "holdout" else public).extend(kept)
    result.units += len(units)
    result.units_accepted += accepted
    result.cases_generated += generated
    result.cases_written += len(public) + len(holdout)
    result.holdout_cases += len(holdout)
    result.rejected.update(rejected)
    if not write:
        return
    extra = {
        "units": len(units),
        "units_accepted": accepted,
        "cases_generated": generated,
        "holdout_cases": len(holdout),
        "rejected": dict(sorted(rejected.items())),
    }
    if holdout:
        layout.write_shard("holdout", index, holdout, extra)
    layout.write_shard("shards", index, public, extra)
