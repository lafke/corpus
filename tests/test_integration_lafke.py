"""Runs the real public lafke CLI and engine on a few generated cases.

These tests use the installed tools, not mocks, and are skipped when the CLI or the engine is not
available. They check that the pipeline can hand cases to a real tool and that what the tool
reports is stored apart from the expectations. They do not judge the tool: scoring is the job of
lafke/benchmarks.
"""

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from corpus.cli import main
from corpus.pipelines.layout import Layout

pytestmark = pytest.mark.integration

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "corpus.go"


def engine_available() -> bool:
    binary = shutil.which("lafke")
    if binary is None:
        return False
    done = subprocess.run(  # noqa: S603
        [binary, "engine", "status"], capture_output=True, text=True, timeout=60
    )
    return done.returncode == 0 and "lafke-engine" in done.stdout


requires_tool = pytest.mark.skipif(
    not engine_available(), reason="the lafke CLI or its analysis engine is not installed"
)


@pytest.fixture(scope="module")
def observer(tmp_path_factory):
    binary = tmp_path_factory.mktemp("tools") / "observer"
    subprocess.run(["go", "build", "-o", str(binary), str(SCRIPT)], check=True)  # noqa: S603, S607
    return str(binary)


@pytest.fixture(scope="module")
def exported(tmp_path_factory):
    root = tmp_path_factory.mktemp("integration")
    assert main(["generate", "--out", str(root / "c"), "--limit", "6", "--seed", "0", "-q"]) == 0
    assert main(["export", str(root / "c"), "--out", str(root / "t"), "--format", "tree"]) == 0
    return root


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@requires_tool
def test_the_real_tool_runs_on_exported_cases_and_observations_stay_apart(exported, observer):
    observations = exported / "observations.jsonl"
    done = subprocess.run(  # noqa: S603
        [
            observer,
            "observe",
            str(exported / "t"),
            "--out",
            str(observations),
            "--limit",
            "8",
        ],
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert done.returncode == 0, done.stderr
    records = [json.loads(line) for line in observations.read_text().splitlines()]
    assert len(records) == 8
    for record in records:
        assert record["tool"] == "lafke sast" and record["tool_version"].startswith("v")
        assert record["error"] is None and record["exit"] in (0, 1)
        assert not {"expected", "status", "label"} & set(record)
    # at least one case produced a finding, so the run exercised the engine and not an empty path
    assert any(record["findings"] for record in records)


@requires_tool
def test_running_the_tool_changes_neither_expectations_nor_cases(exported, observer):
    tracked = [exported / "t" / "expectations.jsonl", exported / "t" / "index.jsonl"]
    before = [digest(p) for p in tracked]
    cases_before = {p: digest(p) for p in (exported / "t" / "cases").rglob("*") if p.is_file()}
    observations = exported / "again.jsonl"
    subprocess.run(  # noqa: S603
        [
            observer,
            "observe",
            str(exported / "t"),
            "--out",
            str(observations),
            "--limit",
            "3",
        ],
        check=True,
        capture_output=True,
        timeout=600,
    )
    assert [digest(p) for p in tracked] == before
    assert {p: digest(p) for p in cases_before} == cases_before
    assert Layout(exported / "c").problems() == []
    assert main(["validate", str(exported / "c")]) == 0


@requires_tool
def test_observations_must_be_written_outside_the_export(exported, observer):
    done = subprocess.run(  # noqa: S603
        [
            observer,
            "observe",
            str(exported / "t"),
            "--out",
            str(exported / "t" / "obs.jsonl"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 2 and "outside" in done.stderr
    assert not (exported / "t" / "obs.jsonl").exists()
