"""Pins the inputs of the duplicate index benchmark, so that its results stay comparable.

The measurement itself is run by hand; this only runs it on two units.
"""

import hashlib
import tracemalloc

import pytest

from tests.benchmarks import bench_dedupe


def test_the_inputs_are_the_ones_earlier_results_were_measured_on() -> None:
    assert bench_dedupe.SIZES == (1000, 4000, 16000)
    assert bench_dedupe.CASES_PER_UNIT == 6
    data = bench_dedupe.units(2)
    assert data == bench_dedupe.units(2)
    assert [len(unit) for unit in data] == [6, 6]
    assert data[1][2] == {
        "content_hash": hashlib.sha256(b"c1-2").hexdigest(),
        "structure_hash": hashlib.sha256(b"s1-2").hexdigest(),
        "generation_method": "template",
    }


def test_it_reports_time_and_traced_peak_per_size(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(bench_dedupe, "SIZES", (2,))
    bench_dedupe.main()
    header, row = capsys.readouterr().out.splitlines()
    assert header.split() == ["units", "seconds", "peak", "MiB"]
    units, seconds, peak = row.split()
    assert units == "2"
    assert float(seconds) >= 0 and float(peak) >= 0
    assert not tracemalloc.is_tracing()
