"""Time and peak traced memory of the duplicate index. Run it on both sides of a change.

    uv run python -m tests.benchmarks.bench_dedupe

The cases are synthetic: only their two hashes and generation method are read.
"""

from __future__ import annotations

import hashlib
import time
import tracemalloc

from corpus.pipelines.dedupe import Deduper

CASES_PER_UNIT = 6
SIZES = (1000, 4000, 16000)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def units(count: int) -> list[list[dict[str, str]]]:
    return [
        [
            {
                "content_hash": digest(f"c{unit}-{case}"),
                "structure_hash": digest(f"s{unit}-{case}"),
                "generation_method": "template",
            }
            for case in range(CASES_PER_UNIT)
        ]
        for unit in range(count)
    ]


def admit_all(data: list[list[dict[str, str]]]) -> float:
    index = Deduper()
    started = time.perf_counter()
    for unit in data:
        index.admit(unit)
    return time.perf_counter() - started


def main() -> None:
    print("units  seconds  peak MiB")
    for count in SIZES:
        data = units(count)
        seconds = admit_all(data)
        tracemalloc.start()
        admit_all(data)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        print(f"{count:>5}  {seconds:7.3f}  {peak / 2**20:8.1f}")


if __name__ == "__main__":
    main()
