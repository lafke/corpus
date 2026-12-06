"""Progress on stderr, with an estimate computed from the measured rate."""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from typing import TextIO


def format_seconds(seconds: float) -> str:
    seconds = max(0, round(seconds))
    minutes, seconds = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h{minutes:02d}m"
    return f"{minutes}m{seconds:02d}s" if minutes else f"{seconds}s"


class Progress:
    """Reports ``done`` of ``total`` units. The estimate is the elapsed time divided by the
    fraction done: it is shown only after something has been measured."""

    def __init__(
        self,
        total: int,
        *,
        stream: TextIO | None = None,
        interval: float = 2.0,
        clock: Callable[[], float] = time.monotonic,
        enabled: bool = True,
    ) -> None:
        self.total = total
        self.stream = stream if stream is not None else sys.stderr
        self.interval = interval
        self.clock = clock
        self.enabled = enabled
        self.start = clock()
        self.last = self.start - interval
        self.done = 0
        self.cases = 0

    def elapsed(self) -> float:
        return self.clock() - self.start

    def eta(self) -> float | None:
        if self.done == 0 or self.done >= self.total:
            return None
        return self.elapsed() / self.done * (self.total - self.done)

    def line(self) -> str:
        percent = 100 * self.done / self.total if self.total else 100
        text = (
            f"units {self.done}/{self.total} ({percent:.0f}%) cases {self.cases} "
            f"elapsed {format_seconds(self.elapsed())}"
        )
        eta = self.eta()
        return text if eta is None else f"{text} eta {format_seconds(eta)}"

    def update(self, done: int, cases: int, *, force: bool = False) -> None:
        self.done, self.cases = done, cases
        now = self.clock()
        if not self.enabled or (not force and now - self.last < self.interval):
            return
        self.last = now
        print(self.line(), file=self.stream, flush=True)

    def finish(self) -> None:
        self.update(self.done, self.cases, force=True)
