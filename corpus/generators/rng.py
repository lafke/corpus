"""Deterministic randomness that does not depend on the Python version.

The standard ``random`` module only promises stable output for ``random()``. Generated corpora must
be identical across Python versions and platforms, so this module derives everything from BLAKE2b.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from typing import TypeVar

T = TypeVar("T")


def _digest(*parts: bytes) -> bytes:
    h = hashlib.blake2b(digest_size=32)
    for part in parts:
        h.update(len(part).to_bytes(4, "big"))
        h.update(part)
    return h.digest()


class DetRandom:
    """A seeded stream of numbers. Equal seed and labels give equal streams."""

    def __init__(self, seed: int, *labels: str) -> None:
        self._seed = seed
        self._labels = labels
        self._key = _digest(str(seed).encode(), *(label.encode() for label in labels))
        self._counter = 0

    def _u64(self) -> int:
        block = _digest(self._key, self._counter.to_bytes(8, "big"))
        self._counter += 1
        return int.from_bytes(block[:8], "big")

    def randrange(self, n: int) -> int:
        """A uniform integer in ``range(n)``, by rejection sampling."""
        if n <= 0:
            raise ValueError("n must be positive")
        limit = (1 << 64) - ((1 << 64) % n)
        while True:
            value = self._u64()
            if value < limit:
                return value % n

    def choice(self, items: Sequence[T]) -> T:
        if not items:
            raise IndexError("cannot choose from an empty sequence")
        return items[self.randrange(len(items))]

    def shuffled(self, items: Sequence[T]) -> list[T]:
        result = list(items)
        for i in range(len(result) - 1, 0, -1):
            j = self.randrange(i + 1)
            result[i], result[j] = result[j], result[i]
        return result

    def sample(self, items: Sequence[T], k: int) -> list[T]:
        return self.shuffled(items)[:k]

    def fork(self, *labels: str) -> DetRandom:
        """An independent stream. It does not depend on how much this one has produced."""
        return DetRandom(self._seed, *self._labels, *labels)


def _round(key: bytes, round_number: int, value: int, mask: int) -> int:
    block = _digest(key, bytes([round_number]), value.to_bytes(16, "big"))
    return int.from_bytes(block[:8], "big") & mask


def permute(index: int, n: int, key: bytes) -> int:
    """The image of ``index`` under a keyed permutation of ``range(n)``.

    A Feistel network over the next even power of two with cycle walking. It needs O(1) memory,
    so the order of an enormous case space can be streamed without materializing it.
    """
    if not 0 <= index < n:
        raise IndexError(f"index {index} outside range({n})")
    if n == 1:
        return 0
    half = max(1, ((n - 1).bit_length() + 1) // 2)
    mask = (1 << half) - 1
    value = index
    while True:
        left, right = value >> half, value & mask
        for round_number in range(4):
            left, right = right, left ^ _round(key, round_number, right, mask)
        value = (left << half) | right
        if value < n:
            return value


def interleave_index(k: int, sizes: Sequence[int]) -> tuple[int, int]:
    """Position ``k`` of a round-robin walk over categories of the given sizes.

    Returns ``(category, rank)``. Each round takes one item from every category that still has
    some, so a small category is not drowned by a large one.
    """
    if k < 0:
        raise IndexError("negative index")
    alive = [c for c, size in enumerate(sizes) if size > 0]
    done = 0
    remaining = k
    while alive:
        rounds = min(sizes[c] for c in alive) - done
        block = rounds * len(alive)
        if remaining < block:
            return alive[remaining % len(alive)], done + remaining // len(alive)
        remaining -= block
        done += rounds
        alive = [c for c in alive if sizes[c] > done]
    raise IndexError(f"index {k} outside the case space")
