"""Rejecting duplicates across the whole run, in a stable order, with a small index."""

from __future__ import annotations

from collections import Counter
from typing import Any

from corpus.hashing import scoped_hash


def _short(digest: str) -> bytes:
    return bytes.fromhex(digest)[:16]


class Deduper:
    """The first case in generation order keeps its place; a later one with the same files or the
    same normalized structure is a duplicate.

    A duplicate base case drops its whole unit so that no pair is left with one member, and a
    duplicate derived case is dropped alone. The index holds 16 bytes per hash, not the cases.
    """

    def __init__(self) -> None:
        self.content: set[bytes] = set()
        self.structure: set[bytes] = set()

    def __len__(self) -> int:
        return len(self.content)

    def remember(self, case: dict[str, Any]) -> None:
        self.content.add(_short(scoped_hash(case, "content_hash")))
        self.structure.add(_short(scoped_hash(case, "structure_hash")))

    def _reason(
        self, case: dict[str, Any], content: set[bytes], structure: set[bytes]
    ) -> str | None:
        """Why ``case`` repeats the index or the cases kept from the same unit."""
        files = _short(scoped_hash(case, "content_hash"))
        shape = _short(scoped_hash(case, "structure_hash"))
        if files in self.content or files in content:
            return "duplicate-content"
        if shape in self.structure or shape in structure:
            return "duplicate-structure"
        return None

    def admit(self, cases: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], Counter[str]]:
        """Split a unit into the cases to keep and the reasons for the others."""
        rejected: Counter[str] = Counter()
        content: set[bytes] = set()
        structure: set[bytes] = set()
        kept: list[dict[str, Any]] = []
        for case in cases:
            reason = self._reason(case, content, structure)
            if reason is None:
                content.add(_short(scoped_hash(case, "content_hash")))
                structure.add(_short(scoped_hash(case, "structure_hash")))
                kept.append(case)
            elif case["generation_method"] == "template":
                dropped = Counter({reason: 1})
                dropped["unit-dropped"] = len(cases)
                return [], dropped
            else:
                rejected[reason] += 1
        for case in kept:
            self.remember(case)
        return kept, rejected
