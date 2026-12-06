"""The space of contrast pairs, enumerated without materializing it.

A pair is a point in a product of axes: weakness, framework, input channel, data flow, control flow,
prelude, and a (variant, safe kind) combination. Position ``k`` of a seeded walk is computed in O(1)
time and memory, so a corpus of any size can be streamed, and the same position always gives the
same specification no matter how many workers compute it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from corpus.generators.frameworks import FRAMEWORKS
from corpus.generators.rng import interleave_index, permute
from corpus.generators.spec import CONTROLS, FLOWS, PRELUDES, Spec
from corpus.generators.templates import CATEGORIES
from corpus.generators.templates.base import Category


class InvalidCombination(ValueError):
    """The request names something that does not exist or cannot be combined."""


@dataclass(frozen=True)
class _Family:
    framework: str
    channels: tuple[str, ...]
    size: int


class _CategorySpace:
    def __init__(self, category: Category, frameworks: Sequence[str]) -> None:
        self.category = category
        self.combos = category.combos()
        self.families: list[_Family] = []
        for framework in FRAMEWORKS:
            if framework not in category.frameworks or framework not in frameworks:
                continue
            channels = tuple(FRAMEWORKS[framework].channels)
            size = len(channels) * len(FLOWS) * len(CONTROLS) * len(PRELUDES) * len(self.combos)
            self.families.append(_Family(framework, channels, size))
        self.size = sum(f.size for f in self.families)

    def decode(self, rank: int) -> Spec:
        for family in self.families:
            if rank < family.size:
                break
            rank -= family.size
        else:
            raise IndexError(rank)
        rank, combo = divmod(rank, len(self.combos))
        rank, prelude = divmod(rank, len(PRELUDES))
        rank, control = divmod(rank, len(CONTROLS))
        rank, flow = divmod(rank, len(FLOWS))
        channel = family.channels[rank]
        variant, safe_kind = self.combos[combo]
        return Spec(
            cwe=self.category.cwe,
            framework=family.framework,
            channel=channel,
            flow=FLOWS[flow],
            control=CONTROLS[control],
            prelude=PRELUDES[prelude],
            variant=variant.id,
            safe_kind=safe_kind,
        )


class CaseSpace:
    """The pairs that can be generated for the chosen weaknesses and frameworks."""

    def __init__(
        self, cwes: Sequence[str] | None = None, frameworks: Sequence[str] | None = None
    ) -> None:
        for cwe in cwes or ():
            if cwe not in CATEGORIES:
                raise InvalidCombination(f"unknown weakness {cwe}; known: {', '.join(CATEGORIES)}")
        for framework in frameworks or ():
            if framework not in FRAMEWORKS:
                raise InvalidCombination(
                    f"unknown framework {framework!r}; known: {', '.join(FRAMEWORKS)}"
                )
        chosen_frameworks = list(frameworks or FRAMEWORKS)
        self._spaces: list[_CategorySpace] = []
        for cwe, category in CATEGORIES.items():
            if cwes and cwe not in cwes:
                continue
            space = _CategorySpace(category, chosen_frameworks)
            if space.size == 0:
                raise InvalidCombination(
                    f"{cwe} cannot be combined with framework {', '.join(chosen_frameworks)}: "
                    f"it supports {', '.join(category.frameworks)}"
                )
            self._spaces.append(space)
        if not self._spaces:
            raise InvalidCombination("nothing to generate")
        self.cwes = [s.category.cwe for s in self._spaces]
        self._sizes = [s.size for s in self._spaces]
        self.size = sum(self._sizes)

    def sizes(self) -> dict[str, int]:
        return dict(zip(self.cwes, self._sizes, strict=True))

    def spec_at(self, k: int, seed: int) -> Spec:
        """Position ``k`` of the walk for ``seed``. Categories alternate while all have pairs."""
        if not 0 <= k < self.size:
            raise IndexError(f"position {k} outside the case space of {self.size} pairs")
        index, rank = interleave_index(k, self._sizes)
        space = self._spaces[index]
        key = f"{seed}|{space.category.cwe}".encode()
        return space.decode(permute(rank, space.size, key))
