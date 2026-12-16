"""The space of contrast pairs, enumerated without materializing it.

A pair is a point in a product of axes: weakness, framework, input channel, data flow, control flow,
prelude, and a (variant, safe kind) combination. Position ``k`` of a seeded walk is computed in O(1)
time and memory, so a corpus of any size can be streamed, and the same position always gives the
same specification no matter how many workers compute it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace

from corpus.generators.frameworks import FRAMEWORKS
from corpus.generators.native import PROFILES
from corpus.generators.rng import interleave_index, permute
from corpus.generators.scenario import DIALECTS
from corpus.generators.scenario import space as scenario_space
from corpus.generators.spec import CONTROLS, FLOWS, PRELUDES, Spec
from corpus.generators.templates import CATEGORIES
from corpus.generators.templates.base import Category


class InvalidCombination(ValueError):
    """The request names something that does not exist or cannot be combined."""


class NothingToGenerate(InvalidCombination):
    """Every name is known, but no case has the requested combination."""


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


class _HandlerSpace:
    def __init__(self, language: str, category: Category, frameworks: Sequence[str]):
        self.category = category
        self.specs = PROFILES[language].specs(category.cwe, tuple(frameworks))
        self.size = len(self.specs)

    def decode(self, rank: int) -> Spec:
        return self.specs[rank]


class _ScenarioSpace:
    """The families of one weakness in the scenario generator."""

    def __init__(self, cwe: str, families: list[scenario_space.Family]) -> None:
        self.cwe = cwe
        self.families = families
        self.size = sum(f.size for f in families)

    def decode(self, rank: int) -> Spec:
        for family in self.families:
            if rank < family.size:
                return family.decode(rank)
            rank -= family.size
        raise IndexError(rank)


def _scenario_spaces(
    language: str, cwes: Sequence[str] | None, choice: scenario_space.Choice
) -> list[_ScenarioSpace]:
    if language not in DIALECTS:
        raise InvalidCombination(f"unknown language {language}")
    supported = scenario_space.cwes_of(language)
    for cwe in cwes or ():
        if cwe not in supported:
            raise InvalidCombination(f"unknown weakness {cwe}; known: {', '.join(supported)}")
    values = scenario_space.known(language)
    for axis, available in values.items():
        wanted = getattr(choice, axis)
        # Channels are one vocabulary across languages, so a suite may name several of them
        # and a language takes those that it has.
        shared = ()
        if axis == "channels" and set(wanted) & set(available):
            shared = scenario_space.all_channels()
        for value in wanted:
            if value not in available and value not in shared:
                raise InvalidCombination(
                    f"unknown {axis[:-1]} {value!r}; known: {', '.join(available)}"
                )
    spaces = []
    for cwe in supported:
        if cwes and cwe not in cwes:
            continue
        families = scenario_space.families(language, cwe, choice)
        if families:
            spaces.append(_ScenarioSpace(cwe, families))
        elif cwes:
            raise InvalidCombination(f"{cwe} cannot be combined with the requested axes")
    return spaces


class CaseSpace:
    """The pairs that can be generated for the chosen weaknesses and frameworks."""

    def __init__(
        self,
        cwes: Sequence[str] | None = None,
        frameworks: Sequence[str] | None = None,
        language: str = "python",
        choice: scenario_space.Choice | None = None,
    ) -> None:
        if choice is not None:
            if frameworks:
                choice = replace(choice, frameworks=tuple(frameworks))
            self._spaces = _scenario_spaces(language, cwes, choice)
            self._finish([s.cwe for s in self._spaces])
            return
        profile = PROFILES.get(language)
        if not profile and language != "python":
            raise InvalidCombination(f"unknown language {language}")
        supported = profile.sinks if profile else CATEGORIES
        available = profile.frames if profile else FRAMEWORKS
        for cwe in cwes or ():
            if cwe not in supported:
                raise InvalidCombination(f"unknown weakness {cwe}; known: {', '.join(supported)}")
        for framework in frameworks or ():
            if framework not in available:
                raise InvalidCombination(
                    f"unknown framework {framework!r}; known: {', '.join(available)}"
                )
        chosen_frameworks = list(frameworks or available)
        self._spaces: list[_CategorySpace | _HandlerSpace] = []
        for cwe, category in CATEGORIES.items():
            if cwe not in supported or (cwes and cwe not in cwes):
                continue
            space = (
                _HandlerSpace(language, category, chosen_frameworks)
                if profile
                else _CategorySpace(category, chosen_frameworks)
            )
            if profile and not space.size and not cwes:
                continue
            if space.size == 0:
                choices = profile.frameworks(cwe) if profile else category.frameworks
                raise InvalidCombination(
                    f"{cwe} cannot be combined with framework {', '.join(chosen_frameworks)}: "
                    f"it supports {', '.join(choices)}"
                )
            self._spaces.append(space)
        self._finish([s.category.cwe for s in self._spaces])

    def _finish(self, cwes: list[str]) -> None:
        if not cwes:
            raise NothingToGenerate("nothing to generate")
        self.cwes = cwes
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
        key = f"{seed}|{self.cwes[index]}".encode()
        return space.decode(permute(rank, space.size, key))
