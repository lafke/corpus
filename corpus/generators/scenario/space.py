"""Which combinations of axes are valid, and the finite space they span.

A family is one language, weakness, framework and technique. Within a family every channel,
flow and layout pair, and control flow combine, so a position is decoded in constant time.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from corpus.generators.scenario import DIALECTS, sink_for, weaknesses_of
from corpus.generators.scenario.build import LAYOUTS
from corpus.generators.scenario.flows import COMPONENT_FLOW, CONTROLS, SINK_FUNCTION, flows_of
from corpus.generators.scenario.techniques import HARD_NEGATIVES, techniques_of
from corpus.generators.spec import Spec

#: Flows that carry the value through more than one function.
INTERPROCEDURAL = (
    "return-value",
    "multi-call",
    "recursion",
    "dependency-injection",
    "class-field",
    "closure",
    "callback",
    SINK_FUNCTION,
)


@dataclass(frozen=True)
class Choice:
    """The requested part of each axis. Empty means all of it."""

    frameworks: tuple[str, ...] = ()
    channels: tuple[str, ...] = ()
    flows: tuple[str, ...] = ()
    controls: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    layouts: tuple[str, ...] = ()


@dataclass(frozen=True)
class Family:
    language: str
    cwe: str
    framework: str
    technique: str
    api: str
    channels: tuple[str, ...]
    routes: tuple[tuple[str, str], ...]  # (flow, layout)
    controls: tuple[str, ...]

    @property
    def size(self) -> int:
        return len(self.channels) * len(self.routes) * len(self.controls)

    def decode(self, rank: int) -> Spec:
        rank, control = divmod(rank, len(self.controls))
        channel, route = divmod(rank, len(self.routes))
        flow, layout = self.routes[route]
        return Spec(
            cwe=self.cwe,
            framework=self.framework,
            channel=self.channels[channel],
            flow=flow,
            control=self.controls[control],
            prelude="none",
            variant=self.api,
            safe_kind=self.technique,
            language=self.language,
            layout=layout,
            generator="scenario",
        )


def _pick(available: Sequence[str], wanted: Sequence[str]) -> tuple[str, ...]:
    return tuple(a for a in available if not wanted or a in wanted)


def all_channels() -> set[str]:
    return {c for d in DIALECTS.values() for fw in d.frameworks.values() for c in fw.channels}


def known(language: str) -> dict[str, tuple[str, ...]]:
    """Every value of every axis of ``language``."""
    d = DIALECTS[language]
    channels = {c for fw in d.frameworks.values() for c in fw.channels}
    return {
        "frameworks": tuple(d.frameworks),
        "channels": tuple(sorted(channels)),
        "flows": (*flows_of(d), SINK_FUNCTION, *((COMPONENT_FLOW,) if d.component_call else ())),
        "controls": CONTROLS,
        "techniques": ("mitigation", *HARD_NEGATIVES),
        "layouts": LAYOUTS,
    }


def families(language: str, cwe: str, choice: Choice) -> list[Family]:
    d = DIALECTS[language]
    found = []
    for name in _pick(tuple(d.frameworks), choice.frameworks):
        framework = d.frameworks[name]
        sink = sink_for(d, framework, cwe)
        if sink is None:
            continue
        layouts = ["single"]
        if d.projects and not sink.responds:
            layouts.append("service")
            if sink.taint:
                layouts.append("layered")
                layouts.append("pipeline")
                if d.reexport:
                    layouts.append("reexport")
        routes = [(flow, layout) for flow in flows_of(d) for layout in layouts]
        if not sink.responds:
            routes.append((SINK_FUNCTION, "single"))
        elif d.component_call:
            routes.append((COMPONENT_FLOW, "single"))
        routes = [
            (flow, layout)
            for flow, layout in routes
            if (not choice.flows or flow in choice.flows)
            and (not choice.layouts or layout in choice.layouts)
        ]
        channels = _pick(tuple(framework.channels), choice.channels)
        controls = _pick(CONTROLS, choice.controls)
        for technique in _pick(techniques_of(sink), choice.techniques):
            if channels and routes and controls:
                found.append(
                    Family(
                        language,
                        cwe,
                        name,
                        technique,
                        sink.api,
                        channels,
                        tuple(routes),
                        controls,
                    )
                )
    return found


def cwes_of(language: str) -> tuple[str, ...]:
    return weaknesses_of(DIALECTS[language])
