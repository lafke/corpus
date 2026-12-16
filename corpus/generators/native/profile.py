"""Finite template families for single-file handlers."""

from collections.abc import Callable
from dataclasses import dataclass
from itertools import product
from typing import Any

from corpus.generators.assemble import Program
from corpus.generators.spec import Spec
from corpus.languages import LANGUAGES


@dataclass(frozen=True)
class Frame:
    header: str
    source: str
    function: str
    footer: str = "}"


@dataclass(frozen=True)
class Sink:
    api: str
    vulnerable: str
    safe: str
    mitigation: str
    imports: str = ""


@dataclass(frozen=True)
class Profile:
    language: str
    version: str
    frames: dict[str, Frame]
    sinks: dict[str, Sink]
    flows: dict[str, str]
    controls: dict[str, str]
    preludes: dict[str, str]
    transforms: dict[str, str]
    render: Callable[[Spec, Frame, Sink, str, str], tuple[str, str, str, str, str]]

    def frameworks(self, cwe: str) -> tuple[str, ...]:
        return tuple(f for f in self.frames if f != "none" or cwe not in ("CWE-79", "CWE-601"))

    def specs(self, cwe: str, frameworks: tuple[str, ...]) -> list[Spec]:
        sink = self.sinks[cwe]
        return [
            Spec(
                cwe,
                fw,
                "argv" if fw == "none" else "query",
                flow,
                control,
                prelude,
                sink.api,
                sink.mitigation,
                self.language,
            )
            for fw, flow, control, prelude in product(
                self.frameworks(cwe), self.flows, self.controls, self.preludes
            )
            if not frameworks or fw in frameworks
        ]

    def build(self, spec: Spec, role: str) -> Program:
        frame = self.frames[spec.framework]
        sink = self.sinks[spec.cwe]
        source = frame.source if role != "unknown" else ""
        statement = sink.safe if role == "safe" else sink.vulnerable
        header, assignment, operation, footer, callee = self.render(
            spec, frame, sink, source, statement
        )
        lines = [header, assignment]
        prefix = [self.preludes[spec.prelude], self.controls[spec.control], self.flows[spec.flow]]
        lines.extend(line for line in prefix if line)
        lines.extend([operation, footer])
        path = "handler" + LANGUAGES[self.language].extensions[0]
        locations = []
        for name, index in (("source", 1), ("sink", len(lines) - 2)):
            number = 1 + sum(part.count("\n") + 1 for part in lines[:index])
            locations.append(
                dict(id=name, role=name, file=path, start_line=number, end_line=number)
            )
        entry = dict(
            file=path,
            function=frame.function,
            kind="command-line" if spec.framework == "none" else "http-handler",
        )
        features = dict(
            input_channel="opaque" if role == "unknown" else spec.channel,
            data_flow=spec.flow,
            control_flow=spec.control,
            prelude=spec.prelude,
            variant=sink.api,
            sink_callee=callee,
            mitigation=sink.mitigation if role == "safe" else None,
        )
        return Program({path: "\n".join(lines) + "\n"}, locations, [entry], features)

    def transform(self, parent: Program, step: dict[str, Any]) -> Program:
        """Wrap the unique source expression in a pure, single-use value carrier."""
        expression = self.transforms[step["rule"]]
        if step != {"rule": step["rule"], "version": 1, "params": {}}:
            raise ValueError("invalid transformation")
        (path,) = parent.files
        lines = parent.files[path].splitlines()
        index = parent.locations[0]["start_line"] - 1
        line = lines[index]
        lhs, sep, rhs = line.partition(" = " if self.language != "go" else " := ")
        if not sep:
            raise ValueError("missing source assignment")
        suffix = ";" if rhs.endswith(";") else ""
        lines[index] = lhs + sep + expression.replace("@", rhs.removesuffix(";")) + suffix
        return Program(
            {path: "\n".join(lines) + "\n"}, parent.locations, parent.entrypoints, parent.features
        )
