"""The template API: what a weakness category must provide.

A category lists variants. A variant knows how to write the vulnerable form of one sink and the
mitigated forms that make a contrast pair. Every emitter writes text only.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field

from corpus.generators.builder import Body, FileBuilder
from corpus.generators.frameworks import Framework
from corpus.generators.names import Names

CONSTANT_SOURCE = "constant-source"


@dataclass(frozen=True)
class Sink:
    """The sink an emitter wrote: the callee and the arguments that must not be tainted.

    ``args`` holds positions, keyword names, or ``"receiver"`` for the object a method is called
    on. It is empty when the call is a neutral API that cannot be abused through its arguments.
    """

    callee: str
    args: tuple[int | str, ...] = ()


@dataclass
class Ctx:
    """Where an emitter writes. ``val`` names the variable that carries the input."""

    body: Body
    file: FileBuilder
    fw: Framework
    names: Names
    val: str
    in_helper: bool = False

    def add(self, text: str = "", tag: str | None = None) -> None:
        self.body.add(text, tag)

    def block(self, header: str, tag: str | None = None) -> AbstractContextManager[None]:
        return self.body.block(header, tag)

    def imp(self, module: str) -> None:
        self.file.imp(module)

    def imp_from(self, module: str, name: str) -> None:
        self.file.imp_from(module, name)

    def const(self, name: str, source: str) -> None:
        """A module level constant, written once."""
        from corpus.generators.builder import Line

        if name not in self.file.constants:
            self.file.constants.add(name)
            self.file.add_block([Line(0, f"{name} = {source}")], blank_after=1)

    def exit(self, message: str) -> None:
        """Leave the current function early, the way the surrounding code does."""
        if self.in_helper:
            self.add("return None")
        else:
            self.fw.exit(self.body, message)


Emitter = Callable[[Ctx], Sink]


@dataclass(frozen=True)
class Mitigation:
    emit: Emitter
    #: Constructs the structure check looks for, e.g. ``call:html.escape`` or ``table-lookup``.
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class Variant:
    id: str
    vulnerable: Emitter
    mitigations: dict[str, Mitigation] = field(default_factory=dict)
    #: Python source of the constant used when the input does not reach the sink.
    constant: str | None = None


@dataclass(frozen=True)
class Category:
    cwe: str
    name: str
    frameworks: tuple[str, ...]
    #: A neutral noun phrase for the sink, used in descriptions.
    subject: str
    variants: tuple[Variant, ...]
    #: Python source of the constant used when the input does not reach the sink.
    constant: str
    #: Writes the final statement of the handler when that statement is the sink.
    final: Callable[[Ctx, str], Sink] | None = None

    def combos(self) -> list[tuple[Variant, str]]:
        """Every (variant, safe kind) a contrast pair can use."""
        out: list[tuple[Variant, str]] = []
        for variant in self.variants:
            out += [(variant, kind) for kind in variant.mitigations]
            out.append((variant, CONSTANT_SOURCE))
        return out
