"""Assemble source files line by line, remembering where tagged lines end up.

Locations (the source and the sink of a case) are recorded while the code is written, so they are
exact by construction and never come from an analysis tool.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

INDENT = "    "


@dataclass
class Line:
    level: int
    text: str
    tag: str | None = None


class Body:
    """Indented lines. Tags mark lines whose final position must be recorded."""

    def __init__(self) -> None:
        self.lines: list[Line] = []
        self.level = 0

    def add(self, text: str = "", tag: str | None = None) -> None:
        self.lines.append(Line(self.level, text, tag))

    @contextmanager
    def block(self, header: str, tag: str | None = None) -> Iterator[None]:
        self.add(header, tag)
        self.level += 1
        start = len(self.lines)
        try:
            yield
        finally:
            if len(self.lines) == start:
                self.add("pass")
            self.level -= 1


@dataclass
class Block:
    lines: list[Line]
    blank_after: int = 2


def function_block(
    decorators: list[str], signature: str, body: Body, tag_def: str | None = None
) -> Block:
    lines = [Line(0, d) for d in decorators]
    lines.append(Line(0, signature, tag_def))
    lines += [Line(line.level + 1, line.text, line.tag) for line in body.lines]
    return Block(lines)


@dataclass
class FileBuilder:
    path: str
    imports: set[str] = field(default_factory=set)
    from_imports: dict[str, set[str]] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)
    tail: list[Line] = field(default_factory=list)
    constants: set[str] = field(default_factory=set)

    def imp(self, module: str) -> None:
        self.imports.add(module)

    def imp_from(self, module: str, name: str) -> None:
        self.from_imports.setdefault(module, set()).add(name)

    def add_block(self, lines: list[Line] | Block, blank_after: int = 2) -> None:
        self.blocks.append(lines if isinstance(lines, Block) else Block(lines, blank_after))

    def render(self) -> tuple[str, dict[str, tuple[int, int]]]:
        """The file text and the (first, last) line number of every tag."""
        out: list[str] = []
        tags: dict[str, tuple[int, int]] = {}

        def emit(line: Line) -> None:
            out.append(f"{INDENT * line.level}{line.text}" if line.text else "")
            if line.tag:
                first = tags.get(line.tag, (len(out), len(out)))[0]
                tags[line.tag] = (first, len(out))

        for module in sorted(self.imports):
            out.append(f"import {module}")
        for module in sorted(self.from_imports):
            out.append(f"from {module} import {', '.join(sorted(self.from_imports[module]))}")
        if out:
            out += ["", ""]
        for index, block in enumerate(self.blocks):
            for line in block.lines:
                emit(line)
            if index < len(self.blocks) - 1:
                out += [""] * block.blank_after
        if self.tail:
            out += ["", ""]
            for line in self.tail:
                emit(line)
        return "\n".join(out) + "\n", tags


def literal(text: str) -> str:
    """A double-quoted Python string literal for plain ASCII text."""
    return json.dumps(text)


def _braces(text: str) -> str:
    return text.replace("{", "{{").replace("}", "}}")


def _percents(text: str) -> str:
    return text.replace("%", "%%")


def compose(style: str, prefix: str, value: str, suffix: str = "") -> str:
    """An expression joining ``prefix``, the Python expression ``value`` and ``suffix``."""
    if style == "fstring":
        head = json.dumps(_braces(prefix))[1:-1]
        tail = json.dumps(_braces(suffix))[1:-1]
        return f'f"{head}{{{value}}}{tail}"'
    if style == "concat":
        parts = [literal(prefix)] if prefix else []
        parts.append(value)
        if suffix:
            parts.append(literal(suffix))
        return " + ".join(parts)
    if style == "percent":
        return literal(_percents(prefix) + "%s" + _percents(suffix)) + " % " + value
    if style == "format":
        return literal(_braces(prefix) + "{}" + _braces(suffix)) + ".format(" + value + ")"
    raise ValueError(f"unknown composition style {style!r}")
