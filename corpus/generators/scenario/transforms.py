"""Label-preserving edits of a scenario program, replayable from the parent.

``carrier-slot``: the statement that binds the input wraps it in a one-element collection and
reads it back. Precondition: the input is bound by an assignment. Preserves the value.

``unrelated-local``: a variable that nothing reads is declared after the input is bound.
Preserves every other value and the control flow.
"""

from __future__ import annotations

import copy
from typing import Any

from corpus.generators.assemble import Program
from corpus.generators.scenario import DIALECTS
from corpus.generators.scenario.model import Dialect, fill

RULES = {
    "carrier-slot": "wraps the input in a one-element collection and reads it back",
    "unrelated-local": "declares a variable that nothing reads",
}


def _carrier(d: Dialect, lines: list[str], index: int) -> bool:
    for operator in (" := ", " = "):
        head, found, tail = lines[index].partition(operator)
        if found and "(" not in head:
            end = ";" if tail.endswith(";") else ""
            lines[index] = head + found + fill(d.carrier, e=tail.removesuffix(";")) + end
            return True
    return False


def apply(parent: Program, step: dict[str, Any], language: str) -> Program:
    """The child of ``parent``. Raises ``ValueError`` when the rule does not apply."""
    rule = step.get("rule")
    if step != {"rule": rule, "version": 1, "params": {}} or rule not in RULES:
        raise ValueError("invalid transformation")
    d = DIALECTS[language]
    features = copy.deepcopy(parent.features)
    if not features["anchor"]:
        raise ValueError("the input is not bound by a statement")
    path, number = features["anchor"]
    lines = parent.files[path].split("\n")
    locations = copy.deepcopy(parent.locations)
    if rule == "carrier-slot":
        # A parameter has no statement that could wrap it.
        if features["source_bound"] is False or not _carrier(d, lines, number - 1):
            raise ValueError("the input is not bound by an assignment")
    else:
        following = next(text for text in lines[number:] if text.strip())
        pad = following[: len(following) - len(following.lstrip())]
        name = d.var("side_note")
        added = [pad + fill(d.decl, n=name, e=d.q("ready"))]
        if d.discard:
            added.append(pad + fill(d.discard, n=name))
        lines[number:number] = added
        shift = len(added)
        for location in locations:
            if location["file"] == path and location["start_line"] > number:
                location["start_line"] += shift
                location["end_line"] += shift
        for entry in [*features["witness"], features["barrier"]]:
            if entry and entry[0] == path and entry[1] > number:
                entry[1] += shift
    files = {**parent.files, path: "\n".join(lines)}
    return Program(files, locations, copy.deepcopy(parent.entrypoints), features)
