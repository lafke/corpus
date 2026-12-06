"""Chains of rules: deriving a case from a parent and replaying a recorded derivation."""

from __future__ import annotations

from typing import Any

from corpus.generators.assemble import Program
from corpus.generators.rng import DetRandom
from corpus.generators.transforms.base import NotApplicable
from corpus.generators.transforms.rules import ORDER, RULES

STRUCTURAL = tuple(name for name in ORDER if RULES[name].structural)
SURFACE = tuple(name for name in ORDER if not RULES[name].structural)


def record(rule: str, params: dict[str, Any]) -> dict[str, Any]:
    return {"rule": rule, "version": RULES[rule].version, "params": params}


def replay(parent: Program, transformations: list[dict[str, Any]]) -> Program:
    """Apply recorded transformations to ``parent``. Raises ``NotApplicable`` if one fails."""
    program = parent
    for step in transformations:
        rule = RULES.get(step["rule"])
        if rule is None:
            raise NotApplicable(f"unknown rule {step['rule']}")
        if rule.version != step["version"]:
            raise NotApplicable(f"{rule.name} is at version {rule.version}, not {step['version']}")
        try:
            program = rule.apply(program, step["params"])
        except (KeyError, TypeError, IndexError, ValueError, AttributeError) as error:
            raise NotApplicable(f"{rule.name}: malformed parameters ({error!r})") from error
    return program


def derive(
    parent: Program, rng: DetRandom, *, structural: int = 2
) -> tuple[Program, list[dict[str, Any]]] | None:
    """Derive a program with ``structural`` structural rules and possibly surface rules.

    Structural rules run first, then renames, then layout, because unparsing erases layout.
    Rules that do not apply are skipped. Returns ``None`` when no structural rule applied.
    """
    chosen = list(rng.shuffled(STRUCTURAL))
    surface = [name for name in SURFACE if rng.randrange(2) == 0]
    program, steps, done = parent, [], 0
    for name in chosen:
        if done == structural:
            break
        rule = RULES[name]
        params = rule.propose(program, rng.fork(name))
        if params is None:
            continue
        try:
            program = rule.apply(program, params)
        except NotApplicable:
            continue
        steps.append(record(name, params))
        done += 1
    if done == 0:
        return None
    for name in surface:
        rule = RULES[name]
        params = rule.propose(program, rng.fork(name))
        if params is None:
            continue
        try:
            program = rule.apply(program, params)
        except NotApplicable:
            continue
        steps.append(record(name, params))
    return program, steps
