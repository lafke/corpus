"""One unit of scenario generation: a contrast pair, an unknown case and derived cases."""

from __future__ import annotations

from typing import Any

from corpus import __version__
from corpus.generators.assemble import Program
from corpus.generators.rng import DetRandom
from corpus.generators.scenario import DIALECTS, SCENARIO_VERSION, sink_for
from corpus.generators.scenario.build import build
from corpus.generators.scenario.catalog import CATALOG
from corpus.generators.scenario.transforms import RULES, apply
from corpus.generators.scenario.unknowns import REASONS, reasons_of
from corpus.generators.spec import Spec
from corpus.schema.case import SCHEMA_VERSION

DETAILS = {
    "vulnerable": "built from a scenario that writes the weakness",
    "safe": "built from the same scenario with the weakness removed or never reached",
}


def _detail(role: str, program: Program) -> str:
    if role == "unknown":
        return REASONS[program.features["unknown_reason"]]
    return DETAILS[role]


def draft(spec: Spec, role: str, program: Program, settings, split: str, group: str):
    weakness = CATALOG[spec.cwe]
    return {
        "schema_version": SCHEMA_VERSION,
        "language": spec.language,
        "language_version": DIALECTS[spec.language].version,
        "framework": spec.framework,
        "cwe": spec.cwe,
        "category": weakness.category,
        "expected": {"status": role, "locations": ["sink"]},
        "description": f"A {spec.language} handler passes a value to {weakness.subject}.",
        "files": [{"path": p, "content": t} for p, t in program.files.items()],
        "entrypoints": program.entrypoints,
        "locations": program.locations,
        "generation_method": "template",
        "generator_version": __version__,
        "seed": settings.seed,
        "parent_id": None,
        "pair_id": None if role == "unknown" else spec.pair_id,
        "split_group": group,
        "transformations": [],
        "provenance": {
            "origin": "synthetic-template",
            "generator": "lafke-corpus",
            "template": f"scenario/{weakness.category}/v{SCENARIO_VERSION}",
            "unit": spec.unit_id,
            "sources": [],
        },
        "license": settings.license,
        "verification": {
            "label_basis": {
                "method": "undetermined" if role == "unknown" else "construction",
                "detail": _detail(role, program),
            },
            "syntax": "not_run",
            "structure": "not_run",
            "human_review": None,
        },
        "review_status": "unreviewed",
        "split": split,
        "features": program.features,
    }


def emits_unknown(spec: Spec, settings) -> bool:
    """An unknown case replaces the channel, so only one channel of a family emits it."""
    framework = DIALECTS[spec.language].frameworks[spec.framework]
    if spec.channel != next(iter(framework.channels)):
        return False
    return DetRandom(settings.seed, spec.key, "unknown").randrange(settings.unknown_every) == 0


def unknown_reason(spec: Spec, settings) -> str:
    """The reason of the unit's unknown case: one of those that the operation can have."""
    d = DIALECTS[spec.language]
    reasons = reasons_of(sink_for(d, d.frameworks[spec.framework], spec.cwe))
    if not reasons or not emits_unknown(spec, settings):
        return ""
    return reasons[DetRandom(settings.seed, spec.key, "unknown-reason").randrange(len(reasons))]


def unit_cases(spec: Spec, settings, split: str, finalize, derived) -> list[dict[str, Any]]:
    """Every case of one unit, parents before their derived cases."""
    group = settings.split_policy.group_of(spec)
    cases = []
    reason = unknown_reason(spec, settings)
    roles = ["vulnerable", "safe", *(["unknown"] if reason else [])]
    for role in roles:
        program = build(spec, role, settings.seed, reason)
        parent = finalize(draft(spec, role, program, settings, split, group))
        cases.append(parent)
        made = 0
        for rule in RULES:
            if made >= settings.derive:
                break
            step = {"rule": rule, "version": 1, "params": {}}
            try:
                child = apply(program, step, spec.language)
            except ValueError:
                continue
            record = derived(parent, child, [step])
            record["features"] = child.features
            cases.append(finalize(record))
            made += 1
    return cases
