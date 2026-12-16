"""One unit of generation: a contrast pair, an optional undetermined case, and derived cases."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from corpus import __version__
from corpus.generators.assemble import Program, build_program, describe
from corpus.generators.names import Names, pick_names
from corpus.generators.native import PROFILES
from corpus.generators.rng import DetRandom
from corpus.generators.spec import Spec
from corpus.generators.splits import SplitPolicy
from corpus.generators.templates import CATEGORIES, TEMPLATE_VERSION
from corpus.generators.transforms.chain import derive
from corpus.schema.case import DEFAULT_LICENSE, SCHEMA_VERSION, finalize_case

GENERATOR = "lafke-corpus"
LANGUAGE = "python"
LANGUAGE_VERSION = "3.10"
DETAILS = {
    "vulnerable": "built from a template that writes the weakness",
    "safe": "built from the same template with the weakness removed or never reached",
    "unknown": "the origin of the value is not part of the case",
}
LABEL_BY_ROLE = {"vulnerable": "construction", "safe": "construction", "unknown": "undetermined"}


@dataclass(frozen=True)
class Settings:
    """Everything outside the specification that shapes a unit. Picklable and printable."""

    seed: int
    derive: int = 2
    license: str = DEFAULT_LICENSE
    split_policy: SplitPolicy = field(default_factory=SplitPolicy)
    #: Roughly one unit in this many also emits a case whose label is undetermined.
    unknown_every: int = 6


def unit_names(spec: Spec, seed: int) -> Names:
    return pick_names(DetRandom(seed, spec.key, "names"))


def draft(
    spec: Spec,
    role: str,
    program: Program,
    settings: Settings,
    split: str,
    group: str,
) -> dict[str, Any]:
    category = CATEGORIES[spec.cwe]
    status = {"vulnerable": "vulnerable", "safe": "safe", "unknown": "unknown"}[role]
    files = [{"path": path, "content": text} for path, text in program.files.items()]
    return {
        "schema_version": SCHEMA_VERSION,
        "language": spec.language,
        "language_version": PROFILES[spec.language].version
        if spec.language in PROFILES
        else LANGUAGE_VERSION,
        "framework": spec.framework,
        "cwe": spec.cwe,
        "category": category.name,
        "expected": {"status": status, "locations": ["sink"]},
        "description": f"A {spec.language} function passes a value to {category.subject}."
        if spec.language in PROFILES
        else describe(spec, role, category.subject),
        "files": files,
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
            "generator": GENERATOR,
            "template": f"{category.name}/v{TEMPLATE_VERSION}",
            "unit": spec.unit_id,
            "sources": [],
        },
        "license": settings.license,
        "verification": {
            "label_basis": {"method": LABEL_BY_ROLE[role], "detail": DETAILS[role]},
            "syntax": "not_run",
            "structure": "not_run",
            "human_review": None,
        },
        "review_status": "unreviewed",
        "split": split,
        "features": program.features,
    }


def base_drafts(spec: Spec, settings: Settings, split: str) -> list[tuple[str, dict[str, Any]]]:
    """Drafts of the contrast pair, and sometimes an undetermined case, as ``(role, draft)``."""
    names = unit_names(spec, settings.seed)
    group = settings.split_policy.group_of(spec)
    roles = ["vulnerable", "safe"]
    if DetRandom(settings.seed, spec.key, "unknown").randrange(settings.unknown_every) == 0:
        roles.append("unknown")
    return [
        (
            role,
            draft(
                spec,
                role,
                PROFILES[spec.language].build(spec, role)
                if spec.language in PROFILES
                else build_program(spec, role, names),
                settings,
                split,
                group,
            ),
        )
        for role in roles
    ]


def finalize(draft_case: dict[str, Any]) -> dict[str, Any]:
    return finalize_case(draft_case)


def derived_draft(
    parent: dict[str, Any], program: Program, transformations: list[dict[str, Any]]
) -> dict[str, Any]:
    """A draft of the case obtained from ``parent`` by ``transformations``."""
    child = copy.deepcopy(parent)
    child["files"] = [{"path": path, "content": text} for path, text in program.files.items()]
    child["locations"] = program.locations
    child["entrypoints"] = program.entrypoints
    child["generation_method"] = "transformation"
    child["parent_id"] = parent["id"]
    child["transformations"] = transformations
    method = "undetermined" if parent["expected"]["status"] == "unknown" else None
    rules = ", ".join(step["rule"] for step in transformations)
    child["verification"] = {
        "label_basis": {
            "method": method or "preserved-by-transformation",
            "detail": f"{rules} keep the meaning of the parent case",
        },
        "syntax": "not_run",
        "structure": "not_run",
        "human_review": None,
    }
    return child


def unit_cases(spec: Spec, settings: Settings, split: str) -> list[dict[str, Any]]:
    """Every case of one unit, finalized, parents before their derived cases.

    Derived cases that repeat the content or the structure of an earlier case of the unit are
    left out; duplicates across units are the business of the corpus-level check.
    """
    if spec.generator == "scenario":
        from corpus.generators.scenario.unit import unit_cases as scenario_cases

        return scenario_cases(spec, settings, split, finalize, derived_draft)
    cases: list[dict[str, Any]] = []
    seen_content: set[str] = set()
    seen_structure: set[str] = set()
    for role, base in base_drafts(spec, settings, split):
        parent = finalize(base)
        cases.append(parent)
        seen_content.add(parent["content_hash"])
        seen_structure.add(parent["structure_hash"])
        program = Program.from_case(parent)
        if spec.language in PROFILES:
            profile = PROFILES[spec.language]
            for rule in list(profile.transforms)[: settings.derive]:
                step = {"rule": rule, "version": 1, "params": {}}
                child = finalize(derived_draft(parent, profile.transform(program, step), [step]))
                cases.append(child)
            continue
        made, attempt = 0, 0
        while made < settings.derive and attempt < settings.derive * 4:
            rng = DetRandom(settings.seed, spec.key, role, "derive", str(attempt))
            attempt += 1
            result = derive(program, rng)
            if result is None:
                continue
            child = finalize(derived_draft(parent, *result))
            if child["content_hash"] in seen_content or child["structure_hash"] in seen_structure:
                continue
            seen_content.add(child["content_hash"])
            seen_structure.add(child["structure_hash"])
            cases.append(child)
            made += 1
    return cases
