"""Counts and coverage of a corpus, computed in one streaming pass."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any

from corpus.generators.frameworks import FRAMEWORKS
from corpus.generators.native import PROFILES
from corpus.generators.scenario import space as scenario_space
from corpus.generators.scenario.catalog import CATALOG
from corpus.generators.spec import CONTROLS, FLOWS, PRELUDES
from corpus.generators.templates import CATEGORIES

#: The values a corpus can cover on each structural axis, from the generator's own definitions.
AXES: dict[str, tuple[str, ...]] = {
    "framework": tuple(FRAMEWORKS),
    "input_channel": tuple(sorted({c for fw in FRAMEWORKS.values() for c in fw.channels})),
    "data_flow": FLOWS,
    "control_flow": CONTROLS,
    "prelude": PRELUDES,
}
FEATURE_AXES = ("input_channel", "data_flow", "control_flow", "prelude")
#: The axes on which two splits should not share values when an evaluation has to be independent
#: of development. A value shared between splits is a place where a result can come from having
#: seen the pattern, not from analysis.
INDEPENDENCE_AXES = (
    "family",
    "framework",
    "input_channel",
    "data_flow",
    "control_flow",
    "layout",
    "technique",
)


def family_of(case: dict[str, Any]) -> str:
    """The template family of a case: a scenario's weakness and technique, or a classic's
    weakness and framework. All the cases of one family share its code idioms."""
    spec = case["features"].get("spec")
    if case["features"].get("hash_scheme") and spec:
        parts = spec.split("|")
        return "|".join((parts[0], parts[1], parts[2], parts[7]))
    return f"{case['cwe']}|{case['framework']}"


def _axis_value(case: dict[str, Any], axis: str) -> str | None:
    if axis == "family":
        return family_of(case)
    if axis == "framework":
        return case["framework"]
    return case["features"].get(axis)


def compute_stats(cases: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Counts by label, category, split, state and structure, with coverage of every axis."""
    total = 0
    simple: dict[str, Counter[str]] = defaultdict(Counter)
    by_cwe_status: dict[str, Counter[str]] = defaultdict(Counter)
    by_split_status: dict[str, Counter[str]] = defaultdict(Counter)
    axis_seen: dict[str, Counter[str]] = {axis: Counter() for axis in AXES}
    variants: dict[str, set[str]] = defaultdict(set)
    files_total = 0
    scenario: dict[str, Counter[str]] = defaultdict(Counter)
    shared: dict[str, dict[str, Counter[str]]] = {
        a: defaultdict(Counter) for a in INDEPENDENCE_AXES
    }
    for case in cases:
        total += 1
        for axis in INDEPENDENCE_AXES:
            value = _axis_value(case, axis)
            if value is not None:
                shared[axis][value][case["split"]] += 1
        simple["language"][case["language"]] += 1
        status = case["expected"]["status"]
        simple["status"][status] += 1
        simple["generation_method"][case["generation_method"]] += 1
        simple["label_basis"][case["verification"]["label_basis"]["method"]] += 1
        simple["cwe"][case["cwe"]] += 1
        simple["category"][case["category"]] += 1
        simple["framework"][case["framework"]] += 1
        simple["split"][case["split"]] += 1
        simple["review_status"][case["review_status"]] += 1
        simple["syntax"][case["verification"]["syntax"]] += 1
        simple["structure"][case["verification"]["structure"]] += 1
        simple["license"][case["license"]] += 1
        simple["files_per_case"][str(len(case["files"]))] += 1
        simple["transformation_chain"][str(len(case["transformations"]))] += 1
        for step in case["transformations"]:
            simple["transformation_rule"][step["rule"]] += 1
        by_cwe_status[case["cwe"]][status] += 1
        by_split_status[case["split"]][status] += 1
        features = case["features"]
        if features.get("hash_scheme"):
            for axis in ("technique", "layout", "data_flow", "control_flow", "input_channel"):
                scenario[axis][features[axis]] += 1
        axis_seen["framework"][case["framework"]] += 1
        for axis in FEATURE_AXES:
            axis_seen[axis][features[axis]] += 1
        variants[case["cwe"]].add(features["variant"])
        files_total += len(case["files"])
    return {
        "cases": total,
        "files": files_total,
        "human_reviewed": simple["review_status"].get("human-reviewed", 0),
        **{name: dict(sorted(counter.items())) for name, counter in sorted(simple.items())},
        "status_by_cwe": {k: dict(sorted(v.items())) for k, v in sorted(by_cwe_status.items())},
        "status_by_split": {k: dict(sorted(v.items())) for k, v in sorted(by_split_status.items())},
        "coverage": _coverage(axis_seen, variants, set(simple["language"]), bool(scenario)),
        "independence": _independence(shared, total),
        **(
            {"scenario": {k: dict(sorted(v.items())) for k, v in sorted(scenario.items())}}
            if scenario
            else {}
        ),
    }


def _independence(shared: dict[str, dict[str, Counter[str]]], total: int) -> dict[str, Any]:
    """For each axis, the values that appear in more than one split and how many cases they hold."""
    report: dict[str, Any] = {}
    for axis, values in shared.items():
        overlapping = {v: c for v, c in values.items() if len(c) > 1}
        cases = sum(sum(c.values()) for c in overlapping.values())
        report[axis] = {
            "values": len(values),
            "shared_between_splits": len(overlapping),
            "cases_in_shared": cases,
            "share": round(cases / total, 4) if total else 0.0,
        }
    return report


def _coverage(
    seen: dict[str, Counter[str]],
    variants: dict[str, set[str]],
    languages: set[str],
    scenario: bool,
) -> dict[str, dict[str, Any]]:
    report: dict[str, dict[str, Any]] = {}
    axes = {name: set() for name in AXES}
    targets: dict[str, set[str]] = defaultdict(set)
    for language in languages or {"python"}:
        if scenario:
            values = scenario_space.known(language)
            axes["framework"].update(values["frameworks"])
            axes["input_channel"].update((*values["channels"], "opaque"))
            axes["data_flow"].update(values["flows"])
            axes["control_flow"].update(values["controls"])
            axes["prelude"].add("none")
            for cwe in scenario_space.cwes_of(language):
                targets[cwe].update(
                    f.api for f in scenario_space.families(language, cwe, scenario_space.Choice())
                )
        elif profile := PROFILES.get(language):
            axes["framework"].update(profile.frames)
            axes["input_channel"].update(("query", "argv", "opaque"))
            axes["data_flow"].update(profile.flows)
            axes["control_flow"].update(profile.controls)
            axes["prelude"].update(profile.preludes)
            for cwe, sink in profile.sinks.items():
                targets[cwe].add(sink.api)
        else:
            for axis, values in AXES.items():
                axes[axis].update(values)
            for cwe, category in CATEGORIES.items():
                targets[cwe].update(v.id for v in category.variants)
    for axis, values in axes.items():
        available = sorted(values) if scenario or languages - {"python"} else AXES[axis]
        covered = [value for value in available if seen[axis][value] > 0]
        report[axis] = {
            "covered": len(covered),
            "available": len(available),
            "missing": [v for v in available if v not in covered],
        }
    categories = {}
    for cwe, wanted in targets.items():
        name = CATALOG[cwe].category if scenario else CATEGORIES[cwe].name
        found = variants.get(cwe, set()) & wanted
        categories[cwe] = {
            "category": name,
            "variants_covered": len(found),
            "variants_available": len(wanted),
            "missing": sorted(wanted - found),
        }
    report["categories"] = categories
    return report


def render(stats: dict[str, Any]) -> str:
    """The statistics as plain text for a terminal."""
    lines = [
        f"cases {stats['cases']}  files {stats['files']}  human-reviewed {stats['human_reviewed']}"
    ]
    for name in (
        "language",
        "status",
        "generation_method",
        "label_basis",
        "split",
        "cwe",
        "framework",
        "syntax",
        "structure",
        "review_status",
        "transformation_rule",
    ):
        values = stats.get(name, {})
        lines.append(f"{name}: " + ", ".join(f"{k} {v}" for k, v in values.items()))
    lines.append("shared between splits (values, cases):")
    for axis, item in stats["independence"].items():
        lines.append(
            f"  {axis}: {item['shared_between_splits']}/{item['values']} values, "
            f"{item['cases_in_shared']} cases"
        )
    lines.append("coverage:")
    for axis in AXES:
        item = stats["coverage"][axis]
        missing = f" (missing: {', '.join(item['missing'])})" if item["missing"] else ""
        lines.append(f"  {axis}: {item['covered']}/{item['available']}{missing}")
    for cwe, item in stats["coverage"]["categories"].items():
        found = f"{item['variants_covered']}/{item['variants_available']}"
        lines.append(f"  {cwe} {item['category']}: variants {found}")
    return "\n".join(lines)
