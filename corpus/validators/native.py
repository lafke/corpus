"""Reconstruct a closed template from its declared axes and check exact evidence."""

from typing import Any

from corpus.generators.assemble import Program
from corpus.generators.native.profile import Profile


def matches(profile: Profile, case: dict[str, Any]) -> bool:
    features = case["features"]
    cwe = case["cwe"]
    if cwe not in profile.sinks or case["language_version"] != profile.version:
        return False
    for spec in profile.specs(cwe, (case["framework"],)):
        if (spec.flow, spec.control, spec.prelude) != (
            features["data_flow"],
            features["control_flow"],
            features["prelude"],
        ):
            continue
        role = case["expected"]["status"]
        expected = profile.build(spec, role)
        if case["transformations"]:
            try:
                (step,) = case["transformations"]
                expected = profile.transform(expected, step)
            except (ValueError, KeyError):
                return False
        return (
            case["provenance"]["unit"] == spec.unit_id
            and case["pair_id"] == (None if role == "unknown" else spec.pair_id)
            and case["expected"]["locations"] == ["sink"]
            and expected == Program.from_case(case)
        )
    return False
