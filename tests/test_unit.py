import pytest

from corpus.generators.space import CaseSpace
from corpus.generators.unit import Settings, unit_cases
from corpus.validators.realization import structure_issues
from corpus.validators.record import case_issues

SEED = 3


def specs(n):
    space = CaseSpace()
    return [space.spec_at(k, SEED) for k in range(0, space.size, space.size // n)]


def make(spec, **kw):
    return unit_cases(spec, Settings(seed=SEED, **kw), "development")


@pytest.mark.parametrize("spec", specs(80), ids=lambda s: s.key)
def test_every_case_of_a_unit_passes_the_record_and_structure_checks(spec):
    for case in make(spec, unknown_every=1):
        verified = {
            **case,
            "verification": {**case["verification"], "syntax": "passed", "structure": "passed"},
        }
        assert case_issues(verified) == [], case["id"]
        assert structure_issues(case) == [], case["id"]


def test_a_unit_has_a_pair_and_derived_cases_of_both_labels():
    cases = make(specs(10)[0], derive=2)
    templates = [c for c in cases if c["generation_method"] == "template"]
    derived = [c for c in cases if c["generation_method"] == "transformation"]
    assert {c["expected"]["status"] for c in templates} >= {"vulnerable", "safe"}
    assert {c["expected"]["status"] for c in derived} >= {"vulnerable", "safe"}


def test_derived_cases_point_to_a_parent_of_the_same_label_in_the_unit():
    for spec in specs(30):
        cases = make(spec, unknown_every=1)
        by_id = {c["id"]: c for c in cases}
        for case in cases:
            if case["generation_method"] == "template":
                assert case["parent_id"] is None
                continue
            parent = by_id[case["parent_id"]]
            assert parent["generation_method"] == "template"
            assert parent["expected"]["status"] == case["expected"]["status"]
            assert parent["pair_id"] == case["pair_id"]
            assert parent["split"] == case["split"] and parent["split_group"] == case["split_group"]
            assert case["verification"]["label_basis"]["method"] == (
                "undetermined"
                if case["expected"]["status"] == "unknown"
                else "preserved-by-transformation"
            )


def test_a_unit_never_repeats_content_or_structure():
    for spec in specs(60):
        cases = make(spec, unknown_every=1)
        assert len({c["content_hash"] for c in cases}) == len(cases)
        assert len({c["structure_hash"] for c in cases}) == len(cases)


def test_derive_zero_gives_only_template_cases():
    assert all(c["generation_method"] == "template" for c in make(specs(5)[0], derive=0))


def test_unit_cases_are_deterministic():
    spec = specs(7)[3]
    assert make(spec) == make(spec)
    assert make(spec) != unit_cases(spec, Settings(seed=SEED + 1), "development")
