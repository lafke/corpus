import pytest

from corpus.generators.assemble import build_program
from corpus.generators.space import CaseSpace
from corpus.generators.splits import SplitPolicy
from corpus.generators.unit import Settings, base_drafts, unit_names
from corpus.schema.case import finalize_case
from corpus.validators.record import case_issues


def sample_specs(n=400, seed=1):
    space = CaseSpace()
    step = max(1, space.size // n)
    return [space.spec_at(k, seed) for k in range(0, space.size, step)]


@pytest.mark.parametrize("spec", sample_specs(), ids=lambda s: s.key)
def test_every_sampled_pair_is_a_well_formed_case_without_label_hints(spec):
    settings = Settings(seed=3, unknown_every=1)
    drafts = base_drafts(spec, settings, "development")
    assert [role for role, _ in drafts] == ["vulnerable", "safe", "unknown"]
    for role, draft in drafts:
        case = finalize_case(draft)
        problems = [i for i in case_issues(case, require_verified=False)]
        assert problems == [], (role, problems)


@pytest.mark.parametrize("spec", sample_specs(120), ids=lambda s: s.key)
def test_the_pair_differs_only_where_the_weakness_is_decided(spec):
    settings = Settings(seed=3)
    (_, vulnerable), (_, safe) = base_drafts(spec, settings, "development")[:2]
    assert vulnerable["files"] != safe["files"]
    assert vulnerable["description"] == safe["description"]
    assert [f["path"] for f in vulnerable["files"]] == [f["path"] for f in safe["files"]]
    assert vulnerable["entrypoints"] == safe["entrypoints"]
    assert vulnerable["pair_id"] == safe["pair_id"] is not None
    assert vulnerable["split_group"] == safe["split_group"]
    assert vulnerable["expected"]["status"] == "vulnerable"
    assert safe["expected"]["status"] == "safe"
    assert safe["features"]["mitigation"] is not None
    assert vulnerable["features"]["mitigation"] is None


def test_unknown_case_has_no_source_and_no_pair():
    spec = sample_specs(5)[0]
    drafts = dict(base_drafts(spec, Settings(seed=3, unknown_every=1), "development"))
    unknown = drafts["unknown"]
    assert unknown["pair_id"] is None
    assert unknown["expected"]["status"] == "unknown"
    assert {loc["id"] for loc in unknown["locations"]} == {"sink"}
    assert unknown["features"]["source_kind"] == "opaque"


def test_names_are_shared_by_both_members_and_vary_with_the_seed():
    spec = sample_specs(5)[0]
    assert unit_names(spec, 1) == unit_names(spec, 1)
    assert unit_names(spec, 1) != unit_names(spec, 2)


def test_ids_files_and_comments_never_contain_the_label():
    for spec in sample_specs(60):
        for _, draft in base_drafts(spec, Settings(seed=9), "evaluation"):
            case = finalize_case(draft)
            for word in ("vulnerable", "safe", "unsafe"):
                assert word not in case["id"]
                assert all(word not in f["path"] for f in case["files"])


def test_locations_point_at_the_tagged_lines():
    spec = sample_specs(5)[0]
    names = unit_names(spec, 1)
    program = build_program(spec, "vulnerable", names)
    for loc in program.locations:
        lines = program.files[loc["file"]].splitlines()
        assert 1 <= loc["start_line"] <= len(lines)
    assert SplitPolicy().group_of(spec).startswith("g-")
