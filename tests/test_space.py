import pytest

from corpus.generators.space import CaseSpace, InvalidCombination
from corpus.generators.spec import CONTROLS, FLOWS, PRELUDES
from corpus.generators.templates import CATEGORIES


def test_every_registered_category_appears_in_the_space():
    space = CaseSpace()
    assert set(space.cwes) == set(CATEGORIES)
    assert space.size > 1000


def test_only_valid_framework_combinations_are_enumerated():
    space = CaseSpace()
    for k in range(0, space.size, 97):
        spec = space.spec_at(k, seed=1)
        assert spec.framework in CATEGORIES[spec.cwe].frameworks
    # XSS and open redirects need an HTTP response, so a command line program never gets them.
    assert "none" not in CATEGORIES["CWE-79"].frameworks
    assert "none" not in CATEGORIES["CWE-601"].frameworks


def test_filters_restrict_the_space():
    only_sql = CaseSpace(cwes=["CWE-89"])
    assert only_sql.cwes == ["CWE-89"]
    assert {only_sql.spec_at(k, 1).cwe for k in range(50)} == {"CWE-89"}
    flask_only = CaseSpace(frameworks=["flask"])
    assert {flask_only.spec_at(k, 1).framework for k in range(0, 300, 7)} == {"flask"}
    assert flask_only.size < CaseSpace().size


def test_an_impossible_filter_is_reported_with_the_reason():
    with pytest.raises(InvalidCombination, match=r"CWE-79.*none"):
        CaseSpace(cwes=["CWE-79"], frameworks=["none"])
    with pytest.raises(InvalidCombination, match="unknown"):
        CaseSpace(cwes=["CWE-1"])
    with pytest.raises(InvalidCombination, match="framework"):
        CaseSpace(frameworks=["rails"])


def test_the_walk_is_deterministic_for_a_seed_and_differs_between_seeds():
    space = CaseSpace()
    first = [space.spec_at(k, seed=5) for k in range(30)]
    again = [space.spec_at(k, seed=5) for k in range(30)]
    other = [space.spec_at(k, seed=6) for k in range(30)]
    assert first == again
    assert first != other


def test_no_spec_repeats_within_a_walk():
    space = CaseSpace(cwes=["CWE-601"])
    keys = [space.spec_at(k, seed=3).key for k in range(2000)]
    assert len(keys) == len(set(keys))


def test_the_walk_visits_every_category_evenly_at_first():
    space = CaseSpace()
    first = [space.spec_at(k, seed=2).cwe for k in range(len(space.cwes) * 10)]
    counts = {cwe: first.count(cwe) for cwe in space.cwes}
    assert set(counts.values()) == {10}


def test_the_whole_space_is_reachable_and_axes_stay_in_their_tables():
    space = CaseSpace(cwes=["CWE-601"], frameworks=["flask"])
    specs = [space.spec_at(k, seed=1) for k in range(space.size)]
    assert len({s.key for s in specs}) == space.size
    assert {s.flow for s in specs} == set(FLOWS)
    assert {s.control for s in specs} == set(CONTROLS)
    assert {s.prelude for s in specs} == set(PRELUDES)


def test_spec_at_rejects_an_index_outside_the_space():
    space = CaseSpace(cwes=["CWE-601"], frameworks=["flask"])
    with pytest.raises(IndexError):
        space.spec_at(space.size, 1)


def test_unit_and_pair_ids_depend_only_on_the_spec():
    space = CaseSpace()
    a = space.spec_at(0, seed=1)
    b = space.spec_at(0, seed=1)
    assert a.unit_id == b.unit_id and a.pair_id == b.pair_id
    assert a.unit_id.startswith("u-") and a.pair_id.startswith("p-")
    assert a.unit_id != a.pair_id
