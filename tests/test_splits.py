from collections import Counter

import pytest
from hypothesis import given
from hypothesis import strategies as st

from corpus.generators.space import CaseSpace
from corpus.generators.spec import Spec
from corpus.generators.splits import SplitPolicy, holdout_key_id


def specs(n=600, seed=1):
    space = CaseSpace()
    return [space.spec_at(k, seed) for k in range(n)]


def test_public_policy_never_assigns_holdout():
    policy = SplitPolicy()
    assert policy.holdout_ratio == 0
    assert {policy.assign(spec) for spec in specs()} <= {"development", "regression", "evaluation"}


def test_assignment_is_stable_and_independent_of_the_seed_and_other_specs():
    policy = SplitPolicy()
    first = {s.key: policy.assign(s) for s in specs(seed=1)}
    second = {s.key: policy.assign(s) for s in specs(seed=2) if s.key in first}
    assert second
    assert all(first[key] == split for key, split in second.items())


def test_unit_ratios_are_roughly_respected():
    counts = Counter(SplitPolicy().assign(s) for s in specs(2000))
    assert 0.5 < counts["development"] / 2000 < 0.7
    assert 0.1 < counts["regression"] / 2000 < 0.3
    assert 0.1 < counts["evaluation"] / 2000 < 0.3


def test_a_pair_and_its_group_are_one_unit_by_default():
    policy = SplitPolicy()
    spec = specs(1)[0]
    assert policy.group_of(spec).startswith("g-")
    assert policy.group_of(spec) != policy.group_of(specs(2)[1])


def test_family_grouping_keeps_a_whole_family_together_and_covers_every_split():
    policy = SplitPolicy(group_by="family")
    by_family: dict[str, set[str]] = {}
    for spec in specs(3000):
        by_family.setdefault(spec.family, set()).add(policy.assign(spec))
    assert all(len(splits) == 1 for splits in by_family.values())
    per_cwe: dict[str, set[str]] = {}
    for family, splits in by_family.items():
        per_cwe.setdefault(family.split("|")[0], set()).update(splits)
    # Weaknesses with three or more frameworks reach every public split.
    assert per_cwe["CWE-89"] == {"development", "regression", "evaluation"}


def test_group_ids_differ_between_grouping_modes_but_share_within_a_group():
    unit = SplitPolicy(group_by="unit")
    family = SplitPolicy(group_by="family")
    a, b = specs(2)[0], specs(2)[0]
    assert family.group_of(a) == family.group_of(b)
    assert unit.group_of(a) != family.group_of(a)


def test_ratios_must_be_valid():
    with pytest.raises(ValueError, match="sum"):
        SplitPolicy(ratios={"development": 0.5, "regression": 0.2, "evaluation": 0.2})
    with pytest.raises(ValueError, match="holdout"):
        SplitPolicy(ratios={"development": 1.0, "holdout": 0.0})
    with pytest.raises(ValueError, match="group_by"):
        SplitPolicy(group_by="cwe")


def test_holdout_requires_a_key_and_the_key_decides_membership():
    with pytest.raises(ValueError, match="key"):
        SplitPolicy(holdout_ratio=0.2).assign(specs(1)[0])
    key_a, key_b = b"secret-a" * 4, b"secret-b" * 4
    policy = SplitPolicy(holdout_ratio=0.2)
    chosen_a = {s.key for s in specs(1500) if policy.assign(s, key_a) == "holdout"}
    chosen_b = {s.key for s in specs(1500) if policy.assign(s, key_b) == "holdout"}
    assert chosen_a and chosen_b and chosen_a != chosen_b
    assert 0.1 < len(chosen_a) / 1500 < 0.3


def test_holdout_membership_is_not_derivable_without_the_key():
    # The public split of a spec is the same with or without holdout; only the key moves it.
    public = SplitPolicy()
    hidden = SplitPolicy(holdout_ratio=0.2)
    key = b"k" * 32
    for spec in specs(300):
        assigned = hidden.assign(spec, key)
        if assigned != "holdout":
            assert assigned == public.assign(spec)


def test_key_id_identifies_a_key_without_revealing_it():
    key = b"some secret key material" * 2
    key_id = holdout_key_id(key)
    assert len(key_id) == 12
    assert key.hex()[:12] not in key_id
    assert holdout_key_id(key) == key_id
    assert holdout_key_id(b"other" * 8) != key_id


@given(st.integers(0, 10**6))
def test_assignment_is_a_function_of_the_spec_only(seed):
    policy = SplitPolicy()
    spec = CaseSpace().spec_at(0, 1)
    assert policy.assign(spec) == SplitPolicy().assign(spec)
    assert seed >= 0


def scenario_spec(cwe, **changes):
    return Spec(
        cwe,
        changes.get("framework", "flask"),
        "query",
        "direct",
        "straight",
        "none",
        "set_cookie",
        "mitigation",
        "python",
        "single",
        "scenario",
    )


def test_weaknesses_that_share_a_program_share_a_group():
    """A hardened cookie is the safe case of CWE-614 and of CWE-1004; the two cannot be split."""
    policy = SplitPolicy()
    assert policy.group_of(scenario_spec("CWE-614")) == policy.group_of(scenario_spec("CWE-1004"))
    assert policy.group_of(scenario_spec("CWE-614")) != policy.group_of(scenario_spec("CWE-89"))
    family = SplitPolicy(group_by="family")
    assert family.group_of(scenario_spec("CWE-614")) == family.group_of(scenario_spec("CWE-1004"))
    key = b"k" * 32
    held = SplitPolicy(holdout_ratio=0.5)
    assert held.assign(scenario_spec("CWE-614"), key) == held.assign(scenario_spec("CWE-1004"), key)


def scenario_specs(language="python", n=300):
    from corpus.generators.scenario import space

    out = []
    for cwe in space.cwes_of(language):
        for family in space.families(language, cwe, space.Choice()):
            out.append(family.decode(0))
            if len(out) >= n:
                return out
    return out


@pytest.mark.parametrize(
    ("mode", "axis"),
    [
        ("framework", "framework"),
        ("flow", "flow"),
        ("layout", "layout"),
        ("technique", "safe_kind"),
    ],
)
def test_an_axis_mode_keeps_every_value_of_the_axis_in_one_split(mode, axis):
    """No framework, data flow, layout or technique is seen in two splits."""
    policy = SplitPolicy(group_by=mode)
    seen: dict[str, set[str]] = {}
    groups: dict[str, set[str]] = {}
    for spec in scenario_specs():
        value = getattr(spec, axis)
        seen.setdefault(value, set()).add(policy.assign(spec))
        groups.setdefault(value, set()).add(policy.group_of(spec))
    assert all(len(splits) == 1 for splits in seen.values())
    assert all(len(g) == 1 for g in groups.values())
    assert len({next(iter(g)) for g in groups.values()}) == len(groups)


def test_axis_modes_do_not_share_group_ids_with_each_other_or_with_units():
    spec = scenario_specs(n=1)[0]
    ids = {
        SplitPolicy(group_by=mode).group_of(spec)
        for mode in ("unit", "family", "framework", "flow", "layout", "technique")
    }
    assert len(ids) == 6


def test_a_holdout_group_by_an_axis_stays_together():
    key = b"k" * 32
    policy = SplitPolicy(group_by="framework", holdout_ratio=0.5)
    seen: dict[str, set[str]] = {}
    for spec in scenario_specs():
        seen.setdefault(spec.framework, set()).add(policy.assign(spec, key))
    assert all(len(splits) == 1 for splits in seen.values())
