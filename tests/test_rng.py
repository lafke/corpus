from collections import Counter

import pytest
from hypothesis import given
from hypothesis import strategies as st

from corpus.generators.rng import DetRandom, interleave_index, permute


def test_same_seed_and_labels_give_the_same_stream():
    a = DetRandom(42, "unit", "x")
    b = DetRandom(42, "unit", "x")
    assert [a.randrange(1000) for _ in range(50)] == [b.randrange(1000) for _ in range(50)]


def test_different_seeds_or_labels_give_different_streams():
    base = [DetRandom(1, "x").randrange(10**9) for _ in range(1)]
    assert base != [DetRandom(2, "x").randrange(10**9)]
    assert base != [DetRandom(1, "y").randrange(10**9)]


def test_labels_are_not_ambiguous():
    assert DetRandom(1, "ab", "c").randrange(10**9) != DetRandom(1, "a", "bc").randrange(10**9)


def test_stream_values_are_pinned_across_python_versions():
    # The generator must not depend on the standard random module, whose algorithms may change.
    rng = DetRandom(0, "pin")
    assert [rng.randrange(100) for _ in range(5)] == [63, 57, 43, 14, 77]


@given(st.integers(0, 2**63), st.integers(1, 500))
def test_randrange_stays_in_range(seed, n):
    rng = DetRandom(seed, "r")
    assert all(0 <= rng.randrange(n) < n for _ in range(20))


def test_randrange_is_roughly_uniform():
    rng = DetRandom(7, "uniform")
    counts = Counter(rng.randrange(6) for _ in range(6000))
    assert all(800 < counts[i] < 1200 for i in range(6))


def test_choice_and_shuffled_use_every_element():
    rng = DetRandom(3, "c")
    items = list("abcdef")
    assert {rng.choice(items) for _ in range(200)} == set(items)
    shuffled = rng.shuffled(items)
    assert sorted(shuffled) == items
    assert items == list("abcdef")


def test_sample_returns_distinct_items():
    rng = DetRandom(3, "s")
    picked = rng.sample(list(range(10)), 4)
    assert len(set(picked)) == 4


def test_empty_choice_is_an_error():
    with pytest.raises(IndexError):
        DetRandom(1).choice([])


def test_fork_is_independent_of_how_much_the_parent_consumed():
    parent = DetRandom(5, "p")
    child_before = parent.fork("c").randrange(10**9)
    parent.randrange(10)
    assert parent.fork("c").randrange(10**9) == child_before


@pytest.mark.parametrize("n", [1, 2, 3, 7, 16, 100, 257])
def test_permute_is_a_bijection(n):
    assert sorted(permute(i, n, b"key") for i in range(n)) == list(range(n))


def test_permute_depends_on_the_key_and_is_not_the_identity():
    n = 200
    first = [permute(i, n, b"one") for i in range(n)]
    second = [permute(i, n, b"two") for i in range(n)]
    assert first != second
    assert first != list(range(n))


def test_permute_handles_large_domains_without_materializing_them():
    n = 10**12
    values = {permute(i, n, b"k") for i in range(100)}
    assert len(values) == 100
    assert all(0 <= v < n for v in values)


def test_permute_rejects_an_index_outside_the_domain():
    with pytest.raises(IndexError):
        permute(5, 5, b"k")


def test_interleave_is_round_robin_until_a_category_runs_out():
    sizes = [2, 4, 3]
    order = [interleave_index(k, sizes) for k in range(sum(sizes))]
    assert order == [(0, 0), (1, 0), (2, 0), (0, 1), (1, 1), (2, 1), (1, 2), (2, 2), (1, 3)]


@given(st.lists(st.integers(1, 12), min_size=1, max_size=6))
def test_interleave_covers_each_category_exactly_once(sizes):
    order = [interleave_index(k, sizes) for k in range(sum(sizes))]
    assert sorted(order) == sorted((c, r) for c, s in enumerate(sizes) for r in range(s))
    with pytest.raises(IndexError):
        interleave_index(sum(sizes), sizes)
