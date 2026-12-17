"""Admitting a unit must not copy the index of everything admitted before."""

from corpus.pipelines.dedupe import Deduper


class NoCopy(set):
    def __iter__(self):
        raise AssertionError("the index was iterated, so it was copied")

    def copy(self):
        raise AssertionError("the index was copied")


def case(content, structure, method="template"):
    return {
        "content_hash": content * 64,
        "structure_hash": structure * 64,
        "generation_method": method,
    }


def guarded():
    deduper = Deduper()
    deduper.content, deduper.structure = NoCopy(), NoCopy()
    return deduper


def test_admitting_does_not_copy_the_index():
    deduper = guarded()
    kept, rejected = deduper.admit([case("a", "1"), case("b", "2")])
    assert len(kept) == 2 and not rejected
    kept, rejected = deduper.admit([case("c", "3")])
    assert len(kept) == 1 and len(deduper) == 3


def test_duplicates_within_and_across_units():
    deduper = guarded()
    kept, rejected = deduper.admit(
        [case("a", "1"), case("b", "1", "transformation"), case("a", "2", "transformation")]
    )
    assert len(kept) == 1
    assert rejected == {"duplicate-structure": 1, "duplicate-content": 1}
    kept, rejected = deduper.admit([case("c", "3"), case("a", "4")])
    assert kept == [] and rejected == {"duplicate-content": 1, "unit-dropped": 2}
    assert len(deduper) == 1  # a dropped unit leaves nothing behind


def scenario(content, structure, cwe, method="template"):
    found = case(content, structure, method)
    found["cwe"] = cwe
    found["features"] = {"hash_scheme": "semantic-1"}
    return found


def test_a_scenario_program_may_stand_for_two_weaknesses():
    """One program is a case of each weakness it is judged for; only a repeat is a duplicate."""
    deduper = Deduper()
    kept, rejected = deduper.admit([scenario("a", "1", "CWE-614")])
    assert len(kept) == 1
    kept, rejected = deduper.admit([scenario("a", "1", "CWE-1004")])
    assert len(kept) == 1 and not rejected
    kept, rejected = deduper.admit([scenario("b", "1", "CWE-614")])
    assert kept == [] and rejected["duplicate-structure"] == 1


def test_classic_cases_keep_one_identity_for_every_weakness():
    deduper = Deduper()
    deduper.admit([{**case("a", "1"), "cwe": "CWE-79"}])
    kept, rejected = deduper.admit([{**case("a", "2"), "cwe": "CWE-89"}])
    assert kept == [] and rejected["duplicate-content"] == 1
