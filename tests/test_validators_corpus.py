import copy

from corpus.generators.space import CaseSpace
from corpus.generators.unit import Settings, unit_cases
from corpus.schema.case import finalize_case
from corpus.validators.corpus import validate_corpus

SEED = 3


def verified(case):
    case = copy.deepcopy(case)
    case["verification"]["syntax"] = "passed"
    case["verification"]["structure"] = "passed"
    return finalize_case(case)


def corpus(units=6, split="development", **settings):
    space = CaseSpace()
    cases = []
    for k in range(units):
        spec = space.spec_at(k * (space.size // units), SEED)
        cases += [
            verified(c)
            for c in unit_cases(spec, Settings(seed=SEED, unknown_every=1, **settings), split)
        ]
    return cases


def run(cases, **options):
    return validate_corpus(lambda: iter(cases), **options)


def codes(report):
    return set(report.by_code)


def test_a_generated_corpus_is_valid():
    report = run(corpus())
    assert report.ok, report.problems[:3]
    assert report.total > 30 and report.valid == report.total


def test_validation_streams_the_cases_twice_without_keeping_them():
    cases = corpus(3)
    opened = []

    def reader():
        opened.append(1)
        return iter(cases)

    assert validate_corpus(reader).ok
    assert len(opened) == 2


def test_a_repeated_case_is_a_duplicate_id_and_content():
    cases = corpus(2)
    report = run([*cases, copy.deepcopy(cases[0])])
    assert "duplicate-id" in codes(report)
    assert report.rejected == 1


def test_the_same_files_under_another_id_are_a_duplicate_of_the_content():
    cases = corpus(2)
    twin = copy.deepcopy(cases[0])
    twin["cwe"] = "CWE-78" if twin["cwe"] != "CWE-78" else "CWE-89"
    report = run([*cases, finalize_case(twin)])
    assert "duplicate-content" in codes(report)


def test_a_renamed_copy_is_a_structural_duplicate():
    cases = corpus(2)
    first = next(c for c in cases if c["generation_method"] == "template")
    copy_ = copy.deepcopy(first)
    for file in copy_["files"]:
        file["content"] = file["content"].replace("# ", "# ") + "\n# note\n"
    copy_["locations"] = first["locations"]
    report = run([*cases, finalize_case(copy_)])
    assert "duplicate-structure" in codes(report)
    assert "duplicate-content" not in codes(report)


def test_two_labels_with_one_structure_are_a_conflict():
    cases = corpus(2)
    first = next(c for c in cases if c["expected"]["status"] == "vulnerable")
    other = copy.deepcopy(first)
    other["expected"]["status"] = "safe"
    other["verification"]["label_basis"]["method"] = "construction"
    other["features"]["mitigation"] = "escaped"
    other["files"][0]["content"] += "# change\n"
    report = run([*cases, finalize_case(other)])
    assert "label-conflict" in codes(report)


def test_a_pair_cannot_have_two_cases_with_the_same_label():
    cases = corpus(2)
    vulnerable = next(
        c
        for c in cases
        if c["expected"]["status"] == "vulnerable" and c["generation_method"] == "template"
    )
    twin = copy.deepcopy(vulnerable)
    twin["files"][0]["content"] += "# x\n"
    report = run([*cases, finalize_case(twin)])
    assert "pair" in codes(report)


def test_a_derived_case_needs_its_parent_in_the_corpus():
    cases = corpus(2)
    derived = next(c for c in cases if c["generation_method"] == "transformation")
    without_parent = [c for c in cases if c["id"] != derived["parent_id"]]
    assert "lineage" in codes(run(without_parent))


def test_a_derived_case_must_match_its_parents_label_and_split():
    cases = corpus(2)
    index = next(i for i, c in enumerate(cases) if c["generation_method"] == "transformation")
    cases[index]["split"] = "evaluation"
    assert "lineage" in codes(run(cases))


def test_replaying_the_transformations_must_reproduce_the_derived_files():
    cases = corpus(2)
    index = next(i for i, c in enumerate(cases) if c["generation_method"] == "transformation")
    tampered = copy.deepcopy(cases[index])
    tampered["files"][0]["content"] += "extra = 1\n"
    cases[index] = finalize_case(tampered)
    assert "replay" in codes(run(cases))


def test_a_transformation_that_does_not_apply_to_the_parent_is_reported():
    cases = corpus(2)
    index = next(i for i, c in enumerate(cases) if c["generation_method"] == "transformation")
    tampered = copy.deepcopy(cases[index])
    tampered["transformations"][0]["params"] = {"file": "gone.py"}
    cases[index] = tampered
    assert "replay" in codes(run(cases))


def test_derived_cases_before_their_parent_are_still_checked():
    cases = corpus(2)
    ordered = sorted(cases, key=lambda c: c["generation_method"] == "template")
    assert run(ordered).ok


def test_a_group_must_stay_in_one_split():
    cases = corpus(2)
    index = next(i for i, c in enumerate(cases) if c["generation_method"] == "template")
    cases[index]["split"] = "evaluation"
    assert "split" in codes(run(cases))


def test_a_unit_must_stay_in_one_group():
    cases = corpus(2)
    index = next(i for i, c in enumerate(cases) if c["generation_method"] == "template")
    cases[index]["split_group"] = "g-" + "0" * 16
    assert "split" in codes(run(cases))


def test_holdout_cases_are_refused_unless_allowed():
    cases = corpus(2, split="holdout")
    assert "holdout" in codes(run(cases))
    assert run(cases, allow_holdout=True).ok


def test_the_license_of_every_case_must_match():
    cases = corpus(2)
    cases[0]["license"] = "MIT"
    assert "license" in codes(run(cases))


def test_problems_are_capped_but_counted():
    cases = corpus(3, derive=1)
    for case in cases:
        case["license"] = "MIT"
    report = validate_corpus(lambda: iter(cases), max_problems=3)
    assert len(report.problems) == 3
    assert report.by_code["license"] == len(cases)
    assert report.to_dict()["problems_truncated"] is True


def test_the_report_is_json_serializable():
    import json

    json.dumps(run(corpus(2)).to_dict())


def test_each_check_is_reported_on_its_own():
    checks = run(corpus()).to_dict()["checks"]
    assert set(checks) == {
        "syntax",
        "structure",
        "label_realization",
        "replay",
        "provenance",
        "integrity",
    }
    assert all(entry == {"findings": 0, "cases": 0} for entry in checks.values())


def test_a_finding_counts_against_its_check_only():
    cases = corpus()
    broken = copy.deepcopy(cases[0])
    broken["id"] = broken["id"][:-1] + "0"
    broken["files"][0]["content"] += "def broken(:\n"
    checks = run([*cases, finalize_case(broken)]).to_dict()["checks"]
    assert checks["syntax"]["cases"] == 1
    assert checks["replay"] == {"findings": 0, "cases": 0}


def test_human_review_is_counted_apart_from_the_checks():
    cases = corpus()
    report = run(cases).to_dict()
    assert report["human_review"] == {
        "unreviewed": len(cases),
        "human-reviewed": 0,
        "human-rejected": 0,
    }


def test_the_same_scenario_program_may_serve_two_weaknesses_but_not_two_labels():
    """A program judged for CWE-614 and for CWE-1004 is two cases; a label conflict needs one."""
    cases = corpus(2)
    first = next(c for c in cases if c["generation_method"] == "template")
    first["features"]["hash_scheme"] = "semantic-1"
    first = finalize_case(first)
    sibling = copy.deepcopy(first)
    sibling["cwe"] = "CWE-1004"
    sibling["expected"]["status"] = (
        "safe" if first["expected"]["status"] == "vulnerable" else "vulnerable"
    )
    sibling["split_group"] = first["split_group"]
    sibling["provenance"]["unit"] = first["provenance"]["unit"] + "-sibling"
    sibling["pair_id"] = None
    sibling = finalize_case(sibling)
    # the content differs only in the weakness, the structure hash is the same
    assert sibling["structure_hash"] == first["structure_hash"]
    report = run([first, sibling])
    assert not {"duplicate-structure", "duplicate-content", "label-conflict"} & codes(report)


def test_one_program_in_two_splits_is_a_leak_even_for_two_weaknesses():
    cases = corpus(2)
    first = next(c for c in cases if c["generation_method"] == "template")
    first["features"]["hash_scheme"] = "semantic-1"
    first = finalize_case(first)
    sibling = copy.deepcopy(first)
    sibling["cwe"] = "CWE-1004"
    sibling["split"] = "evaluation" if first["split"] != "evaluation" else "development"
    sibling["split_group"] = "g-0123456789abcdef"
    sibling["provenance"]["unit"] = first["provenance"]["unit"] + "-sibling"
    sibling["pair_id"] = None
    sibling = finalize_case(sibling)
    report = run([first, sibling])
    assert "split" in codes(report)
