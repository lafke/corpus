import copy

import pytest

from corpus.schema.case import finalize_case
from corpus.validators.record import case_issues
from tests.factories import draft_case


def verified(**overrides):
    base = draft_case(**overrides)
    base["verification"] = {**base["verification"], "syntax": "passed", "structure": "passed"}
    return finalize_case(base)


def codes(case, **kwargs):
    return {issue.code for issue in case_issues(case, **kwargs)}


def verification(method="construction", human_review=None):
    return {
        "label_basis": {"method": method, "detail": ""},
        "syntax": "passed",
        "structure": "passed",
        "human_review": human_review,
    }


def test_a_well_formed_case_has_no_issue():
    assert case_issues(verified()) == []


def test_schema_violations_are_reported_and_stop_further_checks():
    case = verified()
    del case["expected"]
    assert codes(case) == {"schema"}


def test_tampered_content_is_detected_through_the_digests():
    case = verified()
    case["files"][0]["content"] += "# edit\n"
    assert {"file-digest", "content-hash", "id"} <= codes(case)


def test_tampered_structure_hash_is_detected():
    case = verified()
    case["structure_hash"] = "0" * 64
    assert "structure-hash" in codes(case)


def test_a_syntax_error_is_reported():
    case = verified(files=[{"path": "app.py", "content": "def broken(:\n"}])
    assert "syntax" in codes(case)


def test_duplicate_paths_differing_only_in_case_are_rejected():
    files = [
        {"path": "app.py", "content": "x = 1\n"},
        {"path": "App.py", "content": "y = 1\n"},
    ]
    assert "path-duplicate" in codes(verified(files=files))


def test_a_location_must_exist_in_the_files():
    case = verified()
    case["locations"][1]["file"] = "other.py"
    assert "location" in codes(case)


def test_a_location_must_lie_inside_its_file():
    case = verified()
    case["locations"][1]["start_line"] = 400
    case["locations"][1]["end_line"] = 401
    assert "location" in codes(case)


def test_a_location_range_must_not_be_reversed():
    case = verified()
    case["locations"][1]["start_line"] = 11
    case["locations"][1]["end_line"] = 9
    assert "location" in codes(case)


def test_expected_locations_must_name_known_locations():
    case = verified(expected={"status": "vulnerable", "locations": ["nowhere"]})
    assert "expected-location" in codes(case)


def test_an_entrypoint_must_name_an_existing_file():
    case = verified(entrypoints=[{"file": "gone.py", "function": "f", "kind": "http-handler"}])
    assert "entrypoint" in codes(case)


def test_vulnerable_and_safe_cases_need_a_pair_and_unknown_must_not_have_one():
    assert "pair" in codes(verified(pair_id=None))
    unknown = verified(
        expected={"status": "unknown", "locations": ["sink"]},
        verification=verification("undetermined"),
    )
    assert "pair" in codes(unknown)


def test_label_basis_must_match_the_status_and_generation_method():
    assert "label-basis" in codes(verified(verification=verification("undetermined")))


def test_template_cases_have_no_parent_and_derived_cases_need_one():
    assert "lineage" in codes(verified(parent_id="c-" + "a" * 20))
    derived = verified(
        generation_method="transformation",
        verification=verification("preserved-by-transformation"),
    )
    assert "lineage" in codes(derived)


def test_mitigation_feature_must_agree_with_the_status():
    case = verified()
    case["features"]["mitigation"] = "escaped"
    assert "label-feature" in codes(finalize_case(case))


def test_human_review_requires_a_recorded_reviewer():
    assert "review" in codes(verified(review_status="human-reviewed"))
    recorded = {"reviewer": "someone", "reviewed_on": "2026-01-01"}
    assert "review" in codes(verified(verification=verification(human_review=recorded)))


def test_a_recorded_reviewer_makes_human_review_consistent():
    recorded = {"reviewer": "a person", "reviewed_on": "2026-01-01"}
    case = verified(
        review_status="human-reviewed", verification=verification(human_review=recorded)
    )
    assert case_issues(case) == []


def test_license_must_match_the_configured_license():
    case = verified(license="MIT")
    assert "license" in codes(case)
    assert "license" not in codes(case, expected_license="MIT")


def test_a_provenance_source_with_a_license_is_accepted():
    provenance = copy.deepcopy(draft_case()["provenance"])
    provenance["sources"] = [{"name": "somewhere", "license": "MIT"}]
    assert case_issues(verified(provenance=provenance)) == []


def test_unverified_states_are_reported_when_verification_is_required():
    case = finalize_case(draft_case())
    assert "unverified" in codes(case)
    assert "unverified" not in codes(case, require_verified=False)


def test_secrets_in_files_are_reported():
    token = "".join(["AKIA", "ABCDEFGHIJKLMNOP"])
    source = f'key = "{token}"\n'
    assert "secret" in codes(verified(files=[{"path": "app.py", "content": source}]))


def test_label_hints_are_reported():
    assert "hint" in codes(verified(files=[{"path": "safe_app.py", "content": "x = 1\n"}]))


@pytest.mark.parametrize("seed", [1, 2**40])
def test_any_integer_seed_is_accepted(seed):
    assert case_issues(verified(seed=seed)) == []
