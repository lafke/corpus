import copy
import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from corpus.hashing import canonical_json, content_hash
from corpus.schema.case import (
    DEFAULT_LICENSE,
    SCHEMA_VERSION,
    finalize_case,
    schema_errors,
)
from tests.factories import draft_case, make_case


def test_finalized_case_satisfies_the_schema():
    assert schema_errors(make_case()) == []


def test_finalize_fills_digests_and_a_stable_id():
    first = make_case()
    second = make_case()
    assert first["id"] == second["id"]
    assert first["id"].startswith("c-")
    assert first["content_hash"] == content_hash(first["files"])
    assert first["files"][0]["sha256"]
    assert len(first["structure_hash"]) == 64


def test_id_does_not_contain_the_label_or_the_weakness_name():
    case = make_case()
    for word in ("vulnerable", "safe", "sql", "89"):
        assert word not in case["id"]


def test_default_license_is_the_undecided_placeholder():
    assert DEFAULT_LICENSE == "LicenseRef-Lafke-Corpus-Undecided"
    assert make_case()["license"] == DEFAULT_LICENSE


def test_schema_version_is_one():
    assert SCHEMA_VERSION == 1
    case = make_case()
    case["schema_version"] = 2
    assert schema_errors(case)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.pop("pair_id"),
        lambda c: c.pop("expected"),
        lambda c: c.__setitem__("extra_field", 1),
        lambda c: c["expected"].__setitem__("status", "maybe"),
        lambda c: c.__setitem__("cwe", "89"),
        lambda c: c.__setitem__("split", "training"),
        lambda c: c.__setitem__("review_status", "reviewed"),
        lambda c: c["files"].clear(),
        lambda c: c["locations"][0].__setitem__("start_line", 0),
        lambda c: c.__setitem__("content_hash", "xyz"),
        lambda c: c["verification"].__setitem__("syntax", "ok"),
        lambda c: c["verification"]["label_basis"].__setitem__("method", "static-analysis"),
        lambda c: c.__setitem__("license", "not a license"),
        lambda c: c.__setitem__("seed", "42"),
    ],
)
def test_schema_rejects_malformed_records(mutate):
    case = make_case()
    mutate(case)
    assert schema_errors(case)


def test_schema_accepts_all_three_expected_states():
    for status in ("vulnerable", "safe", "unknown"):
        case = make_case(expected={"status": status, "locations": ["sink"]})
        assert schema_errors(case) == []


def test_canonical_json_ignores_key_order():
    a = {"b": 1, "a": [1, 2, {"d": 1, "c": 2}]}
    b = {"a": [1, 2, {"c": 2, "d": 1}], "b": 1}
    assert canonical_json(a) == canonical_json(b)
    assert json.loads(canonical_json(a)) == a


@given(
    st.dictionaries(
        st.from_regex(r"[a-z]{1,8}\.py", fullmatch=True),
        st.text(max_size=40),
        min_size=1,
        max_size=5,
    )
)
def test_content_hash_ignores_file_order(contents):
    files = [{"path": path, "content": text} for path, text in contents.items()]
    shuffled = list(reversed(files))
    assert content_hash(files) == content_hash(shuffled)


def test_content_hash_changes_with_content_and_path():
    base = [{"path": "a.py", "content": "x = 1\n"}]
    assert content_hash(base) != content_hash([{"path": "a.py", "content": "x = 2\n"}])
    assert content_hash(base) != content_hash([{"path": "b.py", "content": "x = 1\n"}])


def test_finalize_does_not_mutate_its_input():
    draft = draft_case()
    snapshot = copy.deepcopy(draft)
    finalize_case(draft)
    assert draft == snapshot


def test_an_unknown_top_level_field_is_rejected_so_readers_notice_a_new_version():
    case = finalize_case(draft_case())
    case["verdict_from_tool"] = "vulnerable"
    assert any("verdict_from_tool" in error for error in schema_errors(case))


def test_the_committed_samples_satisfy_schema_version_one():
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "samples" / "cases.jsonl"
    cases = [json.loads(line) for line in path.read_text().splitlines()]
    assert cases and all(schema_errors(case) == [] for case in cases)
    assert {case["schema_version"] for case in cases} == {1}
