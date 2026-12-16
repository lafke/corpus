"""Infrastructure and configuration fixtures: their labels, records and command line."""

import json
from collections import Counter

import pytest

from corpus.cli import main
from corpus.iac.catalog import RULES
from corpus.iac.generate import generate_cases, write_suite
from corpus.iac.readers import judge
from corpus.iac.validate import case_issues, read_cases, suite_issues

CASES = generate_cases()
FORMATS = ("compose", "dockerfile", "github-actions", "kubernetes", "terraform")


def test_every_format_has_rules_with_all_of_their_members():
    assert sorted({r.format for r in RULES}) == list(FORMATS)
    for rule in RULES:
        assert rule.pairs, rule.name
        assert rule.cwe.startswith("CWE-") and rule.condition and rule.limits


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c['rule']}/{c['variant']}/{c['status']}")
def test_the_label_is_what_the_files_say(case):
    assert case_issues(case) == []
    assert judge(case["rule"], case["format"], case["files"]) == case["status"]


def test_pairs_are_complete_and_their_members_differ():
    pairs: dict[str, list] = {}
    for case in CASES:
        if case["pair_id"]:
            pairs.setdefault(case["pair_id"], []).append(case)
    for members in pairs.values():
        assert sorted(c["status"] for c in members) == ["safe", "vulnerable"]
        assert len({c["content_hash"] for c in members}) == 2


def test_no_case_is_repeated_or_claims_a_review():
    assert max(Counter(c["content_hash"] for c in CASES).values()) == 1
    assert max(Counter(c["id"] for c in CASES).values()) == 1
    assert {c["review_status"] for c in CASES} == {"unreviewed"}
    assert all(
        c["label_basis"] == ("undetermined" if c["status"] == "unknown" else "construction")
        for c in CASES
    )


def test_a_rule_stays_in_one_split():
    splits: dict[str, set] = {}
    for case in CASES:
        splits.setdefault(case["rule"], set()).add(case["split"])
    assert all(len(found) == 1 for found in splits.values())


def test_a_combination_of_settings_decides_the_label():
    """Each half alone is safe: only the two together expose the database."""
    exposed = {c["variant"]: c for c in CASES if c["rule"] == "compose-open-database"}
    assert exposed["published-trust"]["status"] == "vulnerable"
    assert exposed["published-password"]["status"] == "safe"
    assert exposed["loopback-trust"]["status"] == "safe"


def test_a_wrong_label_is_reported():
    case = dict(CASES[0], status="safe" if CASES[0]["status"] == "vulnerable" else "vulnerable")
    assert any(issue.code == "label-realization" for issue in case_issues(case))


def test_broken_syntax_is_reported():
    case = next(c for c in CASES if c["format"] == "kubernetes")
    broken = dict(case, files=[dict(case["files"][0], content="a: [unclosed\n")])
    assert any(issue.code == "syntax" for issue in case_issues(broken))


def test_the_suite_is_written_reproducibly_and_validates(tmp_path):
    write_suite(tmp_path / "a")
    write_suite(tmp_path / "b")
    for name in ("cases.jsonl", "manifest.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    assert len(read_cases(tmp_path / "a")) == len(CASES)
    assert suite_issues(tmp_path / "a") == []


def test_a_changed_file_of_a_suite_is_reported(tmp_path):
    write_suite(tmp_path / "out")
    data = tmp_path / "out" / "cases.jsonl"
    data.write_text("".join(data.read_text().splitlines(keepends=True)[1:]))
    assert any(issue.code == "manifest" for issue in suite_issues(tmp_path / "out"))


def test_the_command_line_writes_and_checks_a_suite(tmp_path, capsys):
    out = tmp_path / "iac"
    assert main(["iac", "generate", "--out", str(out), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["cases"] == len(CASES)
    assert main(["iac", "validate", str(out)]) == 0
    assert main(["iac", "generate", "--out", str(out)]) == 2
