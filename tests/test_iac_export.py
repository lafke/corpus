"""The infrastructure fixtures as a tree export: deterministic, hashed, with expected locations."""

import json

import pytest

from corpus.cli import main
from corpus.iac.export import EXPORT_FILES, export_issues, export_tree, files_digest
from corpus.iac.generate import generate_cases

CASES = generate_cases()
#: The digest of the export of this catalog. A change of the catalog moves it on purpose: update
#: it in the commit that changes the catalog.
PIN = "413482265e9ba3d274c6abb240781460342a48e07f5b7c42cfa6effb670c1daa"


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_the_export_is_reproducible_and_pinned(tmp_path):
    first = export_tree(tmp_path / "a")
    second = export_tree(tmp_path / "b")
    assert first == second
    assert files_digest(first["files"]) == first["files_digest"] == PIN
    for name in EXPORT_FILES:
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()


def test_the_tree_holds_the_files_of_each_case_and_nothing_else(tmp_path):
    manifest = export_tree(tmp_path / "t")
    names = {p.relative_to(tmp_path / "t").parts[0] for p in (tmp_path / "t").rglob("*")}
    assert names == {"cases", "index.jsonl", "expectations.jsonl", "manifest.json"}
    listed = {f["path"] for f in manifest["files"]}
    for case in CASES:
        for file in case["files"]:
            assert f"cases/{case['id']}/{file['path']}" in listed
            written = (tmp_path / "t" / "cases" / case["id"] / file["path"]).read_text()
            assert written == file["content"]


def test_the_index_has_no_label(tmp_path):
    export_tree(tmp_path / "t")
    for record in rows(tmp_path / "t" / "index.jsonl"):
        assert set(record) == {"id", "format", "files"}


def test_a_vulnerable_case_expects_its_setting_and_a_safe_case_its_whole_files(tmp_path):
    export_tree(tmp_path / "t")
    by_id = {c["id"]: c for c in CASES}
    for record in rows(tmp_path / "t" / "expectations.jsonl"):
        case = by_id[record["id"]]
        spots = {loc["id"]: loc for loc in record["locations"]}
        assert record["status"] == case["status"] and record["rule"] == case["rule"]
        if case["status"] == "vulnerable":
            assert record["expected_locations"] == ["setting"]
            assert spots["setting"]["start_line"] == case["location"]["line"]
            assert spots["setting"]["file"] == case["location"]["file"]
        elif case["status"] == "safe":
            sizes = {f["path"]: len(f["content"].split("\n")) for f in case["files"]}
            assert len(record["expected_locations"]) == len(case["files"])
            for spot in spots.values():
                assert (spot["start_line"], spot["end_line"]) == (1, sizes[spot["file"]])
        else:
            assert record["expected_locations"] == [] and record["locations"] == []


def test_a_rule_stays_in_one_split_and_no_case_is_marked_reviewed(tmp_path):
    export_tree(tmp_path / "t")
    splits = {}
    for record in rows(tmp_path / "t" / "expectations.jsonl"):
        splits.setdefault(record["rule"], set()).add(record["split"])
        assert record["review_status"] == "unreviewed"
    assert all(len(s) == 1 for s in splits.values())


def test_a_valid_export_has_no_issues(tmp_path):
    export_tree(tmp_path / "t")
    assert export_issues(tmp_path / "t") == []


def test_a_changed_file_is_reported(tmp_path):
    export_tree(tmp_path / "t")
    target = next(p for p in (tmp_path / "t" / "cases").rglob("*.*") if p.is_file())
    target.write_text(target.read_text() + "\n# edited\n")
    assert any(i.code == "manifest" for i in export_issues(tmp_path / "t"))


def test_a_file_outside_the_manifest_is_reported(tmp_path):
    export_tree(tmp_path / "t")
    (tmp_path / "t" / "extra.txt").write_text("x")
    assert any("extra.txt" in i.message for i in export_issues(tmp_path / "t"))


def test_an_expectation_that_differs_from_the_files_is_reported(tmp_path):
    export_tree(tmp_path / "t")
    path = tmp_path / "t" / "expectations.jsonl"
    lines = path.read_text().splitlines()
    first = json.loads(lines[0])
    first["status"] = "safe" if first["status"] != "safe" else "vulnerable"
    lines[0] = json.dumps(first, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    codes = {i.code for i in export_issues(tmp_path / "t")}
    assert codes & {"manifest", "label-realization"}


def test_an_existing_directory_is_not_overwritten(tmp_path):
    export_tree(tmp_path / "t")
    with pytest.raises(FileExistsError):
        export_tree(tmp_path / "t")


def test_the_command_line_exports_and_checks(tmp_path, capsys):
    out = tmp_path / "iac"
    assert main(["iac", "export", "--out", str(out), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["counts"]["cases"] == len(CASES)
    assert main(["iac", "validate", str(out)]) == 0
    assert main(["iac", "export", "--out", str(out)]) == 2
