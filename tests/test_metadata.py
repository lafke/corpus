"""Evaluation metadata: complete, joined to the tree export, and kept out of what a tool reads."""

import copy
import json
from pathlib import Path

import pytest

from corpus.adapters.metadata import FIELDS, METADATA_FILE, export_metadata
from corpus.adapters.tree import export_tree, index_record
from corpus.exporters.base import ExportError
from corpus.pipelines.config import RunConfig
from corpus.pipelines.generate import generate
from corpus.pipelines.layout import Layout
from corpus.validators.leakage import index_leaks, source_leaks

CONFIG = RunConfig(
    seed=2, limit=24, shard_units=8, generator="scenario", language="python", derive=1
)


@pytest.fixture(scope="module")
def corpus_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("meta") / "corpus"
    generate(CONFIG, out)
    return out


def records(path: Path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_the_metadata_has_every_field_for_every_case(corpus_dir, tmp_path):
    manifest = export_metadata(Layout(corpus_dir), tmp_path / "meta")
    rows = records(tmp_path / "meta" / METADATA_FILE)
    cases = list(Layout(corpus_dir).iter_cases())
    assert [r["id"] for r in rows] == [c["id"] for c in cases]
    assert all(set(r) == set(FIELDS) for r in rows)
    assert manifest["format"] == "metadata" and manifest["counts"]["cases"] == len(cases)
    assert manifest["files"][0]["cases"] == len(cases)


def test_the_metadata_joins_to_the_tree_export(corpus_dir, tmp_path):
    tree = export_tree(Layout(corpus_dir), tmp_path / "tree")
    meta = export_metadata(Layout(corpus_dir), tmp_path / "meta")
    assert tree["config_hash"] == meta["config_hash"]
    by_id = {r["id"]: r for r in records(tmp_path / "meta" / METADATA_FILE)}
    for index in records(tmp_path / "tree" / "index.jsonl"):
        assert index["id"] in by_id
        assert by_id[index["id"]]["language"] == index["language"]
    assert set(by_id) == {i["id"] for i in records(tmp_path / "tree" / "index.jsonl")}


def test_the_metadata_never_enters_the_tree_export(corpus_dir, tmp_path):
    export_tree(Layout(corpus_dir), tmp_path / "tree")
    names = {p.relative_to(tmp_path / "tree").parts[0] for p in (tmp_path / "tree").rglob("*")}
    assert names == {"cases", "index.jsonl", "expectations.jsonl", "manifest.json"}


def test_the_axes_describe_the_case(corpus_dir, tmp_path):
    export_metadata(Layout(corpus_dir), tmp_path / "meta")
    rows = {r["id"]: r for r in records(tmp_path / "meta" / METADATA_FILE)}
    cases = list(Layout(corpus_dir).iter_cases())
    for case in cases:
        row = rows[case["id"]]
        assert row["label"] == case["expected"]["status"]
        assert row["project_structure"] == case["features"]["layout"]
        assert row["transformation"] == [s["rule"] for s in case["transformations"]]
        assert row["generation"] == case["generation_method"]
        technique = case["features"]["technique"]
        assert row["hard_negative_category"] == (None if technique == "mitigation" else technique)
        assert row["unknown_reason"] == case["features"].get("unknown_reason")
    assert any(r["transformation"] for r in rows.values())
    assert {r["review_status"] for r in rows.values()} == {"unreviewed"}


def test_the_export_is_deterministic(corpus_dir, tmp_path):
    first = export_metadata(Layout(corpus_dir), tmp_path / "a")
    second = export_metadata(Layout(corpus_dir), tmp_path / "b")
    assert first["files"] == second["files"]
    assert (tmp_path / "a" / METADATA_FILE).read_bytes() == (
        tmp_path / "b" / METADATA_FILE
    ).read_bytes()


def test_holdout_is_refused_unless_asked_for(corpus_dir, tmp_path):
    with pytest.raises(ExportError, match="holdout"):
        export_metadata(Layout(corpus_dir), tmp_path / "x", splits=("holdout",))


def test_an_existing_export_is_not_replaced_without_force(corpus_dir, tmp_path):
    export_metadata(Layout(corpus_dir), tmp_path / "meta")
    with pytest.raises(ExportError, match="--force"):
        export_metadata(Layout(corpus_dir), tmp_path / "meta")
    export_metadata(Layout(corpus_dir), tmp_path / "meta", force=True)


# ------------------------------------------------------------------------------------ leakage


def a_case(corpus_dir):
    return next(c for c in Layout(corpus_dir).iter_cases() if c["expected"]["status"] == "safe")


def test_the_generated_cases_do_not_carry_their_label(corpus_dir):
    for case in Layout(corpus_dir).iter_cases():
        assert not source_leaks(case), case["id"]
        assert not index_leaks(index_record(case)), case["id"]


@pytest.mark.parametrize("text", ["# CWE-89", "# decoy-sink", "x = 'vulnerable'", "# CWE_22"])
def test_a_label_in_a_file_is_found(corpus_dir, text):
    case = copy.deepcopy(a_case(corpus_dir))
    case["features"]["technique"] = "decoy-sink"
    case["files"][0]["content"] += "\n" + text + "\n"
    assert source_leaks(case)


def test_a_label_in_a_path_is_found(corpus_dir):
    case = copy.deepcopy(a_case(corpus_dir))
    case["files"][0]["path"] = case["cwe"] + ".py"
    assert source_leaks(case)


def test_a_label_key_in_the_index_is_found(corpus_dir):
    record = index_record(a_case(corpus_dir))
    assert not index_leaks(record)
    assert index_leaks({**record, "status": "safe"})


def test_the_tree_export_refuses_a_case_that_leaks(corpus_dir, tmp_path, monkeypatch):
    from corpus.adapters import tree

    leaky = copy.deepcopy(a_case(corpus_dir))
    leaky["files"][0]["content"] += "\n# CWE-1\n"
    monkeypatch.setattr(tree, "selected_cases", lambda *a, **k: iter([leaky]))
    with pytest.raises(ExportError, match="leaks"):
        export_tree(Layout(corpus_dir), tmp_path / "tree")


def test_the_premise_and_limits_of_a_label_come_from_the_catalog(corpus_dir, tmp_path):
    from corpus.generators.scenario.catalog import CATALOG

    export_metadata(Layout(corpus_dir), tmp_path / "meta")
    rows = {r["id"]: r for r in records(tmp_path / "meta" / METADATA_FILE)}
    for case in Layout(corpus_dir).iter_cases():
        row = rows[case["id"]]
        assert row["weakness_premise"] == CATALOG[case["cwe"]].condition
        assert row["label_limits"] == CATALOG[case["cwe"]].limits
        assert row["label_detail"] == case["verification"]["label_basis"]["detail"]
