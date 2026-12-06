import copy
import json
import re
from pathlib import Path

import pytest

from corpus.adapters.tree import export_tree
from corpus.exporters.base import ExportError
from corpus.exporters.jsonl import export_jsonl
from corpus.exporters.manifest import build_manifest, manifest_errors, source_revision
from corpus.hashing import sha256_hex
from corpus.pipelines.config import RunConfig
from corpus.pipelines.generate import generate
from corpus.pipelines.layout import Layout, encode_cases
from corpus.validators.paths import tree_issues

CONFIG = RunConfig(seed=1, limit=24, shard_units=8)
REVISION = {"git": "a" * 40, "dirty": False}


@pytest.fixture(scope="module")
def corpus_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("corpus") / "out"
    generate(CONFIG, out)
    return out


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def read_files(root: Path):
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


# ----------------------------------------------------------------------------- manifest


def test_the_manifest_of_a_jsonl_export_is_valid_and_describes_the_files(corpus_dir, tmp_path):
    manifest = export_jsonl(Layout(corpus_dir), tmp_path / "x", source=REVISION)
    assert manifest_errors(manifest) == []
    on_disk = json.loads((tmp_path / "x" / "manifest.json").read_text())
    assert on_disk == manifest
    for entry in manifest["files"]:
        data = (tmp_path / "x" / entry["path"]).read_bytes()
        assert sha256_hex(data) == entry["sha256"] and len(data) == entry["bytes"]
        assert entry["cases"] == data.count(b"\n")
    assert sum(f["cases"] for f in manifest["files"]) == manifest["counts"]["cases"]


def test_the_manifest_records_versions_configuration_seed_and_counts(corpus_dir, tmp_path):
    manifest = export_jsonl(Layout(corpus_dir), tmp_path / "x", source=REVISION)
    run = Layout(corpus_dir).run()
    assert manifest["config"] == run["config"] == CONFIG.to_dict()
    assert manifest["config_hash"] == run["config_hash"]
    assert manifest["seed"] == 1
    assert manifest["schema_version"] == 1 and manifest["corpus_version"]
    assert manifest["source_revision"] == REVISION
    assert sum(manifest["splits"].values()) == manifest["counts"]["cases"]
    assert sum(manifest["counts"]["by_status"].values()) == manifest["counts"]["cases"]
    assert manifest["counts"]["by_syntax"] == {"passed": manifest["counts"]["cases"]}
    assert manifest["counts"]["human_reviewed"] == 0
    assert manifest["licenses"] == {CONFIG.license: manifest["counts"]["cases"]}
    assert any("held-out" in note for note in manifest["notes"])


def test_a_manifest_missing_a_field_is_invalid(corpus_dir, tmp_path):
    manifest = export_jsonl(Layout(corpus_dir), tmp_path / "x", source=REVISION)
    broken = copy.deepcopy(manifest)
    del broken["files"]
    assert manifest_errors(broken)
    broken = copy.deepcopy(manifest)
    broken["source_revision"]["git"] = "not a revision"
    assert manifest_errors(broken)


def test_the_source_revision_is_a_full_hash_or_unknown(tmp_path):
    revision = source_revision()
    assert set(revision) == {"git", "dirty"}
    assert revision["git"] is None or re.fullmatch(r"[0-9a-f]{40}", revision["git"])
    assert source_revision(tmp_path) == {"git": None, "dirty": None}


# ------------------------------------------------------------------------------- jsonl


def test_jsonl_export_has_one_file_per_split_with_every_case(corpus_dir, tmp_path):
    manifest = export_jsonl(Layout(corpus_dir), tmp_path / "x", source=REVISION)
    exported = []
    for entry in manifest["files"]:
        cases = read_jsonl(tmp_path / "x" / entry["path"])
        split = entry["path"].removeprefix("cases-").removesuffix(".jsonl")
        assert {c["split"] for c in cases} == {split}
        exported += cases
    assert sorted(c["id"] for c in exported) == sorted(
        c["id"] for c in Layout(corpus_dir).iter_cases()
    )


def test_a_split_can_be_selected(corpus_dir, tmp_path):
    manifest = export_jsonl(
        Layout(corpus_dir), tmp_path / "x", splits=("evaluation",), source=REVISION
    )
    assert [f["path"] for f in manifest["files"]] == ["cases-evaluation.jsonl"]
    assert set(manifest["splits"]) == {"evaluation"}


def test_an_unknown_split_and_a_holdout_request_without_the_flag_are_refused(corpus_dir, tmp_path):
    with pytest.raises(ExportError, match="unknown split"):
        export_jsonl(Layout(corpus_dir), tmp_path / "x", splits=("nope",))
    with pytest.raises(ExportError, match="include-holdout"):
        export_jsonl(Layout(corpus_dir), tmp_path / "x", splits=("holdout",))
    assert not (tmp_path / "x").exists()


def test_export_is_reproducible_across_directories(corpus_dir, tmp_path):
    other = tmp_path / "again"
    generate(CONFIG, other)
    export_jsonl(Layout(corpus_dir), tmp_path / "a", source=REVISION)
    export_jsonl(Layout(other), tmp_path / "b", source=REVISION)
    assert read_files(tmp_path / "a") == read_files(tmp_path / "b")


def test_export_does_not_depend_on_the_shard_size(corpus_dir, tmp_path):
    other = tmp_path / "other"
    config = CONFIG.with_overrides(shard_units=5)
    generate(config, other)
    export_jsonl(Layout(corpus_dir), tmp_path / "a", source=REVISION)
    export_jsonl(Layout(other), tmp_path / "b", source=REVISION)
    a, b = read_files(tmp_path / "a"), read_files(tmp_path / "b")
    manifest_a, manifest_b = json.loads(a.pop("manifest.json")), json.loads(b.pop("manifest.json"))
    assert a == b
    assert manifest_a["files"] == manifest_b["files"]
    assert manifest_a["counts"] == manifest_b["counts"]


def test_export_refuses_an_incomplete_corpus(tmp_path):
    out = tmp_path / "c"
    generate(CONFIG, out)
    (out / "shards" / "shard-00001.json").unlink()
    with pytest.raises(ExportError, match="not a complete corpus"):
        export_jsonl(Layout(out), tmp_path / "x")
    assert not (tmp_path / "x").exists()


def test_export_never_writes_into_a_foreign_directory(corpus_dir, tmp_path):
    target = tmp_path / "work"
    target.mkdir()
    (target / "notes.txt").write_text("mine")
    for force in (False, True):
        with pytest.raises(ExportError, match="does not hold an export"):
            export_jsonl(Layout(corpus_dir), target, force=force)
    assert [p.name for p in target.iterdir()] == ["notes.txt"]


def test_an_existing_export_needs_force_and_force_replaces_it(corpus_dir, tmp_path):
    out = tmp_path / "x"
    export_jsonl(Layout(corpus_dir), out, source=REVISION)
    before = read_files(out)
    with pytest.raises(ExportError, match="--force"):
        export_jsonl(Layout(corpus_dir), out)
    assert read_files(out) == before
    export_jsonl(Layout(corpus_dir), out, splits=("evaluation",), force=True, source=REVISION)
    assert sorted(read_files(out)) == ["cases-evaluation.jsonl", "manifest.json"]


def test_a_failed_export_leaves_no_partial_file(corpus_dir, tmp_path, monkeypatch):
    import corpus.exporters.jsonl as jsonl

    def explode(cases):
        for i, case in enumerate(cases):
            if i == 5:
                raise RuntimeError("boom")
            yield case

    real = jsonl.selected_cases
    monkeypatch.setattr(jsonl, "selected_cases", lambda *a: explode(real(*a)))
    with pytest.raises(RuntimeError):
        export_jsonl(Layout(corpus_dir), tmp_path / "x")
    assert list((tmp_path / "x").iterdir()) == []


def test_holdout_cases_are_exported_only_when_asked(tmp_path):
    out = tmp_path / "c"
    generate(CONFIG.with_overrides(holdout_ratio=0.5), out, holdout_key=b"k" * 32)
    layout = Layout(out)
    public = export_jsonl(layout, tmp_path / "p", source=REVISION)
    assert "holdout" not in public["splits"] and not public["holdout"]["included"]
    everything = export_jsonl(layout, tmp_path / "h", include_holdout=True, source=REVISION)
    assert "holdout" in everything["splits"] and everything["holdout"]["included"]
    assert everything["holdout"]["key_id"] == layout.run()["holdout_key_id"]
    assert b"k" * 32 not in b"".join(read_files(tmp_path / "h").values())


# -------------------------------------------------------------------------------- tree


def test_the_tree_holds_the_code_of_each_case_and_nothing_else(corpus_dir, tmp_path):
    manifest = export_tree(Layout(corpus_dir), tmp_path / "t", source=REVISION)
    assert manifest["format"] == "tree" and manifest_errors(manifest) == []
    cases = list(Layout(corpus_dir).iter_cases())
    for case in cases:
        for file in case["files"]:
            path = tmp_path / "t" / "cases" / case["id"] / file["path"]
            assert path.read_text() == file["content"]
    on_disk = {p.name for p in (tmp_path / "t" / "cases").iterdir()}
    assert on_disk == {c["id"] for c in cases}
    assert tree_issues(tmp_path / "t") == []


def test_the_tree_does_not_leak_expectations_into_what_a_tool_reads(corpus_dir, tmp_path):
    export_tree(Layout(corpus_dir), tmp_path / "t", source=REVISION)
    sources = "".join(p.read_text() for p in (tmp_path / "t" / "cases").rglob("*") if p.is_file())
    assert not re.search(r"vulnerable|expected|CWE-", sources)
    for record in read_jsonl(tmp_path / "t" / "index.jsonl"):
        assert set(record) == {
            "id",
            "language",
            "language_version",
            "framework",
            "entrypoints",
            "files",
        }
    # the id is opaque hex, so only the file paths below it are checked
    paths = [
        "/".join(p.relative_to(tmp_path / "t" / "cases").parts[1:])
        for p in (tmp_path / "t" / "cases").rglob("*")
        if p.is_file()
    ]
    assert not any(re.search(r"vuln|safe|bad|good", p) for p in paths)


def test_expectations_match_the_cases_and_stay_separate(corpus_dir, tmp_path):
    export_tree(Layout(corpus_dir), tmp_path / "t", source=REVISION)
    by_id = {c["id"]: c for c in Layout(corpus_dir).iter_cases()}
    records = read_jsonl(tmp_path / "t" / "expectations.jsonl")
    assert len(records) == len(by_id)
    for record in records:
        case = by_id[record["id"]]
        assert record["status"] == case["expected"]["status"]
        assert record["locations"] == case["locations"]
        assert record["split"] == case["split"]
        assert record["cwe"] == case["cwe"]


def test_the_tree_export_is_reproducible(corpus_dir, tmp_path):
    export_tree(Layout(corpus_dir), tmp_path / "a", source=REVISION)
    export_tree(Layout(corpus_dir), tmp_path / "b", source=REVISION)
    assert read_files(tmp_path / "a") == read_files(tmp_path / "b")


def test_a_case_path_that_leaves_the_tree_is_refused_and_nothing_is_left(tmp_path):
    out = tmp_path / "c"
    generate(CONFIG, out)
    layout = Layout(out)
    shard = out / "shards" / "shard-00000.jsonl"
    cases = read_jsonl(shard)
    cases[3]["files"][0]["path"] = "../../escape.py"
    shard.write_bytes(encode_cases(cases))
    meta = out / "shards" / "shard-00000.json"
    info = json.loads(meta.read_text())
    info["sha256"], info["bytes"] = sha256_hex(shard.read_bytes()), len(shard.read_bytes())
    meta.write_text(json.dumps(info))
    with pytest.raises(ExportError, match="path"):
        export_tree(layout, tmp_path / "t")
    assert not (tmp_path / "escape.py").exists()
    assert not (tmp_path / "t" / "cases").exists()
    assert not (tmp_path / "t" / "manifest.json").exists()


def test_export_manifest_for_the_corpus_itself_lists_the_shards(corpus_dir):
    from corpus.pipelines.stats import compute_stats

    layout = Layout(corpus_dir)
    files = [
        {
            "path": f"shards/shard-{s.index:05d}.jsonl",
            "sha256": s.sha256,
            "bytes": s.bytes,
            "cases": s.cases,
        }
        for s in layout.shard_files()
    ]
    manifest = build_manifest(
        layout,
        kind="corpus",
        format="shards",
        stats=compute_stats(layout.iter_cases()),
        files=files,
        source=REVISION,
    )
    assert manifest_errors(manifest) == []
    assert sum(f["cases"] for f in manifest["files"]) == manifest["counts"]["cases"]


def test_manifests_state_the_license_of_every_case(corpus_dir, tmp_path):
    for exporter, name in ((export_jsonl, "j"), (export_tree, "t")):
        manifest = exporter(Layout(corpus_dir), tmp_path / name, source=REVISION)
        assert manifest["licenses"] == {"Apache-2.0": manifest["counts"]["cases"]}
