"""Scenario corpora through the pipeline: reproducible, resumable, verified and exportable."""

import filecmp
import json

import pytest

from corpus.adapters.tree import export_tree
from corpus.exporters.jsonl import export_jsonl
from corpus.generators.scenario import DIALECTS
from corpus.pipelines import generate as gen
from corpus.pipelines.config import ConfigError, RunConfig, config_hash
from corpus.pipelines.generate import generate
from corpus.pipelines.layout import Layout
from corpus.validators.corpus import validate_corpus

REVISION = {"git": "a" * 40, "dirty": False}
SMALL = RunConfig(generator="scenario", seed=1, limit=16, shard_units=4)


def same_tree(a, b) -> bool:
    comparison = filecmp.dircmp(a, b, ignore=["timing.json", ".lock"])
    if comparison.left_only or comparison.right_only or comparison.diff_files:
        return False
    return all(same_tree(a / name, b / name) for name in comparison.common_dirs)


def report_of(root):
    return validate_corpus(lambda: Layout(root).iter_cases())


@pytest.fixture(scope="module")
def corpus_dir(tmp_path_factory):
    root = tmp_path_factory.mktemp("scenario") / "out"
    generate(SMALL, root)
    return root


@pytest.mark.parametrize("language", sorted(DIALECTS))
def test_a_corpus_of_each_language_validates(tmp_path, language):
    config = RunConfig(language=language, generator="scenario", seed=2, limit=12)
    generate(config, tmp_path / "out")
    report = report_of(tmp_path / "out")
    assert report.ok, report.problems[:5]


def test_the_number_of_workers_does_not_change_the_output(corpus_dir, tmp_path):
    generate(SMALL, tmp_path / "parallel", workers=3)
    assert same_tree(corpus_dir, tmp_path / "parallel")


def test_an_interrupted_run_resumes_to_the_same_result(corpus_dir, tmp_path, monkeypatch):
    real, calls = gen.process_shard, []

    def limited(config_json, key, index):
        if len(calls) >= 2:
            raise RuntimeError("interrupted")
        calls.append(index)
        return real(config_json, key, index)

    monkeypatch.setattr(gen, "process_shard", limited)
    with pytest.raises(RuntimeError):
        generate(SMALL, tmp_path / "out")
    monkeypatch.undo()
    assert generate(SMALL, tmp_path / "out", resume=True).shards_reused == 2
    assert same_tree(corpus_dir, tmp_path / "out")


def test_exports_are_written_with_project_files(corpus_dir, tmp_path):
    export_jsonl(Layout(corpus_dir), tmp_path / "jsonl", source=REVISION)
    manifest = export_tree(Layout(corpus_dir), tmp_path / "tree", source=REVISION)
    lines = [
        line
        for path in sorted((tmp_path / "jsonl").rglob("*.jsonl"))
        for line in path.read_text().splitlines()
        if "files" in json.loads(line)
    ]
    assert lines
    assert manifest["format"] == "tree"


def test_private_holdout_cases_are_not_exported(tmp_path):
    config = SMALL.with_overrides(limit=40, holdout_ratio=0.3)
    generate(config, tmp_path / "out", holdout_key=b"k" * 32)
    layout = Layout(tmp_path / "out")
    public = {c["id"] for c in layout.iter_cases()}
    held = {c["id"] for c in layout.iter_cases(holdout=True)} - public
    assert held
    export_jsonl(layout, tmp_path / "jsonl", source=REVISION)
    text = "".join(p.read_text() for p in (tmp_path / "jsonl").rglob("*") if p.is_file())
    assert not any(case_id in text for case_id in held)


def test_axis_filters_narrow_the_space():
    narrowed = SMALL.with_overrides(flows=("closure",), limit=4)
    assert narrowed.space().size < SMALL.space().size
    assert all(narrowed.space().spec_at(i, 1).flow == "closure" for i in range(4))
    assert config_hash(narrowed, None) != config_hash(SMALL, None)


def test_a_channel_that_a_language_lacks_is_left_out_beside_one_it_has():
    config = SMALL.with_overrides(language="tsx", channels=("query", "json"), limit=4)
    assert {config.space().spec_at(i, 1).channel for i in range(4)} == {"query"}


@pytest.mark.parametrize("channels", [("json",), ("query", "qeury")])
def test_a_channel_selection_with_nothing_or_a_typo_is_refused(channels):
    with pytest.raises(ConfigError, match="unknown channel"):
        SMALL.with_overrides(language="tsx", channels=channels, limit=4)


def test_axis_filters_need_the_scenario_generator():
    with pytest.raises(ConfigError, match="scenario"):
        RunConfig(flows=("closure",))


def test_the_classic_configuration_does_not_name_the_new_settings():
    assert not {"generator", "flows", "layouts"} & set(RunConfig().to_dict())
