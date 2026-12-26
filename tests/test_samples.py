import json
from pathlib import Path

from corpus.pipelines.config import load_suite
from corpus.pipelines.generate import generate
from corpus.pipelines.layout import Layout
from corpus.validators.corpus import validate_corpus

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def sample_cases():
    return [json.loads(line) for line in (SAMPLES / "cases.jsonl").read_text().splitlines()]


def test_the_committed_samples_are_what_the_generator_produces(tmp_path):
    """If this fails after an intended generator change, run go run scripts/corpus.go samples."""
    generate(load_suite(str(SAMPLES / "suite.toml")), tmp_path / "c")
    fresh = "".join(
        p.read_text() for p in sorted((tmp_path / "c" / "shards").glob("shard-*.jsonl"))
    )
    assert fresh == (SAMPLES / "cases.jsonl").read_text()


def test_the_samples_pass_every_check():
    cases = sample_cases()
    report = validate_corpus(lambda: iter(cases))
    assert report.ok, report.problems[:3]


def test_the_samples_hold_no_holdout_and_no_reviewed_case():
    cases = sample_cases()
    assert cases
    assert all(c["split"] != "holdout" for c in cases)
    assert all(c["review_status"] == "unreviewed" for c in cases)


def test_the_samples_show_a_pair_a_derived_case_and_an_undetermined_case():
    cases = sample_cases()
    assert {"vulnerable", "safe", "unknown"} <= {c["expected"]["status"] for c in cases}
    assert any(c["generation_method"] == "transformation" for c in cases)
    assert any(len(c["files"]) > 1 for c in cases)


def test_nothing_but_samples_is_committed_as_generated_data():
    root = SAMPLES.parent
    assert Layout(root).problems()  # the repository root is not a corpus directory
    assert not (root / "shards").exists()
