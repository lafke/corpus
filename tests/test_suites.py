"""The built-in suites load, fit every language and keep their purpose."""

import json

import pytest

from corpus.cli import main
from corpus.generators.scenario import DIALECTS
from corpus.generators.scenario.space import INTERPROCEDURAL
from corpus.generators.scenario.techniques import HARD_NEGATIVES
from corpus.pipelines.config import load_suite

PURPOSES = (
    "smoke",
    "comprehensive",
    "hard-negative",
    "interprocedural",
    "cross-file",
    "framework",
    "regression",
    "stress",
    "evaluation",
)
#: TSX renders in one component, so it has no project layouts.
FILTERED = [
    (s, lang) for s in PURPOSES for lang in sorted(DIALECTS) if (s, lang) != ("cross-file", "tsx")
]


@pytest.mark.parametrize(("suite", "language"), FILTERED)
def test_each_purpose_fits_each_language(suite, language):
    config = load_suite(suite).with_overrides(language=language)
    assert config.generator == "scenario"
    assert config.limit <= config.space().size


@pytest.mark.parametrize("language", ["csharp", "java", "kotlin", "ruby", "tsx"])
def test_the_new_languages_have_a_default_suite(language):
    config = load_suite(language)
    assert (config.language, config.generator) == (language, "scenario")


def specs(suite, count=40):
    config = load_suite(suite)
    space = config.space()
    return [space.spec_at(k, config.seed) for k in range(count)]


def test_the_suites_select_what_they_name():
    assert {s.safe_kind for s in specs("hard-negative")} <= set(HARD_NEGATIVES)
    assert {s.flow for s in specs("interprocedural")} <= set(INTERPROCEDURAL)
    assert {s.layout for s in specs("cross-file")} <= {"service", "layered"}
    assert {s.channel for s in specs("framework")} <= {"query", "json", "header"}


def test_evaluation_keeps_a_generation_family_in_one_split():
    config = load_suite("evaluation")
    policy, space = config.policy(), config.space()
    splits = {}
    for k in range(2000):
        spec = space.spec_at(k, config.seed)
        splits.setdefault(spec.family, set()).add(policy.assign(spec))
    assert all(len(found) == 1 for found in splits.values())
    assert set().union(*splits.values()) == {"development", "regression", "evaluation"}


def test_all_languages_are_generated_side_by_side(tmp_path, capsys):
    out = tmp_path / "out"
    arguments = ["generate", "--suite", "smoke", "--language", "all", "--limit", "2"]
    assert main([*arguments, "--out", str(out), "--json", "-q"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert sorted(summary["languages"]) == sorted(DIALECTS)
    assert sorted(p.name for p in out.iterdir()) == sorted(DIALECTS)
    assert main(["validate", str(out / "java")]) == 0


def test_a_language_with_nothing_to_select_is_skipped_and_named(tmp_path, capsys):
    out = tmp_path / "out"
    arguments = ["generate", "--suite", "cross-file", "--language", "all", "--limit", "2"]
    assert main([*arguments, "--out", str(out), "--json", "-q"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["skipped"] == ["tsx"]
    assert sorted(summary["languages"]) == sorted(set(DIALECTS) - {"tsx"})
    assert not (out / "tsx").exists()
