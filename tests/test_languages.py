import json

import pytest

from corpus.cli import main
from corpus.generators.unit import unit_cases
from corpus.pipelines.config import RunConfig, load_suite
from corpus.pipelines.generate import verify
from corpus.validators.realization import structure_issues
from corpus.validators.syntax import syntax_issues

LANGS = {"typescript": 792, "javascript": 792, "go": 528, "php": 528}


@pytest.mark.parametrize("language", LANGS)
def test_language_space(language):
    config = RunConfig(language=language, unknown_every=1, group_by="family")
    space = config.space()
    assert space.size == LANGS[language]
    seen = set()
    for index in range(space.size):
        spec = space.spec_at(index, 17)
        cases = unit_cases(spec, config.settings(), config.policy().assign(spec))
        assert len(cases) == 9
        assert {c["expected"]["status"] for c in cases} == {"vulnerable", "safe", "unknown"}
        assert len({c["split_group"] for c in cases}) == 1
        for case in cases:
            assert case["structure_hash"] not in seen, (spec, case["files"])
            assert not syntax_issues(language, case["language_version"], case["files"])
            seen.add(case["structure_hash"])
            if index < 12:
                assert not verify(case, config.license)
                case["files"][0]["content"] += "\n// note"
                assert structure_issues(case)


@pytest.mark.parametrize("language", LANGS)
def test_language_cli(language, tmp_path, capsys):
    assert load_suite(language).language == language
    outputs = []
    for workers in ("1", "2"):
        path = str(tmp_path / workers)
        export = tmp_path / ("export" + workers)
        assert (
            main(
                [
                    "generate",
                    "--language",
                    language,
                    "--limit",
                    "12",
                    "--workers",
                    workers,
                    "--shard-units",
                    "4",
                    "--out",
                    path,
                    "--quiet",
                ]
            )
            == 0
        )
        assert main(["validate", path]) == 0
        assert main(["export", path, "--out", str(export)]) == 0
        assert main(["validate", str(export)]) == 0
        tree = tmp_path / ("tree" + workers)
        assert main(["export", path, "--out", str(tree), "--format", "tree"]) == 0
        assert list(tree.rglob("handler.*"))
        outputs.append([f.read_bytes() for f in sorted(export.rglob("*.jsonl"))])
        capsys.readouterr()
        assert main(["stats", path, "--json"]) == 0
        stats = json.loads(capsys.readouterr().out)
        assert stats["language"] == {language: stats["cases"]}
    assert outputs[0] and outputs[0] == outputs[1]


@pytest.mark.parametrize(
    "framework,source",
    [
        ("net-http", "r.URL.Query()"),
        ("gin", "c.Query("),
        ("echo", "c.QueryParam("),
        ("none", "os.Args"),
    ],
)
def test_go_handlers(framework, source):
    config = RunConfig(language="go", frameworks=(framework,), cwes=("CWE-78",), limit=1, derive=0)
    cases = unit_cases(config.space().spec_at(0, 1), config.settings(), "development")
    first, second = [c["files"][0]["content"] for c in cases[:2]]
    assert source in first and source in second
    assert '"/bin/sh"' in first and '"/bin/sh"' not in second


@pytest.mark.parametrize(
    "framework,source", [("laravel", "->query("), ("symfony", "->query->get("), ("none", "$argv")]
)
def test_php_handlers(framework, source):
    config = RunConfig(
        language="php", frameworks=(framework,), cwes=("CWE-502",), limit=1, derive=0
    )
    cases = unit_cases(config.space().spec_at(0, 1), config.settings(), "development")
    first, second = [c["files"][0]["content"] for c in cases[:2]]
    assert source in first and source in second
    assert "unserialize(" in first and "json_decode(" in second
