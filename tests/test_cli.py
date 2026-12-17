import json

import pytest

from corpus import __version__
from corpus.cli import main

SMALL = ["--limit", "12", "--shard-units", "4", "--seed", "1", "--quiet"]


def run(capsys, *args):
    code = main([str(a) for a in args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def generated(tmp_path, capsys, *extra):
    out = tmp_path / "corpus"
    code, _, err = run(capsys, "generate", "--out", out, *SMALL, *extra)
    assert code == 0, err
    return out


def test_version_flag_prints_the_package_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_lists_the_program_name_and_the_commands(capsys):
    code, out, _ = run(capsys)
    assert code == 0 and "corpus" in out
    for command in ("generate", "validate", "stats", "export", "manifest", "list"):
        assert command in out


def test_an_unknown_command_is_a_usage_error():
    with pytest.raises(SystemExit) as exit_info:
        main(["frobnicate"])
    assert exit_info.value.code == 2


def test_list_prints_weaknesses_frameworks_rules_and_suites(capsys):
    code, out, _ = run(capsys, "list", "--json")
    data = json.loads(out)
    assert code == 0
    assert "CWE-89" in data["cwes"] and "flask" in data["frameworks"]
    assert len(data["rules"]) == 9 and "default" in data["suites"]
    assert data["splits"] == ["development", "regression", "evaluation", "holdout"]
    code, out, _ = run(capsys, "list", "rules")
    assert "rename-locals" in out


def test_generate_validate_stats_export_manifest_round_trip(tmp_path, capsys):
    out = generated(tmp_path, capsys)
    code, text, _ = run(capsys, "validate", out)
    assert code == 0 and "rejected 0" in text
    code, text, _ = run(capsys, "stats", out, "--json")
    stats = json.loads(text)
    assert code == 0 and stats["cases"] > 12 and stats["human_reviewed"] == 0
    code, text, _ = run(capsys, "manifest", out)
    assert code == 0 and (out / "manifest.json").is_file()
    code, text, _ = run(capsys, "export", out, "--out", tmp_path / "x", "--json")
    exported = json.loads(text)
    assert code == 0 and exported["counts"]["cases"] == stats["cases"]
    code, text, _ = run(capsys, "validate", tmp_path / "x")
    assert code == 0 and f"cases {stats['cases']}" in text


def test_machine_output_is_clean_json_and_progress_goes_to_stderr(tmp_path, capsys):
    out = tmp_path / "c"
    code, text, err = run(
        capsys, "generate", "--out", out, "--limit", "8", "--shard-units", "4", "--json"
    )
    summary = json.loads(text)
    assert code == 0 and summary["units_attempted"] == 8
    assert "units 8/8" in err and "units" not in text.replace("units_", "")


def test_the_json_summary_reports_measured_counts(tmp_path, capsys):
    out = tmp_path / "c"
    text = run(capsys, "generate", "--out", out, *SMALL, "--json")[1]
    summary = json.loads(text)
    stats = json.loads(run(capsys, "stats", out, "--json")[1])
    assert summary["cases_written"] == stats["cases"]
    assert summary["cases_generated"] >= summary["cases_written"]
    assert summary["duplicates"] == 0 and summary["rejected"] == {}
    assert summary["seconds"] >= 0 and summary["config_hash"]


def test_dry_run_writes_nothing(tmp_path, capsys):
    out = tmp_path / "never"
    code, text, _ = run(capsys, "generate", "--out", out, *SMALL, "--dry-run", "--json")
    assert code == 0 and json.loads(text)["dry_run"] is True
    assert not out.exists()


def test_filters_limit_the_cases(tmp_path, capsys):
    out = tmp_path / "c"
    run(capsys, "generate", "--out", out, *SMALL, "--cwe", "CWE-89", "--framework", "flask")
    stats = json.loads(run(capsys, "stats", out, "--json")[1])
    assert set(stats["cwe"]) == {"CWE-89"} and set(stats["framework"]) == {"flask"}


def test_an_invalid_filter_is_an_error_not_a_traceback(tmp_path, capsys):
    code, out, err = run(capsys, "generate", "--out", tmp_path / "c", *SMALL, "--cwe", "CWE-0")
    assert code == 2 and "error:" in err and "CWE-0" in err and out == ""
    code, _, err = run(capsys, "generate", "--out", tmp_path / "c", *SMALL, "--framework", "rails")
    assert code == 2 and "rails" in err


def test_existing_output_needs_resume_or_force(tmp_path, capsys):
    out = generated(tmp_path, capsys)
    code, _, err = run(capsys, "generate", "--out", out, *SMALL)
    assert code == 2 and "--resume" in err
    assert run(capsys, "generate", "--out", out, *SMALL, "--resume")[0] == 0
    assert run(capsys, "generate", "--out", out, *SMALL, "--force")[0] == 0


def test_workers_do_not_change_the_output(tmp_path, capsys):
    one = generated(tmp_path / "one", capsys)
    two = generated(tmp_path / "two", capsys, "--workers", "2")
    for name in ("shard-00000.jsonl", "shard-00001.jsonl", "shard-00002.jsonl"):
        assert (one / "shards" / name).read_bytes() == (two / "shards" / name).read_bytes()


def test_validate_fails_on_a_damaged_corpus_with_exit_code_1(tmp_path, capsys):
    out = generated(tmp_path, capsys)
    (out / "shards" / "shard-00001.json").unlink()
    code, text, _ = run(capsys, "validate", out)
    assert code == 1 and "incomplete" in text


def test_validate_reports_a_tampered_case(tmp_path, capsys):
    out = generated(tmp_path, capsys)
    shard = out / "shards" / "shard-00000.jsonl"
    lines = shard.read_text().splitlines()
    case = json.loads(lines[0])
    case["files"][0]["content"] += "# edit\n"
    lines[0] = json.dumps(case)
    jsonl = tmp_path / "bad.jsonl"
    jsonl.write_text("\n".join(lines) + "\n")
    code, text, _ = run(capsys, "validate", jsonl, "--json")
    report = json.loads(text)
    assert code == 1 and report["rejected"] >= 1
    assert {"file-digest", "content-hash"} <= set(report["by_code"])


def test_validate_rejects_paths_that_are_not_corpora(tmp_path, capsys):
    (tmp_path / "empty").mkdir()
    for target in (tmp_path / "empty", tmp_path / "missing", tmp_path / "x.txt"):
        (tmp_path / "x.txt").write_text("")
        code, _, err = run(capsys, "validate", target)
        assert code == 2 and "error:" in err


def test_export_formats_and_split_selection(tmp_path, capsys):
    out = generated(tmp_path, capsys)
    code, text, _ = run(capsys, "export", out, "--out", tmp_path / "t", "--format", "tree")
    assert code == 0 and (tmp_path / "t" / "expectations.jsonl").is_file()
    code, text, _ = run(
        capsys, "export", out, "--out", tmp_path / "e", "--split", "evaluation", "--json"
    )
    assert code == 0 and set(json.loads(text)["splits"]) <= {"evaluation"}


def test_export_refuses_to_overwrite_and_a_non_corpus_source(tmp_path, capsys):
    out = generated(tmp_path, capsys)
    assert run(capsys, "export", out, "--out", tmp_path / "x")[0] == 0
    code, _, err = run(capsys, "export", out, "--out", tmp_path / "x")
    assert code == 2 and "--force" in err
    assert run(capsys, "export", out, "--out", tmp_path / "x", "--force")[0] == 0
    code, _, err = run(capsys, "export", tmp_path, "--out", tmp_path / "y")
    assert code == 2 and "run.json" in err


def test_the_holdout_key_is_never_printed(tmp_path, capsys):
    key = tmp_path / "holdout.key"
    secret = "-".join(["keymaterial", "0123456789abcdef"])
    key.write_text(secret)
    code, text, err = run(
        capsys,
        "generate",
        "--out",
        tmp_path / "c",
        "--limit",
        "12",
        "--shard-units",
        "4",
        "--holdout-ratio",
        "0.4",
        "--holdout-key-file",
        key,
        "--verbose",
        "--json",
    )
    assert code == 0 and secret not in text and secret not in err
    assert json.loads(text)["holdout_cases"] > 0


def test_a_holdout_ratio_without_a_key_is_an_error(tmp_path, capsys):
    code, _, err = run(
        capsys, "generate", "--out", tmp_path / "c", *SMALL, "--holdout-ratio", "0.3"
    )
    assert code == 2 and "holdout" in err


def test_a_custom_suite_file_is_used(tmp_path, capsys):
    suite = tmp_path / "s.toml"
    suite.write_text('seed = 3\nlimit = 6\nshard_units = 3\ncwes = ["CWE-78"]\n')
    out = tmp_path / "c"
    code, text, _ = run(capsys, "generate", "--out", out, "--suite", suite, "--quiet", "--json")
    assert code == 0 and json.loads(text)["units_attempted"] == 6
    assert set(json.loads(run(capsys, "stats", out, "--json")[1])["cwe"]) == {"CWE-78"}


def test_the_manifest_command_refuses_an_incomplete_corpus(tmp_path, capsys):
    out = generated(tmp_path, capsys)
    (out / "run.json").write_text(
        json.dumps({**json.loads((out / "run.json").read_text()), "status": "running"})
    )
    code, _, err = run(capsys, "manifest", out)
    assert code == 2 and "not a complete corpus" in err


def test_export_metadata_writes_the_evaluation_metadata_apart_from_the_tree(tmp_path, capsys):
    corpus = generated(tmp_path, capsys)
    code, out, err = run(capsys, "export", corpus, "--format", "metadata", "--out", tmp_path / "m")
    assert code == 0, err
    assert "(metadata)" in out
    assert sorted(p.name for p in (tmp_path / "m").iterdir()) == [
        "eval-metadata.jsonl",
        "manifest.json",
    ]
