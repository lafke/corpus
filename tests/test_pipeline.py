import copy
import filecmp
import io
import json
import os
import tracemalloc
from pathlib import Path

import pytest

from corpus.generators.splits import holdout_key_id
from corpus.generators.unit import Settings, unit_cases
from corpus.pipelines import generate as gen
from corpus.pipelines.config import ConfigError, RunConfig, config_hash, load_suite
from corpus.pipelines.dedupe import Deduper
from corpus.pipelines.files import LockHeld, UnsafePath, atomic_write, child, directory_lock
from corpus.pipelines.generate import OutputError, generate, load_holdout_key
from corpus.pipelines.layout import Layout
from corpus.pipelines.progress import Progress, format_seconds
from corpus.validators.corpus import validate_corpus

SMALL = RunConfig(seed=1, limit=12, shard_units=4)


def cases_of(root: Path, **kw):
    return list(Layout(root).iter_cases(**kw))


def same_tree(a: Path, b: Path) -> bool:
    comparison = filecmp.dircmp(a, b, ignore=["timing.json", ".lock"])
    if comparison.left_only or comparison.right_only or comparison.diff_files:
        return False
    return all(same_tree(a / name, b / name) for name in comparison.common_dirs)


# ------------------------------------------------------------------------------ config


def test_the_default_suite_loads():
    config = load_suite("default")
    assert config.limit == 160 and config.language == "python"


def test_a_suite_file_can_be_loaded_from_a_path(tmp_path):
    path = tmp_path / "mine.toml"
    path.write_text('seed = 9\nlimit = 7\ncwes = ["CWE-89"]\n')
    config = load_suite(str(path))
    assert (config.seed, config.limit, config.cwes) == (9, 7, ("CWE-89",))


@pytest.mark.parametrize(
    "overrides",
    [
        {"limit": 0},
        {"shard_units": 0},
        {"language": "cobol"},
        {"cwes": ("CWE-0",)},
        {"frameworks": ("rails",)},
        {"limit": 10**9},
        {"ratios": {"development": 0.5}},
        {"holdout_ratio": 1.5},
    ],
)
def test_invalid_configurations_are_rejected(overrides):
    with pytest.raises(ConfigError):
        SMALL.with_overrides(**overrides)


def test_unknown_configuration_keys_are_rejected(tmp_path):
    path = tmp_path / "bad.toml"
    path.write_text("colour = 1\n")
    with pytest.raises(ConfigError, match="colour"):
        load_suite(str(path))


def test_the_config_hash_follows_every_setting():
    base = config_hash(SMALL, None)
    assert config_hash(SMALL, None) == base
    assert config_hash(SMALL.with_overrides(seed=2), None) != base
    assert config_hash(SMALL.with_overrides(derive=1), None) != base
    assert config_hash(SMALL, "abc") != base


def test_the_config_survives_a_dictionary_round_trip():
    assert RunConfig.from_dict(json.loads(json.dumps(SMALL.to_dict()))) == SMALL


# ------------------------------------------------------------------------------- files


def test_child_refuses_names_that_escape(tmp_path):
    for bad in ("..", "a/b", "", "/etc", "a\\b", "x\0y"):
        with pytest.raises(UnsafePath):
            child(tmp_path, bad)


def test_child_refuses_a_symbolic_link(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "root"
    root.mkdir()
    (root / "link").symlink_to(outside)
    with pytest.raises(UnsafePath):
        child(root, "link", "file")


def test_atomic_write_replaces_the_file_whole(tmp_path):
    target = tmp_path / "f.json"
    atomic_write(target, b"one")
    atomic_write(target, b"two")
    assert target.read_bytes() == b"two"
    assert [p.name for p in tmp_path.iterdir()] == ["f.json"]


def test_a_failed_atomic_write_leaves_the_old_file_and_no_temporary(tmp_path, monkeypatch):
    target = tmp_path / "f.json"
    atomic_write(target, b"old")
    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(OSError("boom")))
    with pytest.raises(OSError):
        atomic_write(target, b"new")
    monkeypatch.undo()
    assert target.read_bytes() == b"old"
    assert [p.name for p in tmp_path.iterdir()] == ["f.json"]


def test_a_directory_lock_excludes_a_second_holder_and_is_released(tmp_path):
    with directory_lock(tmp_path), pytest.raises(LockHeld), directory_lock(tmp_path):
        pass
    with directory_lock(tmp_path):
        pass
    assert not (tmp_path / ".lock").exists()


def test_a_lock_of_a_dead_process_is_taken_over(tmp_path):
    (tmp_path / ".lock").write_text("999999999")
    with directory_lock(tmp_path):
        assert (tmp_path / ".lock").read_text() == str(os.getpid())


# ------------------------------------------------------------------------------ dedupe


def unit(seed=1):
    from corpus.generators.space import CaseSpace

    space = CaseSpace()
    return unit_cases(space.spec_at(0, seed), Settings(seed=seed), "development")


def test_the_deduper_keeps_a_new_unit_whole():
    kept, rejected = Deduper().admit(unit())
    assert len(kept) == len(unit()) and not rejected


def test_a_duplicate_base_case_drops_the_whole_unit():
    deduper = Deduper()
    deduper.admit(unit())
    kept, rejected = deduper.admit(unit())
    assert kept == []
    assert rejected["duplicate-content"] == 1
    assert rejected["unit-dropped"] == len(unit())


def test_a_duplicate_derived_case_is_dropped_alone():
    cases = unit()
    derived = next(c for c in cases if c["generation_method"] == "transformation")
    deduper = Deduper()
    deduper.remember(derived)
    kept, rejected = deduper.admit(cases)
    assert len(kept) == len(cases) - 1
    assert sum(rejected.values()) == 1


def test_a_rejected_unit_leaves_no_trace_in_the_index():
    deduper = Deduper()
    cases = unit()
    deduper.remember(cases[0])
    deduper.admit(cases)
    assert len(deduper) == 1


# ---------------------------------------------------------------------------- generate


def test_generate_writes_a_complete_valid_corpus(tmp_path):
    result = generate(SMALL, tmp_path / "out")
    layout = Layout(tmp_path / "out")
    assert layout.problems() == []
    run = layout.run()
    assert run["status"] == "complete" and run["shards"] == 3
    assert run["counts"]["cases_written"] == result.cases_written == len(cases_of(layout.root))
    assert result.units == 12 and result.units_accepted == 12
    report = validate_corpus(layout.iter_cases)
    assert report.ok and report.total == result.cases_written


def test_generation_is_reproducible(tmp_path):
    generate(SMALL, tmp_path / "a")
    generate(SMALL, tmp_path / "b")
    assert same_tree(tmp_path / "a", tmp_path / "b")


def test_a_different_seed_gives_a_different_corpus(tmp_path):
    generate(SMALL, tmp_path / "a")
    generate(SMALL.with_overrides(seed=2), tmp_path / "b")
    assert cases_of(tmp_path / "a") != cases_of(tmp_path / "b")


def test_the_output_does_not_depend_on_the_number_of_workers(tmp_path):
    generate(SMALL, tmp_path / "one", workers=1)
    generate(SMALL, tmp_path / "three", workers=3)
    assert same_tree(tmp_path / "one", tmp_path / "three")


def test_the_case_sequence_does_not_depend_on_the_shard_size(tmp_path):
    generate(SMALL, tmp_path / "a")
    generate(SMALL.with_overrides(shard_units=5), tmp_path / "b")
    assert cases_of(tmp_path / "a") == cases_of(tmp_path / "b")


def test_dry_run_counts_like_a_real_run_and_writes_nothing(tmp_path):
    dry = generate(SMALL, tmp_path / "never", dry_run=True)
    assert not (tmp_path / "never").exists()
    real = generate(SMALL, tmp_path / "real")
    assert dry.counts() == real.counts() and dry.dry_run


def test_every_written_case_is_marked_verified_and_unreviewed(tmp_path):
    generate(SMALL, tmp_path / "o")
    for case in cases_of(tmp_path / "o"):
        assert case["verification"]["syntax"] == "passed"
        assert case["verification"]["structure"] == "passed"
        assert case["review_status"] == "unreviewed"
        assert case["verification"]["human_review"] is None


def test_the_limit_is_in_units_and_the_walk_is_a_prefix(tmp_path):
    generate(SMALL, tmp_path / "a")
    generate(SMALL.with_overrides(limit=8), tmp_path / "b")
    short = {c["id"] for c in cases_of(tmp_path / "b")}
    assert short <= {c["id"] for c in cases_of(tmp_path / "a")}


def test_a_verification_failure_drops_the_unit_and_is_counted(tmp_path, monkeypatch):
    real = gen.verify

    def fail_first(case, license_id):
        if case["provenance"]["unit"] == first_unit and case["generation_method"] == "template":
            return ["syntax"]
        return real(case, license_id)

    first_unit = unit()[0]["provenance"]["unit"]
    monkeypatch.setattr(gen, "verify", fail_first)
    result = generate(SMALL, tmp_path / "o")
    assert result.units_accepted == 11
    assert result.rejected["verify:syntax"] >= 1 and result.rejected["unit-dropped"] >= 1


def test_verify_reports_a_tampered_case_and_leaves_a_good_one_marked():
    good = unit()[0]
    assert gen.verify(good, good["license"]) == []
    assert good["verification"]["syntax"] == "passed"
    bad = copy.deepcopy(unit()[0])
    bad["files"][0]["content"] += "def broken(:\n"
    assert "syntax" in gen.verify(bad, bad["license"])
    assert bad["verification"]["syntax"] == "not_run"


# ----------------------------------------------------------------------- resume / safety


class Interrupted(Exception):
    pass


def interrupt_after(monkeypatch, shards):
    real = gen.process_shard
    calls = []

    def limited(config_json, key, index):
        if len(calls) >= shards:
            raise Interrupted
        calls.append(index)
        return real(config_json, key, index)

    monkeypatch.setattr(gen, "process_shard", limited)
    return calls


def test_an_interrupted_run_resumes_to_the_same_result(tmp_path, monkeypatch):
    generate(SMALL, tmp_path / "fresh")
    out = tmp_path / "out"
    interrupt_after(monkeypatch, 2)
    with pytest.raises(Interrupted):
        generate(SMALL, out)
    assert Layout(out).run()["status"] == "running"
    assert Layout(out).problems()
    monkeypatch.undo()
    result = generate(SMALL, out, resume=True)
    assert result.shards_reused == 2
    assert same_tree(tmp_path / "fresh", out)
    assert Layout(out).problems() == []


def test_resume_reuses_nothing_after_a_damaged_shard(tmp_path):
    out = tmp_path / "out"
    generate(SMALL, out)
    shard = out / "shards" / "shard-00001.jsonl"
    shard.write_bytes(shard.read_bytes()[:-50])
    assert Layout(out).problems()
    result = generate(SMALL, out, resume=True)
    assert result.shards_reused == 1
    assert Layout(out).problems() == []


def test_incomplete_output_is_detected(tmp_path):
    out = tmp_path / "out"
    generate(SMALL, out)
    layout = Layout(out)
    assert layout.problems() == []
    (out / "shards" / "shard-00002.json").unlink()
    assert any("shard-00002" in p for p in layout.problems())
    (out / "shards" / ".x.tmp").write_text("")
    assert any("temporary" in p for p in layout.problems())


def test_a_directory_without_run_json_is_not_a_corpus(tmp_path):
    assert Layout(tmp_path).problems()


def test_an_existing_corpus_is_not_overwritten_without_a_flag(tmp_path):
    out = tmp_path / "out"
    generate(SMALL, out)
    before = (out / "run.json").read_bytes()
    with pytest.raises(OutputError, match="--resume"):
        generate(SMALL, out)
    assert (out / "run.json").read_bytes() == before


def test_resume_refuses_another_configuration(tmp_path):
    out = tmp_path / "out"
    generate(SMALL, out)
    with pytest.raises(OutputError, match="another configuration"):
        generate(SMALL.with_overrides(seed=7), out, resume=True)


def test_a_complete_corpus_resumes_as_a_no_op(tmp_path):
    out = tmp_path / "out"
    generate(SMALL, out)
    result = generate(SMALL, out, resume=True)
    assert result.shards_reused == 3


def test_force_replaces_a_corpus_but_keeps_unrelated_files(tmp_path):
    out = tmp_path / "out"
    generate(SMALL, out)
    (out / "notes.txt").write_text("mine")
    generate(SMALL.with_overrides(seed=7), out, force=True)
    assert (out / "notes.txt").read_text() == "mine"
    assert Layout(out).run()["config"]["seed"] == 7


def test_a_foreign_directory_is_never_touched_even_with_force(tmp_path):
    out = tmp_path / "work"
    out.mkdir()
    (out / "thesis.txt").write_text("keep")
    for flags in ({}, {"force": True}, {"resume": True}):
        with pytest.raises(OutputError, match="not a corpus directory"):
            generate(SMALL, out, **flags)
    assert [p.name for p in out.iterdir()] == ["thesis.txt"]


def test_a_file_is_not_a_valid_output_directory(tmp_path):
    target = tmp_path / "file"
    target.write_text("x")
    with pytest.raises(OutputError):
        generate(SMALL, target)


def test_a_concurrent_run_is_refused(tmp_path):
    out = tmp_path / "out"
    with directory_lock(out), pytest.raises(OutputError, match="another run"):
        generate(SMALL, out)


def test_nothing_is_written_outside_the_output_directory(tmp_path):
    out = tmp_path / "sandbox" / "out"
    out.parent.mkdir()
    generate(SMALL, out)
    assert [p.name for p in out.parent.iterdir()] == ["out"]
    assert {p.name for p in out.iterdir()} == {"run.json", "timing.json", "shards"}


# ------------------------------------------------------------------------------ holdout


def key_file(tmp_path):
    path = tmp_path / "holdout.key"
    path.write_bytes(b"k" * 32)
    return path


def test_holdout_needs_a_key_and_a_key_needs_a_holdout(tmp_path):
    with pytest.raises(ConfigError):
        generate(SMALL.with_overrides(holdout_ratio=0.3), tmp_path / "a")
    with pytest.raises(ConfigError):
        generate(SMALL, tmp_path / "b", holdout_key=b"k" * 32)


def test_a_short_key_is_rejected(tmp_path):
    path = tmp_path / "k"
    path.write_bytes(b"short")
    with pytest.raises(ConfigError):
        load_holdout_key(path)


def test_holdout_cases_live_apart_and_the_key_is_not_stored(tmp_path):
    config = SMALL.with_overrides(limit=24, holdout_ratio=0.4)
    key = load_holdout_key(key_file(tmp_path))
    out = tmp_path / "out"
    result = generate(config, out, holdout_key=key)
    layout = Layout(out)
    assert result.holdout_cases > 0
    public = cases_of(out)
    assert all(c["split"] != "holdout" for c in public)
    both = cases_of(out, holdout=True)
    assert len(both) == len(public) + result.holdout_cases
    assert layout.problems() == []
    stored = "".join(p.read_text() for p in out.rglob("*.json"))
    assert key.decode() not in stored
    assert layout.run()["holdout_key_id"] == holdout_key_id(key)
    assert validate_corpus(layout.iter_cases).ok
    assert "holdout" in validate_corpus(lambda: layout.iter_cases(holdout=True)).by_code


def test_the_holdout_selection_depends_on_the_key(tmp_path):
    config = SMALL.with_overrides(limit=24, holdout_ratio=0.4)
    generate(config, tmp_path / "a", holdout_key=b"a" * 32)
    generate(config, tmp_path / "b", holdout_key=b"b" * 32)
    a = {c["id"] for c in cases_of(tmp_path / "a")}
    b = {c["id"] for c in cases_of(tmp_path / "b")}
    assert a != b


# ----------------------------------------------------------------------------- progress


def test_progress_estimates_from_the_measured_rate():
    now = [0.0]
    stream = io.StringIO()
    progress = Progress(10, stream=stream, interval=0, clock=lambda: now[0])
    assert progress.eta() is None
    now[0] = 4.0
    progress.update(2, 13)
    assert progress.eta() == pytest.approx(16.0)
    assert "units 2/10 (20%) cases 13 elapsed 4s eta 16s" in stream.getvalue()
    progress.update(10, 60)
    assert progress.eta() is None


def test_progress_is_quiet_between_intervals_and_when_disabled():
    now = [0.0]
    stream = io.StringIO()
    progress = Progress(10, stream=stream, interval=5, clock=lambda: now[0])
    progress.update(1, 1)
    now[0] = 1.0
    progress.update(2, 2)
    assert stream.getvalue().count("\n") == 1
    quiet = io.StringIO()
    Progress(3, stream=quiet, enabled=False).update(1, 1, force=True)
    assert quiet.getvalue() == ""


def test_generate_reports_progress_on_the_given_stream(tmp_path):
    stream = io.StringIO()
    generate(SMALL, tmp_path / "o", progress=Progress(12, stream=stream, interval=0))
    assert "units 12/12 (100%)" in stream.getvalue()


@pytest.mark.parametrize("seconds,text", [(0, "0s"), (59, "59s"), (61, "1m01s"), (3725, "1h02m")])
def test_format_seconds(seconds, text):
    assert format_seconds(seconds) == text


# ------------------------------------------------------------------------------ memory


def peak_for(tmp_path, units):
    config = RunConfig(seed=1, limit=units, shard_units=5)
    tracemalloc.start()
    generate(config, tmp_path / f"m{units}")
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak


def test_memory_does_not_grow_with_the_size_of_the_corpus(tmp_path):
    peak(tmp_path, 5)  # warm caches and imports
    small, large = peak(tmp_path, 10), peak(tmp_path, 50)
    assert large < small * 2.5, (small, large)


peak = peak_for


def test_a_symbolic_link_inside_a_corpus_directory_is_a_problem(tmp_path):
    out = tmp_path / "out"
    generate(SMALL, out)
    (out / "shards" / "link.jsonl").symlink_to(tmp_path / "elsewhere")
    assert any("symlink" in problem for problem in Layout(out).problems())
