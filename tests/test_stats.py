from corpus.pipelines.config import RunConfig
from corpus.pipelines.generate import generate
from corpus.pipelines.layout import Layout
from corpus.pipelines.stats import AXES, compute_stats, render


def stats_of(tmp_path, **overrides):
    config = RunConfig(seed=1, limit=30, shard_units=10).with_overrides(**overrides)
    generate(config, tmp_path / "o")
    return compute_stats(Layout(tmp_path / "o").iter_cases()), list(
        Layout(tmp_path / "o").iter_cases()
    )


def test_counts_add_up_to_the_number_of_cases(tmp_path):
    stats, cases = stats_of(tmp_path)
    assert stats["cases"] == len(cases)
    for name in ("status", "generation_method", "label_basis", "cwe", "framework", "split"):
        assert sum(stats[name].values()) == len(cases), name
    assert sum(stats["files_per_case"].values()) == len(cases)
    assert stats["files"] == sum(len(c["files"]) for c in cases)


def test_label_counts_match_the_cases(tmp_path):
    stats, cases = stats_of(tmp_path)
    assert stats["status"]["vulnerable"] == sum(
        c["expected"]["status"] == "vulnerable" for c in cases
    )
    assert stats["status"]["vulnerable"] == stats["status"]["safe"]


def test_no_case_is_reported_as_reviewed(tmp_path):
    stats, _ = stats_of(tmp_path)
    assert stats["human_reviewed"] == 0
    assert stats["review_status"] == {"unreviewed": stats["cases"]}


def test_every_case_is_reported_as_verified(tmp_path):
    stats, _ = stats_of(tmp_path)
    assert stats["syntax"] == {"passed": stats["cases"]}
    assert stats["structure"] == {"passed": stats["cases"]}


def test_derived_cases_and_rules_are_counted(tmp_path):
    stats, _ = stats_of(tmp_path)
    derived = stats["generation_method"]["transformation"]
    assert derived > 0
    assert sum(stats["transformation_chain"].values()) == stats["cases"]
    assert stats["transformation_chain"]["0"] == stats["generation_method"]["template"]
    assert sum(stats["transformation_rule"].values()) >= derived


def test_coverage_names_the_values_that_are_missing(tmp_path):
    stats, _ = stats_of(tmp_path, cwes=["CWE-89"], limit=10)
    categories = stats["coverage"]["categories"]
    assert categories["CWE-89"]["variants_covered"] >= 1
    assert categories["CWE-78"]["variants_covered"] == 0
    assert categories["CWE-78"]["missing"]
    for axis, values in AXES.items():
        item = stats["coverage"][axis]
        assert item["available"] == len(values)
        assert item["covered"] + len(item["missing"]) == item["available"]


def test_a_larger_corpus_covers_more(tmp_path):
    small, _ = stats_of(tmp_path / "s", limit=10)
    large, _ = stats_of(tmp_path / "l", limit=80)
    assert large["coverage"]["data_flow"]["covered"] >= small["coverage"]["data_flow"]["covered"]
    assert large["coverage"]["data_flow"]["covered"] == len(AXES["data_flow"])


def test_an_empty_corpus_has_zero_counts():
    stats = compute_stats([])
    assert stats["cases"] == 0 and stats["files"] == 0
    assert stats["coverage"]["framework"]["covered"] == 0


def test_the_text_report_lists_the_headline_numbers(tmp_path):
    stats, _ = stats_of(tmp_path)
    text = render(stats)
    assert f"cases {stats['cases']}" in text
    assert "coverage:" in text and "CWE-89" in text


def test_independence_counts_the_values_that_two_splits_share(tmp_path):
    stats, cases = stats_of(tmp_path)
    report = stats["independence"]
    assert set(report) >= {"family", "framework", "data_flow", "input_channel"}
    for axis, item in report.items():
        assert 0 <= item["shared_between_splits"] <= item["values"], axis
        assert item["cases_in_shared"] <= len(cases)
    # a value that appears in two splits is counted, with all its cases
    by_value = {}
    for case in cases:
        by_value.setdefault(case["framework"], set()).add(case["split"])
    shared = [v for v, splits in by_value.items() if len(splits) > 1]
    assert report["framework"]["shared_between_splits"] == len(shared)


def test_group_by_framework_leaves_no_framework_in_two_splits(tmp_path):
    stats, _ = stats_of(tmp_path, group_by="framework", limit=60)
    assert stats["independence"]["framework"]["shared_between_splits"] == 0
    assert stats["independence"]["framework"]["cases_in_shared"] == 0


def test_the_text_report_lists_the_shared_values(tmp_path):
    stats, _ = stats_of(tmp_path)
    assert "shared between splits" in render(stats)
