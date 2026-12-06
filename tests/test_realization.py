import copy

import pytest

from corpus.generators.space import CaseSpace
from corpus.generators.spec import Spec
from corpus.generators.unit import Settings, base_drafts, unit_names
from corpus.schema.case import finalize_case
from corpus.validators.realization import structure_issues


def cases_for(spec: Spec, unknown_every=1):
    return {
        role: finalize_case(draft)
        for role, draft in base_drafts(spec, Settings(seed=4, unknown_every=unknown_every), "x")
    }


def with_files(case, edit):
    mutated = copy.deepcopy(case)
    for file in mutated["files"]:
        file["content"] = edit(file["content"])
    return finalize_case(mutated)


def names_of(spec: Spec):
    return unit_names(spec, 4)


def codes(case):
    return [issue.code for issue in structure_issues(case)]


def sample(n=250):
    space = CaseSpace()
    step = space.size // n
    return [space.spec_at(k, 5) for k in range(0, space.size, step)]


@pytest.mark.parametrize("spec", sample(), ids=lambda s: s.key)
def test_generated_members_realize_their_label_by_structure(spec):
    for role, case in cases_for(spec).items():
        assert structure_issues(case) == [], role


XSS = Spec(
    "CWE-79",
    "flask",
    "query-arg",
    "local-chain",
    "straight",
    "none",
    "html-fstring",
    "escape-inline",
)
SQL = Spec(
    "CWE-89", "flask", "query-arg", "direct", "straight", "none", "where-fstring", "parameterized"
)
SQL_DECOY = Spec(
    "CWE-89", "flask", "query-arg", "direct", "straight", "none", "where-fstring", "constant-source"
)
CMD_LIST = Spec("CWE-78", "none", "argv", "direct", "straight", "none", "run-fstring", "argv-list")
PATH = Spec(
    "CWE-22", "flask", "query-arg", "direct", "straight", "none", "open-join", "contained-path"
)
TABLE = Spec(
    "CWE-601", "flask", "query-arg", "direct", "straight", "none", "target-direct", "lookup-table"
)


def test_removing_the_escape_makes_a_safe_case_fail_the_check():
    safe = cases_for(XSS)["safe"]
    broken = with_files(safe, lambda text: text.replace("html.escape(", "str("))
    assert "structure" in codes(broken)


def test_a_vulnerable_case_whose_value_never_reaches_the_sink_fails_the_check():
    vulnerable = cases_for(SQL)["vulnerable"]
    broken = with_files(vulnerable, lambda text: text.replace("{" + names_of(SQL).raw + "}", "x"))
    assert "structure" in codes(broken)


def test_a_parameterized_query_that_interpolates_the_value_fails_the_check():
    safe = cases_for(SQL)["safe"]
    broken = with_files(
        safe,
        lambda t: t.replace(
            '"SELECT id, name FROM items WHERE name = ?"',
            "f\"SELECT id FROM items WHERE name = '{term}'\"",
        ),
    )
    assert "structure" in codes(broken)


def test_a_constant_source_case_that_uses_the_input_fails_the_check():
    safe = cases_for(SQL_DECOY)["safe"]
    names = names_of(SQL_DECOY)
    broken = with_files(safe, lambda text: text.replace(names.default, names.raw))
    assert "structure" in codes(broken)


def test_an_argument_list_with_a_shell_fails_the_check():
    safe = cases_for(CMD_LIST)["safe"]
    broken = with_files(safe, lambda text: text.replace("check=False", "check=False, shell=True"))
    assert "structure" in codes(broken)


def test_a_missing_guard_fails_the_check():
    safe = cases_for(PATH)["safe"]
    broken = with_files(
        safe, lambda text: text.replace("os.path.commonpath", "os.path.commonprefix")
    )
    assert "structure" in codes(broken)


def test_a_table_lookup_replaced_by_the_raw_value_fails_the_check():
    safe = cases_for(TABLE)["safe"]
    broken = with_files(
        safe,
        lambda text: text.replace(f'ROUTES.get({names_of(TABLE).raw}, "/")', names_of(TABLE).raw),
    )
    assert "structure" in codes(broken)


def test_a_moved_sink_location_fails_the_check():
    case = cases_for(SQL)["vulnerable"]
    moved = copy.deepcopy(case)
    for loc in moved["locations"]:
        if loc["id"] == "sink":
            loc["start_line"] = loc["end_line"] = 1
    assert "structure" in codes(moved)


def test_a_moved_source_location_fails_the_check():
    case = cases_for(SQL)["vulnerable"]
    moved = copy.deepcopy(case)
    for loc in moved["locations"]:
        if loc["id"] == "source":
            loc["start_line"] = loc["end_line"] = 1
    assert "structure" in codes(moved)


def test_an_undetermined_case_needs_an_unresolved_origin():
    unknown = cases_for(SQL)["unknown"]
    resolved = with_files(
        unknown,
        lambda text: text.replace('fetch_value("key")', "'literal'").replace(
            "from config_store import fetch_value\n", ""
        ),
    )
    assert "structure" in codes(resolved)


def test_a_case_without_features_is_reported():
    case = cases_for(SQL)["vulnerable"]
    del case["features"]["sink_args"]
    assert "structure" in codes(case)


def test_the_check_never_executes_the_code(tmp_path):
    marker = tmp_path / "ran"
    case = cases_for(SQL)["vulnerable"]
    mutated = with_files(case, lambda text: text + f"\nopen({str(marker)!r}, 'w').write('x')\n")
    structure_issues(mutated)
    assert not marker.exists()
