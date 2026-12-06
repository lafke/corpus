import ast
import copy

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from corpus.generators.assemble import Program, build_program
from corpus.generators.rng import DetRandom
from corpus.generators.space import CaseSpace
from corpus.generators.spec import Spec
from corpus.generators.transforms.base import NotApplicable, Session
from corpus.generators.transforms.chain import STRUCTURAL, SURFACE, derive, replay
from corpus.generators.transforms.rules import RULES
from corpus.generators.unit import Settings, base_drafts, unit_names
from corpus.schema.case import finalize_case
from corpus.validators.realization import structure_issues

SEED = 5
SQL = Spec(
    "CWE-89",
    "flask",
    "query-arg",
    "local-chain",
    "straight",
    "none",
    "where-fstring",
    "parameterized",
)


def program_of(spec: Spec, role: str) -> Program:
    return build_program(spec, role, unit_names(spec, SEED))


def case_of(spec: Spec, role: str, program: Program) -> dict:
    base = copy.deepcopy(dict(base_drafts(spec, Settings(seed=SEED, unknown_every=1), "x"))[role])
    base["files"] = [{"path": p, "content": t} for p, t in program.files.items()]
    base["locations"] = program.locations
    base["entrypoints"] = program.entrypoints
    return finalize_case(base)


def sample(n):
    space = CaseSpace()
    return [space.spec_at(k, SEED) for k in range(0, space.size, space.size // n)]


def simple(files: dict[str, str], features=None) -> Program:
    """A program whose locations are found by the session: a Flask-like SQL handler."""
    return Program(files=files, locations=[], entrypoints=[], features=features or {})


# --------------------------------------------------------------------------- the framework


def test_the_registry_covers_every_rule_with_documented_conditions():
    assert set(STRUCTURAL) | set(SURFACE) == set(RULES)
    assert len(RULES) == 9
    for rule in RULES.values():
        assert rule.summary and rule.applies_when and rule.does_not_apply_when and rule.preserves


def test_name_and_layout_rules_are_not_structural():
    assert {"rename-locals", "rename-functions", "reformat-layout"} == set(SURFACE)


def test_a_session_refuses_a_program_that_does_not_parse():
    program = program_of(SQL, "vulnerable")
    broken = Program(
        {"app.py": "def f(:\n"}, program.locations, program.entrypoints, program.features
    )
    with pytest.raises(NotApplicable):
        Session(broken)


def test_locations_follow_the_code_through_every_rule():
    for spec in sample(40):
        program = program_of(spec, "vulnerable")
        for name, rule in RULES.items():
            params = rule.propose(program, DetRandom(SEED, spec.key, name))
            if params is None:
                continue
            changed = rule.apply(program, params)
            session = Session(changed)  # finds the source and the sink again
            for loc in changed.locations:
                _, node = session.tagged[loc["id"]]
                assert node.lineno <= loc["start_line"] <= loc["end_line"]


# ------------------------------------------------------------- label preservation


@pytest.mark.parametrize("spec", sample(120), ids=lambda s: s.key)
def test_every_rule_keeps_the_label_realized(spec):
    for role in ("vulnerable", "safe", "unknown"):
        program = program_of(spec, role)
        for name, rule in RULES.items():
            params = rule.propose(program, DetRandom(SEED, spec.key, role, name))
            if params is None:
                continue
            changed = rule.apply(program, params)
            assert structure_issues(case_of(spec, role, changed)) == [], (role, name)


@pytest.mark.parametrize("spec", sample(120), ids=lambda s: s.key)
def test_derived_programs_keep_the_label_realized_and_replay(spec):
    for role in ("vulnerable", "safe", "unknown"):
        program = program_of(spec, role)
        derived = derive(program, DetRandom(SEED, spec.key, role, "derive"))
        assert derived is not None
        child, steps = derived
        assert structure_issues(case_of(spec, role, child)) == [], role
        assert replay(program, steps).files == child.files
        assert any(RULES[s["rule"]].structural for s in steps)


def test_derivation_is_deterministic():
    program = program_of(SQL, "vulnerable")
    first = derive(program, DetRandom(SEED, "k"))
    second = derive(program, DetRandom(SEED, "k"))
    assert first is not None and second is not None
    assert first[0].files == second[0].files and first[1] == second[1]


def test_different_streams_give_different_derivations():
    program = program_of(SQL, "vulnerable")
    outputs = {
        tuple(sorted(derive(program, DetRandom(SEED, f"k{i}"))[0].files.items())) for i in range(12)
    }
    assert len(outputs) > 3


# ---------------------------------------------------------------- structure hash


def test_structural_rules_change_the_structure_hash():
    changed = 0
    for spec in sample(60):
        program = program_of(spec, "vulnerable")
        parent = case_of(spec, "vulnerable", program)
        for name in STRUCTURAL:
            rule = RULES[name]
            params = rule.propose(program, DetRandom(SEED, spec.key, name))
            if params is None:
                continue
            child = case_of(spec, "vulnerable", rule.apply(program, params))
            assert child["structure_hash"] != parent["structure_hash"], (name, spec.key)
            changed += 1
    assert changed > 100


def test_name_and_layout_rules_keep_the_structure_hash():
    for spec in sample(60):
        program = program_of(spec, "vulnerable")
        parent = case_of(spec, "vulnerable", program)
        for name in SURFACE:
            rule = RULES[name]
            params = rule.propose(program, DetRandom(SEED, spec.key, name))
            if params is None:
                continue
            child = case_of(spec, "vulnerable", rule.apply(program, params))
            assert child["structure_hash"] == parent["structure_hash"], (name, spec.key)


# ---------------------------------------------------------- preconditions per rule


def test_rename_locals_never_renames_parameters_or_the_source_parser():
    for spec in sample(80):
        program = program_of(spec, "vulnerable")
        params = RULES["rename-locals"].propose(program, DetRandom(SEED, spec.key))
        if params is None:
            continue
        for entry in params["renames"]:
            assert entry["from"] != "parser"
            assert entry["from"] not in {"request", "self"}


def test_rename_locals_is_refused_when_the_scope_is_dynamic():
    source = "def f(value):\n    local = value\n    return eval('local')\n"
    rule = RULES["rename-locals"]
    # a dynamic scope makes every local ineligible
    assert rule._eligible(ast.parse(source).body[0]) == []


def test_rename_locals_refuses_a_name_that_is_taken():
    program = program_of(SQL, "vulnerable")
    params = RULES["rename-locals"].propose(program, DetRandom(SEED, "x"))
    assert params is not None
    params = copy.deepcopy(params)
    params["renames"][0]["to"] = "request"
    with pytest.raises(NotApplicable):
        RULES["rename-locals"].apply(program, params)


def test_rename_functions_updates_imports_and_entrypoints():
    for spec in sample(200):
        program = program_of(spec, "vulnerable")
        if len(program.files) < 2:
            continue
        params = RULES["rename-functions"].propose(program, DetRandom(SEED, spec.key))
        if params is None:
            continue
        changed = RULES["rename-functions"].apply(program, params)
        renamed = {e["from"]: e["to"] for e in params["renames"]}
        for point in program.entrypoints:
            new = renamed.get(point["function"], point["function"])
            assert any(p["function"] == new for p in changed.entrypoints)
        for text in changed.files.values():
            ast.parse(text)
        return
    pytest.fail("no multi-file case in the sample")


def test_rename_functions_skips_a_function_named_in_a_string():
    files = {"m.py": 'def run_task():\n    return 1\n\n\nNAMES = ["run_task"]\n'}
    rule = RULES["rename-functions"]
    assert rule._eligible(_bare_session(files)) == []


def _bare_session(files):
    session = Session.__new__(Session)
    session.trees = {path: ast.parse(text) for path, text in files.items()}
    return session


def test_add_independent_statement_stays_before_a_return():
    for spec in sample(60):
        program = program_of(spec, "vulnerable")
        params = RULES["add-independent-statement"].propose(program, DetRandom(SEED, spec.key))
        assert params is not None
        changed = RULES["add-independent-statement"].apply(program, params)
        tree = ast.parse(changed.files[params["file"]])
        function = next(
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.FunctionDef) and n.name == params["function"]
        )
        added = [
            i
            for i, s in enumerate(function.body)
            if isinstance(s, ast.Assign)
            and isinstance(s.targets[0], ast.Name)
            and s.targets[0].id == params["name"]
        ]
        assert len(added) == 1
        returns = [i for i, s in enumerate(function.body) if isinstance(s, ast.Return)]
        assert all(added[0] < r for r in returns)


def test_add_independent_statement_refuses_a_position_after_return():
    program = program_of(SQL, "vulnerable")
    params = RULES["add-independent-statement"].propose(program, DetRandom(SEED, "x"))
    assert params is not None
    bad = {**params, "index": 99}
    with pytest.raises(NotApplicable):
        RULES["add-independent-statement"].apply(program, bad)


def test_add_independent_statement_refuses_a_name_in_use():
    program = program_of(SQL, "vulnerable")
    params = RULES["add-independent-statement"].propose(program, DetRandom(SEED, "x"))
    assert params is not None
    with pytest.raises(NotApplicable):
        RULES["add-independent-statement"].apply(program, {**params, "name": "request"})


def test_fstring_rewrite_agrees_with_the_original_value():
    node = ast.parse("f'a{x}b{y}'", mode="eval").body
    for mode in ("concat", "format"):
        rewritten = (
            RULES["fstring-rewrite"]._concat(node)  # type: ignore[attr-defined]
            if mode == "concat"
            else RULES["fstring-rewrite"]._format(node)  # type: ignore[attr-defined]
        )
        scope = {"x": "1", "y": 2}
        original = eval(compile(ast.Expression(node), "<t>", "eval"), {}, scope)  # noqa: S307
        code = compile(ast.fix_missing_locations(ast.Expression(rewritten)), "<t>", "eval")
        assert eval(code, {}, scope) == original  # noqa: S307


@pytest.mark.parametrize(
    "source",
    ["f'{x!r}'", "f'{x:>5}'", "f'plain'", "f'{1}'"],
)
def test_fstring_rewrite_ignores_conversions_specs_and_constants(source):
    node = ast.parse(source, mode="eval").body
    assert isinstance(node, ast.JoinedStr)
    assert not RULES["fstring-rewrite"]._eligible(node)  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "source,applies",
    [
        ("a < b", True),
        ("len(a) >= 3", True),
        ("a.b == 'x'", True),
        ("f(a) < b", False),
        ("a < b < c", False),
        ("a in b", False),
        ("a is None", False),
    ],
)
def test_comparison_rewrite_preconditions(source, applies):
    node = ast.parse(source, mode="eval").body
    assert isinstance(node, ast.Compare)
    assert RULES["comparison-rewrite"]._eligible(node) is applies  # type: ignore[attr-defined]


def test_comparison_rewrite_mirrors_the_operator():
    for spec in sample(200):
        program = program_of(spec, "vulnerable")
        params = RULES["comparison-rewrite"].propose(program, DetRandom(SEED, spec.key))
        if params is None:
            continue
        changed = RULES["comparison-rewrite"].apply(program, params)
        assert changed.files != program.files
        return
    pytest.fail("no comparison in the sample")


def test_inline_temporary_never_removes_the_source_or_the_sink_statement():
    for spec in sample(120):
        program = program_of(spec, "vulnerable")
        params = RULES["inline-temporary"].propose(program, DetRandom(SEED, spec.key))
        if params is None:
            continue
        changed = RULES["inline-temporary"].apply(program, params)
        Session(changed)
        assert len(changed.files[params["file"]]) < len(program.files[params["file"]]) + 1


def test_inline_temporary_refuses_a_name_used_twice():
    files = {"m.py": "def f(a):\n    t = a.strip()\n    b = t + t\n    return b\n"}
    session = _bare_session(files)
    session.tagged = {}
    names = [c[2] for c in RULES["inline-temporary"]._candidates(session)]  # type: ignore[attr-defined]
    assert "t" not in names


def test_inline_temporary_refuses_an_impure_value():
    files = {"m.py": "def f(a):\n    t = send(a)\n    return t\n"}
    session = _bare_session(files)
    session.tagged = {}
    assert RULES["inline-temporary"]._candidates(session) == []  # type: ignore[attr-defined]


def test_introduce_temporary_names_the_sink_argument():
    found = 0
    for spec in sample(120):
        program = program_of(spec, "vulnerable")
        params = RULES["introduce-temporary"].propose(program, DetRandom(SEED, spec.key))
        if params is None:
            continue
        changed = RULES["introduce-temporary"].apply(program, params)
        assert f"{params['name']} =" in "".join(changed.files.values())
        found += 1
    assert found > 10


def test_hoist_constant_keeps_the_parameter_binding_evidence():
    spec = Spec(
        "CWE-89",
        "flask",
        "query-arg",
        "direct",
        "straight",
        "none",
        "where-fstring",
        "parameterized",
    )
    program = program_of(spec, "safe")
    rule = RULES["hoist-constant"]
    for index in range(20):
        params = rule.propose(program, DetRandom(SEED, "hoist", str(index)))
        assert params is not None
        changed = rule.apply(program, params)
        assert structure_issues(case_of(spec, "safe", changed)) == []


def test_hoist_constant_ignores_short_literals_and_docstrings():
    files = {"m.py": 'def f():\n    """a long docstring here"""\n    return "ab"\n'}
    tree = ast.parse(files["m.py"])
    assert RULES["hoist-constant"]._nodes(tree) == []  # type: ignore[attr-defined]


def test_reformat_layout_does_not_change_the_syntax_tree():
    for spec in sample(40):
        program = program_of(spec, "vulnerable")
        normalized = Session(program).commit()
        params = RULES["reformat-layout"].propose(program, DetRandom(SEED, spec.key))
        assert params is not None
        changed = RULES["reformat-layout"].apply(program, params)
        for path, text in changed.files.items():
            assert ast.dump(ast.parse(text)) == ast.dump(ast.parse(normalized.files[path]))
        assert any("#" in text for text in changed.files.values())


# ------------------------------------------------------------------------- replay


def test_replay_refuses_an_unknown_rule_and_a_stale_version():
    program = program_of(SQL, "vulnerable")
    with pytest.raises(NotApplicable):
        replay(program, [{"rule": "nope", "version": 1, "params": {}}])
    derived = derive(program, DetRandom(SEED, "v"))
    assert derived is not None
    steps = copy.deepcopy(derived[1])
    steps[0]["version"] += 1
    with pytest.raises(NotApplicable):
        replay(program, steps)


def test_replay_fails_when_the_parent_no_longer_satisfies_the_preconditions():
    program = program_of(SQL, "vulnerable")
    derived = derive(program, DetRandom(SEED, "v"))
    assert derived is not None
    other = Program({"app.py": "x = 1\n"}, [], [], {})
    with pytest.raises(NotApplicable):
        replay(other, derived[1])


# ---------------------------------------------------------------- properties


@settings(max_examples=60, deadline=None)
@given(st.integers(min_value=0, max_value=CaseSpace().size - 1), st.integers(0, 2**32))
def test_property_derived_cases_stay_valid_and_replayable(index, seed):
    spec = CaseSpace().spec_at(index, SEED)
    for role in ("vulnerable", "safe"):
        program = program_of(spec, role)
        derived = derive(program, DetRandom(seed, spec.key, role))
        if derived is None:
            continue
        child, steps = derived
        assert structure_issues(case_of(spec, role, child)) == []
        assert replay(program, steps).files == child.files


def test_replay_reports_malformed_parameters_as_not_applicable():
    program = program_of(SQL, "vulnerable")
    for step in ("introduce-temporary", "rename-locals", "hoist-constant", "fstring-rewrite"):
        for params in ({}, {"file": 3}, {"index": "x"}, {"renames": [None]}):
            with pytest.raises(NotApplicable):
                replay(program, [{"rule": step, "version": 1, "params": params}])
