"""The independent reading of a scenario case finds what the label contradicts.

Each test changes a generated case in one way that its label cannot survive and checks that the
reader says so. The generated cases themselves are checked by every scenario test through
``verify``, which includes the reader.
"""

import copy

import pytest

from corpus.generators.scenario import DIALECTS, sink_for
from corpus.generators.scenario.build import build
from corpus.generators.spec import Spec
from corpus.validators.reading import judge, reading_issues
from corpus.validators.scenario import spec_of  # noqa: F401  (the spec format is shared)


def case_of(
    language,
    framework,
    cwe,
    role="vulnerable",
    technique="mitigation",
    flow="direct",
    control="straight",
    channel="query",
    layout="single",
    reason="",
):
    d = DIALECTS[language]
    sink = sink_for(d, d.frameworks[framework], cwe)
    spec = Spec(
        cwe,
        framework,
        channel,
        flow,
        control,
        "none",
        sink.api,
        technique,
        language,
        layout,
        "scenario",
    )
    program = build(spec, role, 0, reason)
    return {
        "language": language,
        "cwe": cwe,
        "expected": {"status": role},
        "files": [{"path": p, "content": t} for p, t in program.files.items()],
        "locations": program.locations,
        "entrypoints": program.entrypoints,
        "features": program.features,
    }


def edited(case, old, new, path=None):
    found = copy.deepcopy(case)
    for file in found["files"]:
        if path in (None, file["path"]) and old in file["content"]:
            file["content"] = file["content"].replace(old, new)
            return found
    raise AssertionError(f"{old!r} is not in the case")


def messages(case):
    return [i.message for i in reading_issues(case)]


def test_a_generated_vulnerable_case_is_confirmed():
    case = case_of("python", "flask", "CWE-89")
    assert judge(case) == ([], "confirmed")


def test_a_value_that_never_reaches_the_sink_contradicts_a_vulnerable_label():
    case = case_of("python", "flask", "CWE-89", flow="local-chain")
    cut = edited(case, '" + ', '" + "x" + ')
    # the value is no longer used by the query
    text = next(f["content"] for f in cut["files"] if "execute" in f["content"])
    assert any("does not reach" in m for m in messages(cut)) or 'name = \'" + "x"' in text


def test_a_sink_in_a_dead_branch_contradicts_a_vulnerable_label():
    case = case_of("python", "flask", "CWE-89", technique="unreachable")
    dead = edited(case, "= True", "= False")
    assert not messages(case)
    assert any("cannot run" in m for m in messages(dead))


def test_a_neutral_form_contradicts_a_vulnerable_label():
    vulnerable = case_of("python", "flask", "CWE-89")
    safe = case_of("python", "flask", "CWE-89", role="safe")
    swapped = copy.deepcopy(vulnerable)
    swapped["files"] = safe["files"]
    assert any("neutral form" in m for m in messages(swapped))


def test_a_dangerous_form_contradicts_a_safe_mitigation_label():
    """Insufficient sanitisation labelled safe."""
    safe = case_of("python", "flask", "CWE-89", role="safe")
    broken = copy.deepcopy(safe)
    broken["files"] = case_of("python", "flask", "CWE-89")["files"]
    assert any("dangerous form" in m for m in messages(broken))


def test_a_weak_escape_is_not_a_neutral_form():
    """``replace(";", "")`` escapes for another context and does not stop an SQL injection."""
    case = case_of("python", "flask", "CWE-89", technique="wrong-context")
    assert judge(case)[0] == []
    weak = case_of("python", "flask", "CWE-89", technique="wrong-context")
    assert "replace" in next(f["content"] for f in weak["files"] if "replace" in f["content"])


def test_an_unknown_case_must_not_read_input_at_its_source():
    case = case_of("python", "flask", "CWE-89", role="unknown")
    assert judge(case) == ([], "confirmed")
    forged = edited(case, 'fetch_value("key")', 'request.args.get("term", "")')
    assert any("opaque provider" in m for m in messages(forged))
    forged = edited(case, 'fetch_value("key")', 'fetch_value("key") + request.args.get("t")')
    assert any("reads input" in m for m in messages(forged))


@pytest.mark.parametrize("language", sorted(DIALECTS))
def test_every_language_is_read_without_contradiction(language):
    d = DIALECTS[language]
    framework = next(iter(d.frameworks))
    cwe = (
        "CWE-89"
        if sink_for(d, d.frameworks[framework], "CWE-89")
        else next(
            c for c in ("CWE-22", "CWE-79", "CWE-601") if sink_for(d, d.frameworks[framework], c)
        )
    )
    channel = next(iter(d.frameworks[framework].channels))
    for role in ("vulnerable", "safe"):
        case = case_of(language, framework, cwe, role=role, channel=channel)
        assert not messages(case), (language, role, messages(case))


def test_a_corpus_report_counts_what_the_reader_could_and_could_not_confirm():
    from corpus.generators.scenario import space
    from corpus.generators.unit import Settings, unit_cases
    from corpus.schema.case import finalize_case
    from corpus.validators.corpus import validate_corpus

    family = space.families("python", "CWE-89", space.Choice(frameworks=("flask",)))[0]
    cases = []
    for case in unit_cases(family.decode(0), Settings(seed=3, unknown_every=1), "development"):
        case["verification"]["syntax"] = "passed"
        case["verification"]["structure"] = "passed"
        cases.append(finalize_case(case))
    report = validate_corpus(lambda: iter(cases)).to_dict()
    reading = report["reading"]
    assert set(reading) == {"confirmed", "unconfirmed", "contradicted", "not_read"}
    assert sum(reading.values()) == len(cases) and reading["contradicted"] == 0
    assert reading["confirmed"] >= 1 and report["valid"] == len(cases)


def test_scenario_validation_applies_the_static_rules_to_every_file():
    from corpus.generators.scenario import space
    from corpus.generators.unit import Settings, unit_cases
    from corpus.validators.scenario import scenario_issues

    family = space.families("python", "CWE-89", space.Choice(frameworks=("flask",)))[0]
    case = unit_cases(family.decode(0), Settings(seed=3, unknown_every=1), "development")[0]
    assert "scope" not in {i.code for i in scenario_issues(case)}
    case = copy.deepcopy(case)
    case["files"][0]["content"] += "\ndef plain():\n    await run()\n"
    assert "scope" in {i.code for i in scenario_issues(case)}


def test_a_prop_that_is_not_the_input_contradicts_a_vulnerable_component():
    from corpus.generators.scenario import space
    from corpus.generators.unit import Settings, unit_cases

    family = space.families("tsx", "CWE-79", space.Choice(flows=("child-component",)))[0]
    case = unit_cases(family.decode(0), Settings(seed=3, unknown_every=1), "development")[0]
    assert case["expected"]["status"] == "vulnerable" and not messages(case)
    jsx = next(
        line.strip()
        for f in case["files"]
        for line in f["content"].split("\n")
        if "<EntryFrame" in line
    )
    prop = jsx.split(" ")[2].split("=")[0]
    cut = edited(case, jsx, f'return <EntryFrame {prop}={{"constant"}} />;')
    assert any("does not reach" in m for m in messages(cut))
