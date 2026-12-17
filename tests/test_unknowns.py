"""Why a case is unknown: every reason is stated, built, validated and read."""

import copy

import pytest

from corpus.generators.scenario import DIALECTS, sink_for
from corpus.generators.scenario.build import build
from corpus.generators.scenario.unknowns import AUTHORIZATION, CONFIG, HELPER, PROVIDER, reasons_of
from corpus.generators.spec import Spec
from corpus.validators.reading import judge
from corpus.validators.scenario import scenario_issues
from tests.test_reading import case_of, edited, messages


def program_of(
    language, framework, cwe, reason, flow="direct", control="straight", layout="single"
):
    d = DIALECTS[language]
    sink = sink_for(d, d.frameworks[framework], cwe)
    channel = next(iter(d.frameworks[framework].channels))
    spec = Spec(
        cwe,
        framework,
        channel,
        flow,
        control,
        "none",
        sink.api,
        "mitigation",
        language,
        layout,
        "scenario",
    )
    return spec, build(spec, "unknown", 0, reason)


def as_case(spec, program):
    case = case_of(
        spec.language,
        spec.framework,
        spec.cwe,
        role="unknown",
        reason=program.features["unknown_reason"],
        channel=spec.channel,
        flow=spec.flow,
        control=spec.control,
        layout=spec.layout,
    )
    case["files"] = [{"path": p, "content": t} for p, t in program.files.items()]
    case["locations"] = program.locations
    case["entrypoints"] = program.entrypoints
    case["features"] = program.features
    return case


def test_every_reason_is_stated_in_the_case():
    for reason in (PROVIDER, HELPER, CONFIG):
        _, program = program_of("python", "flask", "CWE-89", reason)
        assert program.features["unknown_reason"] == reason
        assert program.features["opaque_call"] in "".join(program.files.values())


def test_only_the_provider_reason_replaces_the_source():
    kinds = {}
    for reason in (PROVIDER, HELPER, CONFIG):
        _, program = program_of("python", "flask", "CWE-89", reason)
        kinds[reason] = (
            program.features["input_channel"],
            any(loc["id"] == "source" for loc in program.locations),
        )
    assert kinds[PROVIDER] == ("opaque", False)
    assert kinds[HELPER][1] and kinds[CONFIG][1]
    assert kinds[HELPER][0] == kinds[CONFIG][0] != "opaque"


def test_an_operation_decided_by_a_guard_is_unknown_for_authorization_only():
    d = DIALECTS["python"]
    sink = sink_for(d, d.frameworks["flask"], "CWE-306")
    assert reasons_of(sink) == (AUTHORIZATION,)
    _, program = program_of("python", "flask", "CWE-306", AUTHORIZATION)
    text = "\n".join(program.files.values())
    assert 'if fetch_value("key"):' in text
    d = DIALECTS["python"]
    for cwe in ("CWE-327", "CWE-614"):
        sink = sink_for(d, d.frameworks["flask"], cwe)
        if sink is not None:
            assert reasons_of(sink) == ()


def test_a_reason_the_operation_cannot_have_is_refused():
    with pytest.raises(ValueError, match="cannot be unknown"):
        program_of("python", "flask", "CWE-306", HELPER)


@pytest.mark.parametrize("language", sorted(DIALECTS))
def test_each_reason_validates_and_is_read_without_contradiction(language):
    d = DIALECTS[language]
    framework = next(iter(d.frameworks))
    seen = set()
    for cwe in ("CWE-89", "CWE-22", "CWE-79", "CWE-78", "CWE-306"):
        sink = sink_for(d, d.frameworks[framework], cwe)
        if sink is None:
            continue
        for reason in reasons_of(sink):
            for flow, layout in (("direct", "single"), ("return-value", "service")):
                if layout != "single" and not d.projects:
                    continue
                try:
                    spec, program = program_of(
                        language, framework, cwe, reason, flow, layout=layout
                    )
                except ValueError:
                    continue
                case = as_case(spec, program)
                issues, verdict = judge(case)
                assert not issues, (language, cwe, reason, flow, layout, issues)
                assert verdict == "confirmed", (language, cwe, reason, verdict)
                seen.add(reason)
    assert {PROVIDER, HELPER, CONFIG} <= seen


def test_a_helper_that_is_missing_contradicts_the_reason():
    spec, program = program_of("python", "flask", "CWE-89", HELPER)
    case = as_case(spec, program)
    cut = edited(case, "resolve_value(", "str(")
    assert any("opaque provider" in m for m in messages(cut))


def test_a_gate_that_does_not_hold_the_sink_contradicts_the_reason():
    spec, program = program_of("python", "flask", "CWE-89", CONFIG)
    case = as_case(spec, program)
    assert not messages(case)
    cut = edited(case, 'if fetch_value("key"):', "if True:")
    assert any("opaque provider" in m for m in messages(cut))
    moved = copy.deepcopy(case)
    for file in moved["files"]:
        file["content"] = file["content"].replace(
            'if fetch_value("key"):', 'x = fetch_value("key")\n    if x:'
        )
    assert any("not behind the call" in m for m in messages(moved))


def test_a_helper_case_must_still_read_input_at_its_source():
    spec, program = program_of("python", "flask", "CWE-89", HELPER)
    case = as_case(spec, program)
    forged = copy.deepcopy(case)
    source = next(loc for loc in forged["locations"] if loc["id"] == "source")
    file = next(f for f in forged["files"] if f["path"] == source["file"])
    lines = file["content"].split("\n")
    lines[source["start_line"] - 1] = lines[source["start_line"] - 1].split("=")[0] + '= "constant"'
    file["content"] = "\n".join(lines)
    assert any("does not read input" in m for m in messages(forged))


def unit_unknowns(language="python", cwe="CWE-89", seeds=range(12)):
    from corpus.generators.scenario import space
    from corpus.generators.unit import Settings, unit_cases

    found = []
    for seed in seeds:
        for family in space.families(language, cwe, space.Choice()):
            spec = family.decode(0)
            for case in unit_cases(spec, Settings(seed=seed, unknown_every=1), "development"):
                if case["expected"]["status"] == "unknown":
                    found.append(case)
    return found


def test_the_case_validator_rebuilds_the_reason():
    case = unit_unknowns(seeds=range(1))[0]
    assert "structure" not in {i.code for i in scenario_issues(case)}
    stale = copy.deepcopy(case)
    other = CONFIG if case["features"]["unknown_reason"] != CONFIG else HELPER
    stale["features"]["unknown_reason"] = other
    assert "structure" in {i.code for i in scenario_issues(stale)}


def test_the_reason_is_recorded_as_the_label_basis_detail_and_varies_by_unit():
    from corpus.generators.scenario.unknowns import REASONS

    cases = unit_unknowns(seeds=range(12))
    reasons = {c["features"]["unknown_reason"] for c in cases}
    assert reasons == {PROVIDER, HELPER, CONFIG}
    for case in (c for c in cases if c["generation_method"] == "template"):
        detail = case["verification"]["label_basis"]["detail"]
        assert detail == REASONS[case["features"]["unknown_reason"]]
        assert case["verification"]["label_basis"]["method"] == "undetermined"


def test_an_access_check_is_unknown_for_authorization():
    cases = unit_unknowns(cwe="CWE-306", seeds=range(2))
    assert cases and {c["features"]["unknown_reason"] for c in cases} == {AUTHORIZATION}
