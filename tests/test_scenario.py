"""The opt-in scenario generator: every axis of every language, and the pipeline over it."""

import json

import pytest

from corpus.generators.scenario import DIALECTS
from corpus.generators.scenario import space as scenario_space
from corpus.generators.scenario.build import build
from corpus.generators.scenario.flows import CONTROLS
from corpus.generators.scenario.techniques import HARD_NEGATIVES
from corpus.generators.unit import Settings, unit_cases
from corpus.pipelines.generate import verify

LANGUAGES = (
    "csharp",
    "go",
    "java",
    "javascript",
    "kotlin",
    "php",
    "python",
    "ruby",
    "tsx",
    "typescript",
)
SETTINGS = Settings(seed=3, unknown_every=1)


def cases_of(spec):
    return unit_cases(spec, SETTINGS, "development")


def problems(spec):
    found = []
    for case in cases_of(spec):
        codes = verify(case, "Apache-2.0")
        found += [(spec.key, case["expected"]["status"], codes)] if codes else []
    return found


def families(language, **choice):
    picked = scenario_space.Choice(**{axis: (value,) for axis, value in choice.items()})
    for cwe in scenario_space.cwes_of(language):
        yield from scenario_space.families(language, cwe, picked)


def test_every_language_is_registered():
    assert tuple(sorted(DIALECTS)) == LANGUAGES


@pytest.mark.parametrize("language", LANGUAGES)
def test_each_framework_weakness_and_technique_is_valid(language):
    """One specification for each, rotating through the channels, routes and controls."""
    seen, found = set(), []
    for index, family in enumerate(families(language)):
        keys = {(family.framework, family.cwe), (family.framework, family.technique)}
        if keys <= seen:
            continue
        seen |= keys
        size = len(family.channels) * len(family.routes) * len(family.controls)
        found += problems(family.decode(index * 7919 % size))
    assert not found, found[:5]


@pytest.mark.parametrize("language", LANGUAGES)
def test_each_data_flow_and_layout_is_valid(language):
    seen, found = set(), []
    for family in families(language):
        for rank in range(len(family.routes)):
            spec = family.decode(rank * len(family.controls))
            if (spec.flow, spec.layout) not in seen:
                seen.add((spec.flow, spec.layout))
                found += problems(spec)
    assert not found, found[:5]
    assert {layout for _, layout in seen} >= ({"single"} if language == "tsx" else {"layered"})


@pytest.mark.parametrize("language", LANGUAGES)
def test_each_control_flow_is_valid(language):
    family = next(families(language, techniques="mitigation"))
    found = []
    for control in CONTROLS:
        rank = family.controls.index(control)
        found += problems(family.decode(rank))
    assert not found, found[:5]


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_input_channel_is_valid(language):
    seen, found = set(), []
    for family in families(language, techniques="mitigation"):
        for position, channel in enumerate(family.channels):
            if (family.framework, channel) not in seen:
                seen.add((family.framework, channel))
                rank = position * len(family.routes) * len(family.controls)
                found += problems(family.decode(rank))
    assert not found, found[:5]


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_hard_negative_technique_exists(language):
    techniques = {family.technique for family in families(language)}
    expected = set(HARD_NEGATIVES) - ({"wrong-context"} if language == "tsx" else set())
    assert techniques >= expected | {"mitigation"}


def test_the_members_of_a_pair_differ_and_carry_both_labels():
    family = next(families("python", techniques="mitigation"))
    cases = [c for c in cases_of(family.decode(0)) if c["generation_method"] == "template"]
    by_status = {c["expected"]["status"]: c for c in cases}
    assert set(by_status) == {"vulnerable", "safe", "unknown"}
    assert by_status["vulnerable"]["structure_hash"] != by_status["safe"]["structure_hash"]
    assert by_status["vulnerable"]["pair_id"] == by_status["safe"]["pair_id"]
    assert by_status["unknown"]["pair_id"] is None


def test_an_unknown_case_is_not_labelled_safe():
    family = next(families("python", techniques="mitigation"))
    unknown = [c for c in cases_of(family.decode(0)) if c["expected"]["status"] == "unknown"]
    assert unknown
    assert all(not c["features"]["barrier"] for c in unknown)


# --------------------------------------------------------------------- independent checks


def layered_case():
    family = next(families("python", layouts="layered", techniques="mitigation"))
    case = cases_of(family.decode(0))[0]
    assert not verify(json.loads(json.dumps(case)), "Apache-2.0")
    return case


def codes_after(change):
    case = layered_case()
    change(case)
    return verify(case, "Apache-2.0")


def test_a_broken_witness_fails_label_realization():
    def change(case):
        case["features"]["witness"][-1][2] = "elsewhere"

    assert "label-realization" in codes_after(change)


def test_a_missing_project_file_is_reported():
    def change(case):
        case["files"] = [f for f in case["files"] if not f["path"].startswith("repository")]

    codes = codes_after(change)
    assert "structure" in codes


def test_another_variant_fails_the_rebuild():
    def change(case):
        case["features"]["variant"] = "another"

    assert codes_after(change)


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_same_specification_gives_the_same_cases(language):
    spec = next(families(language)).decode(1)
    assert cases_of(spec) == cases_of(spec)


@pytest.mark.parametrize("language", [x for x in LANGUAGES if x != "tsx"])
def test_a_decoy_sink_leaves_one_location(language):
    """The dangerous call is made twice; only the call that takes the input is located."""
    family = next(families(language, techniques="decoy-sink"))
    for case in cases_of(family.decode(0)):
        assert not verify(case, "Apache-2.0")
        text = "\n".join(f["content"] for f in case["files"])
        assert text.count(case["features"]["variant"]) >= 2
        assert len([x for x in case["locations"] if x["role"] == "sink"]) == 1


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_members_of_a_pair_never_share_a_structure_hash(language):
    """Otherwise the duplicate check would drop the pair as two copies of one case."""
    seen, same = set(), []
    for family in families(language):
        if (family.framework, family.technique) in seen:
            continue
        seen.add((family.framework, family.technique))
        shapes = {}
        for case in cases_of(family.decode(0)):
            if case["generation_method"] == "template" and case["pair_id"]:
                shapes[case["expected"]["status"]] = case["structure_hash"]
        if shapes.get("safe") is not None and shapes["safe"] == shapes.get("vulnerable"):
            same.append(family.decode(0).key)
    assert not same, same[:5]


def test_react_cases_stay_in_one_component():
    """A hook may only be called by a component, so TSX has no service or repository file."""
    layouts = {layout for family in families("tsx") for _, layout in family.routes}
    assert layouts == {"single"}


@pytest.mark.parametrize("language", LANGUAGES)
def test_independent_field_pairs_differ_only_in_the_field_that_is_read(language):
    """The same object holds the input in one field and a constant in the other."""
    d = DIALECTS[language]
    found = 0
    for family in families(language, techniques="independent-field"):
        spec = family.decode(0)
        unsafe, safe = (build(spec, role, 0) for role in ("vulnerable", "safe"))
        a, b = (next(iter(p.files.values())) for p in (unsafe, safe))
        names = {p.features["spec"] for p in (unsafe, safe)}
        assert len(names) == 1
        # the two members declare the pair identically and read its two fields
        assert d.field_pair.replace("{o}", "") in "".join(safe.files.values())
        assert d.field_pair.replace("{o}", "") not in "".join(unsafe.files.values())
        assert a != b or len(unsafe.files) > 1
        found += 1
        if found == 3:
            break
    assert found


@pytest.mark.parametrize("language", [x for x in LANGUAGES if x != "tsx"])
def test_the_pipeline_layout_passes_the_value_through_a_middleware_file(language):
    """Handler, middleware, service and repository: the witness crosses all four files."""
    d = DIALECTS[language]
    found = 0
    for family in families(language, layouts="pipeline"):
        spec = family.decode(0)
        program = build(spec, "vulnerable", 0)
        names = " ".join(program.files).lower()
        assert "middleware" in names and "service" in names and "repository" in names
        crossed = [f for f, _, _ in program.features["witness"]]
        assert sum(1 for f in dict.fromkeys(crossed) if "middleware" in f.lower()) == 1
        assert len(set(crossed)) == 4
        assert not problems(spec), spec.key
        assert d.projects
        found += 1
        if found == 2:
            break
    assert found


def test_a_dialect_without_projects_has_no_pipeline_layout():
    assert not DIALECTS["tsx"].projects
    assert not any(True for _ in families("tsx", layouts="pipeline"))


@pytest.mark.parametrize("language", ["python", "javascript", "typescript"])
def test_the_reexport_layout_imports_the_service_from_a_module_that_only_reexports(language):
    found = 0
    for family in families(language, layouts="reexport"):
        spec = family.decode(0)
        program = build(spec, "vulnerable", 0)
        facade = next(text for path, text in program.files.items() if path.startswith("exports."))
        handler = next(text for path, text in program.files.items() if path.startswith("handler."))
        service = next(text for path, text in program.files.items() if path.startswith("service."))
        assert "prepare" in facade.lower() and "service" in facade
        assert "def " not in facade and "function" not in facade and "=" not in facade
        imports = [x for x in handler.split("\n") if x.startswith(("import ", "from "))]
        assert any("exports" in x for x in imports)
        assert not any("service" in x for x in imports)
        assert "prepare" in service.lower()
        assert not problems(spec), spec.key
        found += 1
        if found == 2:
            break
    assert found


@pytest.mark.parametrize("language", ["go", "java", "csharp", "kotlin", "ruby", "php", "tsx"])
def test_a_language_without_a_reexport_statement_has_no_reexport_layout(language):
    assert not any(True for _ in families(language, layouts="reexport"))


def test_the_child_component_flow_holds_the_sink_in_a_component_that_gets_the_value_as_a_prop():
    found = 0
    for family in families("tsx", flows="child-component"):
        spec = family.decode(0)
        text = next(iter(build(spec, "vulnerable", 0).files.values()))
        assert "<EntryFrame " in text and "function EntryFrame(" in text
        assert text.index("function EntryFrame") < text.index("export function Handler")
        assert not problems(spec), spec.key
        found += 1
    assert found >= 2


def test_only_a_language_with_components_has_the_child_component_flow():
    assert not any(True for _ in families("python", flows="child-component"))
    assert not any(True for _ in families("javascript", flows="child-component"))
