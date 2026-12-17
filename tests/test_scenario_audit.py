"""Regression tests for defects found when the scenario cases were audited by hand.

Each test states a property that a real program needs and that the first version did not have.
They read the generated text only; nothing is executed, imported or built.
"""

import re

import pytest

from corpus.generators.scenario import DIALECTS, sink_for
from corpus.generators.scenario.build import build
from corpus.generators.scenario.techniques import TECHNIQUES
from corpus.generators.spec import Spec
from corpus.parsers import SEMANTIC_GRAMMARS, parse
from corpus.validators.static import static_issues


def program(
    language,
    framework,
    cwe,
    channel="query",
    flow="direct",
    control="straight",
    technique="mitigation",
    layout="single",
    role="vulnerable",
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
    return build(spec, role, 0)


def entry(language, framework, cwe, **axes):
    files = program(language, framework, cwe, **axes).files
    return next(text for path, text in files.items() if "handler" in path.lower())


# ------------------------------------------------------------------------- path parameters

PATH_ROUTES = {
    ("python", "flask"): r'route\("/items/<(\w+)>"',
    ("python", "fastapi"): r'post\("/items/\{(\w+)\}"',
    ("java", "spring"): r'RequestMapping\("/items/\{term\}"',
    ("kotlin", "spring"): r'RequestMapping\("/items/\{term\}"',
    ("ruby", "sinatra"): r'post\("/items/:id"',
}


@pytest.mark.parametrize(("language", "framework"), PATH_ROUTES)
def test_a_path_parameter_is_declared_in_the_route(language, framework):
    """A path value that no route declares is never set, so the sink would not see input."""
    text = entry(language, framework, "CWE-89", channel="path")
    found = re.search(PATH_ROUTES[(language, framework)], text)
    assert found, text
    if language == "python":
        assert f"({found.group(1)}" in text or f"({found.group(1)})" in text


@pytest.mark.parametrize(("language", "framework"), PATH_ROUTES)
def test_other_channels_keep_the_plain_route(language, framework):
    text = entry(
        language, framework, "CWE-89", channel="query" if framework != "sinatra" else "form"
    )
    assert "/items/" not in text


def test_fastapi_path_parameters_have_no_default():
    """FastAPI rejects a default on a path parameter when the application is built."""
    text = entry("python", "fastapi", "CWE-89", channel="path")
    assert "Path()" in text
    assert 'Path("")' not in text


# ------------------------------------------------------------------------- coherent programs


def static_problems(language, framework, cwe, **axes):
    found = []
    for path, text in program(language, framework, cwe, **axes).files.items():
        if path.endswith(SEMANTIC_GRAMMARS[language][0]):
            found += [str(i) for i in static_issues(language, path, parse(language, text))]
    return found


def test_go_declares_nothing_it_does_not_read():
    found = []
    for technique in TECHNIQUES:
        for role in ("vulnerable", "safe"):
            found += static_problems("go", "net-http", "CWE-89", technique=technique, role=role)
    assert not found, found


@pytest.mark.parametrize("language", ["java", "kotlin", "csharp", "go", "python", "ruby", "php"])
def test_recursion_compares_an_integer_with_an_integer(language):
    framework = next(iter(DIALECTS[language].frameworks))
    assert not static_problems(language, framework, "CWE-89", flow="recursion")


@pytest.mark.parametrize("language", ["javascript", "typescript"])
@pytest.mark.parametrize("flow", ["async", "promise"])
def test_awaited_flows_live_in_async_functions(language, flow):
    for layout in ("single", "service", "layered"):
        assert not static_problems(language, "express", "CWE-89", flow=flow, layout=layout)
    service = program(language, "express", "CWE-89", flow=flow, layout="service").files
    text = next(t for p, t in service.items() if "service" in p)
    assert "export async function" in text
    handler = entry(language, "express", "CWE-89", flow=flow, layout="service")
    assert "await prepareEntry(" in handler


def test_websocket_handlers_await_instead_of_starting_a_loop():
    """``asyncio.run`` inside a running event loop raises, so the sink would not be reached."""
    for layout in ("single", "service"):
        files = program(
            "python", "websockets", "CWE-89", channel="websocket", flow="async", layout=layout
        ).files
        assert not any("asyncio.run" in text for text in files.values())
        assert not static_problems(
            "python", "websockets", "CWE-89", channel="websocket", flow="async", layout=layout
        )
    service = program(
        "python", "websockets", "CWE-89", channel="websocket", flow="async", layout="service"
    ).files
    assert "async def prepare_entry" in next(t for p, t in service.items() if "service" in p)


def test_a_lambda_in_a_sink_captures_a_local_that_is_assigned_once():
    """Java rejects a lambda over a variable that changes; a reassigning flow must not feed one."""
    found = []
    for technique in ("mitigation", "overwrite", "safe-branch", "context-sensitive"):
        for flow in ("reassignment", "direct"):
            found += static_problems(
                "java", "servlet", "CWE-643", flow=flow, technique=technique, role="safe"
            )
    assert not found, found
