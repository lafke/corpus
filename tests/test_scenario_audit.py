"""Regression tests for defects found when the scenario cases were audited by hand.

Each test states a property that a real program needs and that the first version did not have.
They read the generated text only; nothing is executed, imported or built.
"""

import re

import pytest

from corpus.generators.scenario import DIALECTS, sink_for
from corpus.generators.scenario.build import build
from corpus.generators.spec import Spec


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
