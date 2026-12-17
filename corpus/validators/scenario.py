"""Checks of a scenario case. Each has its own issue code and can fail alone.

``label-realization`` reads only the case and its parse trees: it follows the recorded witness,
the chain of names the value takes, and does not rebuild anything from the generator. ``reading``
(``validators/reading.py``) does not use the witness either: it reads the trees again and finds
the flow, the dead branches and the neutral forms itself. ``scope`` (``validators/static.py``)
finds programs that parse and still cannot run.
``structure`` rebuilds the case from its specification. ``provenance`` checks the identifiers
derived from that specification. None of them proves the security property.
"""

from __future__ import annotations

import itertools
import json
import re
import tomllib
from typing import Any
from xml.etree import ElementTree

from corpus.generators.assemble import Program
from corpus.generators.scenario.build import build
from corpus.generators.scenario.transforms import apply
from corpus.generators.spec import Spec
from corpus.parsers import SEMANTIC_GRAMMARS, nodes, parse
from corpus.semantics import declared_names
from corpus.validators import Issue
from corpus.validators.reading import reading_issues
from corpus.validators.static import static_issues

LOCAL_IMPORTS = (
    re.compile(r'from "\./([\w-]+)(?:\.js)?"'),
    re.compile(r'require_relative "([\w-]+)"'),
    re.compile(r"require_once __DIR__ \. '/([\w-]+)\.php'"),
    re.compile(r"^from (exports|middleware|service|repository|settings) import", re.MULTILINE),
)


def spec_of(case: dict[str, Any]) -> Spec:
    """The specification recorded in ``features.spec``."""
    _, language, cwe, framework, channel, flow, control, technique, layout = case["features"][
        "spec"
    ].split("|")
    return Spec(
        cwe,
        framework,
        channel,
        flow,
        control,
        "none",
        case["features"]["variant"],
        technique,
        language,
        layout,
        "scenario",
    )


def _files(case: dict[str, Any]) -> dict[str, str]:
    return {f["path"]: f["content"] for f in case["files"]}


def _parse_tree(language: str, path: str, content: str):
    extension = SEMANTIC_GRAMMARS[language][0]
    return parse(language, content) if path.endswith(extension) else None


def _manifest_issue(path: str, content: str) -> str | None:
    try:
        if path.endswith(".json"):
            json.loads(content)
        elif path.endswith(".toml"):
            tomllib.loads(content)
        elif path.endswith((".xml", ".csproj")):
            if "<!" in content:
                return "declares a document type or entity"
            ElementTree.fromstring(content)  # noqa: S314 - no document type is accepted
    except (ValueError, ElementTree.ParseError) as error:
        return str(error)
    return None


def _project_issues(case: dict[str, Any], roots: dict) -> list[Issue]:
    issues = []
    files = _files(case)
    stems = {path.rsplit(".", 1)[0] for path in files}
    for path, content in files.items():
        if path not in roots:
            if problem := _manifest_issue(path, content):
                issues.append(Issue("manifest", f"{path}: {problem}"))
            continue
        for pattern in LOCAL_IMPORTS:
            for module in pattern.findall(content):
                if module not in stems:
                    issues.append(Issue("module", f"{path}: imports missing module {module}"))
    for entry in case["entrypoints"]:
        root = roots.get(entry["file"])
        if root is None or entry["function"] not in declared_names([root]):
            issues.append(Issue("entrypoint", f"{entry['function']} is not declared"))
    return issues


def _names_on(root, line: int) -> set[str]:
    """Every token on ``line``, so names, members and literal contents are all found."""
    found = set()
    for node in nodes(root):
        if not node.child_count and node.start_point[0] + 1 == line:
            text = node.text.decode()
            found.update((text, text.lstrip("$")))
    return found


def _returning_function(root, line: int) -> str | None:
    """The function that the return statement on ``line`` belongs to."""
    found = None
    for node in nodes(root):
        kind = node.type
        if not kind.endswith(
            (
                "function_definition",
                "function_declaration",
                "method_declaration",
                "method_definition",
                "method",
                "local_function_statement",
            )
        ):
            continue
        if node.start_point[0] + 1 <= line <= node.end_point[0] + 1:
            named = node.child_by_field_name("name") or next(
                (c for c in node.named_children if c.type.endswith("identifier")), None
            )
            if named is not None:
                found = named.text.decode()  # preorder: the innermost one comes last
    return found


def _witness_issues(case: dict[str, Any], roots: dict) -> list[Issue]:
    features = case["features"]
    lines = {path: text.split("\n") for path, text in _files(case).items()}

    def present(path: str, line: int, token: str) -> bool:
        if path not in roots or not 1 <= line <= len(lines[path]):
            return False
        return token in _names_on(roots[path], line) or token in lines[path][line - 1]

    def bad(message: str) -> list[Issue]:
        return [Issue("label-realization", message)]

    witness = features["witness"]
    if not witness:
        return bad("no witness is recorded")
    for path, line, name in witness:
        if not present(path, line, name):
            return bad(f"{name!r} is not on line {line} of {path}")
    for (path, line, name), (next_path, next_line, next_name) in itertools.pairwise(witness):
        if (path, line) == (next_path, next_line) or name == next_name:
            continue
        returns = re.match(r"\s*return\b", lines[path][line - 1])
        if not returns or _returning_function(roots[path], line) != next_name:
            return bad(f"the chain breaks between {name!r} and {next_name!r}")
    spots = {loc["id"]: loc for loc in case["locations"]}
    sink = spots.get("sink")
    if not sink or not present(sink["file"], sink["start_line"], features["sink_callee"]):
        return bad(f"the sink line does not call {features['sink_callee']!r}")
    source = spots.get("source")
    status = case["expected"]["status"]
    if status != "unknown" and (
        not source or witness[0][:2] != [source["file"], source["start_line"]]
    ):
        return bad("the witness does not start at the source")
    if status == "safe":
        barrier = features["barrier"]
        if not barrier or not present(*barrier):
            return bad("the barrier that removes the weakness is missing")
    elif features["taint"] and witness[-1][:2] != [sink["file"], sink["start_line"]]:
        return bad("the witness does not reach the sink")
    return []


def rebuilt(case: dict[str, Any]) -> Program:
    """The program that the specification and the recorded transformations give."""
    spec = spec_of(case)
    reason = case["features"].get("unknown_reason", "")
    program = build(spec, case["expected"]["status"], case["seed"], reason)
    for step in case["transformations"]:
        program = apply(program, step, spec.language)
    return program


def _provenance_issues(case: dict[str, Any], spec: Spec) -> list[Issue]:
    issues = []
    if spec.key != case["features"]["spec"]:
        issues.append(Issue("provenance", "the specification is not canonical"))
    if case["provenance"]["unit"] != spec.unit_id:
        issues.append(Issue("provenance", "the unit is not derived from the specification"))
    if case["pair_id"] not in (None, spec.pair_id):
        issues.append(Issue("provenance", "the pair is not derived from the specification"))
    if (spec.language, spec.framework, spec.cwe) != (
        case["language"],
        case["framework"],
        case["cwe"],
    ):
        issues.append(Issue("provenance", "the specification names another case"))
    return issues


def scenario_issues(case: dict[str, Any]) -> list[Issue]:
    language = case["language"]
    try:
        spec = spec_of(case)
        roots = {
            path: root
            for path, content in _files(case).items()
            if (root := _parse_tree(language, path, content)) is not None
        }
        issues = _provenance_issues(case, spec) + _project_issues(case, roots)
        issues += _witness_issues(case, roots)
        for path, root in roots.items():
            issues += static_issues(language, path, root)
        issues += reading_issues(case)
    except SyntaxError:
        return []  # reported by the syntax validator
    except (KeyError, ValueError, TypeError, IndexError) as error:
        return [Issue("structure", f"the case cannot be read as a scenario: {error}")]
    try:
        mine, theirs = Program.from_case(case), rebuilt(case)
    except (KeyError, ValueError, TypeError, IndexError, StopIteration) as error:
        return [*issues, Issue("structure", f"the specification does not build: {error}")]
    if (mine.files, mine.locations, mine.entrypoints) != (
        theirs.files,
        theirs.locations,
        theirs.entrypoints,
    ):
        issues.append(Issue("structure", "the files differ from the specification"))
    elif case["features"] != theirs.features:
        issues.append(Issue("structure", "the features differ from the specification"))
    return issues
