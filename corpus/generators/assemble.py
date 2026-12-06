"""Write the programs of a contrast pair from a specification."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from corpus.generators.builder import Body, FileBuilder, Line, function_block, literal
from corpus.generators.frameworks import FRAMEWORKS, Channel
from corpus.generators.names import Names
from corpus.generators.spec import Spec
from corpus.generators.templates import CATEGORIES
from corpus.generators.templates.base import CONSTANT_SOURCE, Ctx, Sink

ROLES = ("vulnerable", "safe", "unknown")

CHANNEL_PHRASES = {
    "query-arg": "a query argument",
    "query-subscript": "a query argument",
    "form-field": "a form field",
    "route-param": "a route parameter",
    "header": "a request header",
    "cookie": "a cookie",
    "json-body": "a JSON body field",
    "body": "the request body",
    "query-param": "a query parameter",
    "query-default": "a query parameter",
    "path-param": "a path parameter",
    "body-field": "a body field",
    "argv": "a command line argument",
    "input": "standard input",
    "environment": "an environment variable",
    "stdin-line": "standard input",
    "stdin-read": "standard input",
    "argparse": "a command line argument",
    "opaque": "an external value store",
}
FRAMEWORK_PHRASES = {
    "flask": "A Flask handler",
    "django": "A Django view",
    "fastapi": "A FastAPI endpoint",
    "none": "A command line program",
}

#: A channel whose provenance the case does not show. It makes the label undeterminable.
OPAQUE = Channel(
    "opaque",
    "call",
    "fetch_value",
    (('{raw} = fetch_value("key")', False),),
    imports=(("config_store", "fetch_value"),),
)


@dataclass
class Program:
    """The files of a case with its locations and entrypoints, before it becomes a record."""

    files: dict[str, str]
    locations: list[dict[str, Any]]
    entrypoints: list[dict[str, Any]]
    features: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_case(cls, case: dict[str, Any]) -> Program:
        """The program of a case record, as a copy."""
        return cls(
            files={f["path"]: f["content"] for f in case["files"]},
            locations=copy.deepcopy(case["locations"]),
            entrypoints=copy.deepcopy(case["entrypoints"]),
            features=copy.deepcopy(case["features"]),
        )


def describe(spec: Spec, role: str, subject: str) -> str:
    channel = "opaque" if role == "unknown" else spec.channel
    return (
        f"{FRAMEWORK_PHRASES[spec.framework]} reads {CHANNEL_PHRASES[channel]} "
        f"and passes it on to {subject}."
    )


def _emitter(spec: Spec, role: str):
    category = CATEGORIES[spec.cwe]
    variant = next(v for v in category.variants if v.id == spec.variant)
    if role in ("vulnerable", "unknown") or spec.safe_kind == CONSTANT_SOURCE:
        return variant.vulnerable, ()
    mitigation = variant.mitigations[spec.safe_kind]
    return mitigation.emit, mitigation.evidence


def build_program(spec: Spec, role: str, names: Names) -> Program:
    """The code of one member of a pair. Both members share every name and axis."""
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}")
    category = CATEGORIES[spec.cwe]
    fw = FRAMEWORKS[spec.framework]
    variant = next(v for v in category.variants if v.id == spec.variant)
    channel = OPAQUE if role == "unknown" else fw.channels[spec.channel]
    emitter, evidence = _emitter(spec, role)
    decoy = role == "safe" and spec.safe_kind == CONSTANT_SOURCE

    entry = FileBuilder(fw.entry_files[names.choice % len(fw.entry_files)])
    helper = FileBuilder(f"{names.module}.py")
    fw.setup(entry)
    for module, name in channel.imports:
        entry.imp_from(module, name) if name else entry.imp(module)

    body = Body()
    if channel.kind == "call":
        for text, is_source in channel.statements:
            tag = "source" if is_source and role != "unknown" else None
            body.add(text.format(raw=names.raw), tag)
    value = names.raw
    if spec.prelude == "nonempty-check":
        with body.block(f"if not {value}:"):
            fw.exit(body, "missing")
    elif spec.prelude == "length-limit":
        with body.block(f"if len({value}) > 128:"):
            fw.exit(body, "too long")
    elif spec.prelude == "strip":
        body.add(f"{names.prelude} = {value}.strip()")
        value = names.prelude

    value = _flow(spec.flow, body, entry, helper, names, value)

    core_value = value
    if decoy:
        body.add(f"{names.size} = len({value})")
        body.add(f"{names.default} = {variant.constant or category.constant}")
        core_value = names.default

    sinks: list[Sink] = []
    inline = not spec.flow.startswith("sink-")
    if not inline:
        target = entry if spec.flow == "sink-helper" else helper
        helper_body = Body()
        sinks.append(emitter(Ctx(helper_body, target, fw, names, names.param, in_helper=True)))
        helper_body.add(f"return {names.result}")
        target.add_block(function_block([], f"def {names.run}({names.param}):", helper_body))
        if target is helper:
            entry.imp_from(names.module, names.run)

    def emit_core(inner: Body, val: str) -> None:
        if inline:
            sinks.append(emitter(Ctx(inner, entry, fw, names, val)))
        else:
            inner.add(f"{names.result} = {names.run}({val})")

    _control(spec.control, body, names, core_value, emit_core)

    if category.final is not None:
        sink = category.final(Ctx(body, entry, fw, names, ""), names.result)
        sinks = [sink]
    else:
        fw.respond(body, names.result)
    sink = sinks[0]

    params = fw.handler_params(names, channel)
    handler = names.main if spec.framework == "none" else names.handler
    entry.add_block(
        function_block(
            fw.decorators(names, channel),
            f"def {handler}({', '.join(params)}):",
            body,
            tag_def="source" if channel.kind == "param" and role != "unknown" else None,
        )
    )
    entry.tail = fw.tail(names)

    files: dict[str, str] = {}
    locations: list[dict[str, Any]] = []
    for builder in (entry, helper):
        if builder is helper and spec.flow not in ("value-helper-module", "sink-module"):
            continue
        text, tags = builder.render()
        files[builder.path] = text
        for tag, (first, last) in sorted(tags.items()):
            locations.append(
                {
                    "id": tag,
                    "role": tag,
                    "file": builder.path,
                    "start_line": first,
                    "end_line": last,
                }
            )
    locations.sort(key=lambda loc: ("source", "sink").index(loc["id"]))
    features = {
        "input_channel": channel.id,
        "data_flow": spec.flow,
        "control_flow": spec.control,
        "prelude": spec.prelude,
        "variant": spec.variant,
        "sink_callee": sink.callee,
        "sink_args": list(sink.args),
        "mitigation": spec.safe_kind if role == "safe" else None,
        "evidence": list(evidence),
        "source_kind": "opaque" if role == "unknown" else channel.kind,
        "source_api": channel.source_api,
    }
    return Program(
        files=files,
        locations=locations,
        entrypoints=[{"file": entry.path, "function": handler, "kind": fw.entry_kind}],
        features=features,
    )


def _flow(
    flow: str, body: Body, entry: FileBuilder, helper: FileBuilder, names: Names, value: str
) -> str:
    """Write how the value reaches the sink and return the name that carries it."""
    if flow == "local-chain":
        body.add(f"{names.chain_a} = {value}")
        body.add(f"{names.chain_b} = {names.chain_a}")
        return names.chain_b
    if flow == "container":
        body.add(f"{names.holder} = {{{literal(names.key)}: {value}}}")
        body.add(f"{names.value} = {names.holder}[{literal(names.key)}]")
        return names.value
    if flow == "class-field":
        entry.add_block(
            [
                Line(0, f"class {names.cls}:"),
                Line(1, f"def __init__(self, {names.field}):"),
                Line(2, f"self.{names.field} = {names.field}"),
            ]
        )
        body.add(f"{names.box} = {names.cls}({value})")
        body.add(f"{names.value} = {names.box}.{names.field}")
        return names.value
    if flow in ("value-helper", "value-helper-module"):
        prep = [
            Line(0, f"def {names.prep}({names.param}):"),
            Line(1, f"return str({names.param}).strip()"),
        ]
        if flow == "value-helper":
            entry.add_block(prep)
        else:
            helper.add_block(prep)
            entry.imp_from(names.module, names.prep)
        body.add(f"{names.value} = {names.prep}({value})")
        return names.value
    return value


def _control(control: str, body: Body, names: Names, value: str, emit_core) -> None:
    """Wrap the call to the core in the requested control flow."""
    if control != "straight":
        body.add(f"{names.result} = None")
    if control == "straight":
        emit_core(body, value)
    elif control == "branch-truthy":
        with body.block(f"if {value}:"):
            emit_core(body, value)
    elif control == "branch-length":
        with body.block(f"if len({value}) < 256:"):
            emit_core(body, value)
    elif control == "loop":
        with body.block(f"for {names.item} in [{value}]:"):
            emit_core(body, names.item)
    elif control == "try-except":
        with body.block("try:"):
            emit_core(body, value)
        with body.block("except Exception:"):
            body.add(f"{names.result} = None")
    else:
        raise ValueError(f"unknown control flow {control!r}")
