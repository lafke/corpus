"""Write the program of one scenario from its specification.

Layouts: ``single`` keeps everything in the handler file; ``service`` moves the data flow into a
service file; ``layered`` adds a repository that holds the sink, a route table, a configuration
file and a dependency manifest; ``pipeline`` is ``layered`` with a middleware file that the value
passes before the service, so that it crosses three files between the source and the sink. The
middleware file is a stage of the call chain. It is not registered with the framework.
``reexport`` is ``layered`` where the handler imports the service function from a module that only
re-exports it.
"""

from __future__ import annotations

import re
from typing import Any

from corpus.generators.assemble import Program
from corpus.generators.names import pick_names
from corpus.generators.rng import DetRandom
from corpus.generators.scenario import DIALECTS, sink_for
from corpus.generators.scenario.flows import COMPONENT_FLOW, SINK_FUNCTION, Ctx, run_flow, wrap
from corpus.generators.scenario.model import Dialect, Line, fill, line
from corpus.generators.scenario.techniques import TECHNIQUES, Place
from corpus.generators.scenario.unknowns import GATES, HELPER, PROVIDER, reasons_of
from corpus.generators.spec import Spec

LAYOUTS = ("single", "service", "layered", "pipeline", "reexport")
#: Layouts in which a repository holds the sink.
HOLDS_SINK = ("layered", "pipeline", "reexport")
#: Flows in which the sink sits in a function or component of its own that gets the value.
SINKED = (SINK_FUNCTION, COMPONENT_FLOW)
ROLES = ("vulnerable", "safe", "unknown")


def _names(d: Dialect, spec: Spec, seed: int) -> dict[str, str]:
    picked = pick_names(DetRandom(seed, spec.key, "names"))
    names = {
        key: d.var(getattr(picked, key))
        for key in (
            [
                "raw",
                "chain_a",
                "chain_b",
                "value",
                "holder",
                "box",
                "param",
                "size",
                "item",
                "default",
                "shown",
            ]
        )
    }
    names["run"] = d.fn(picked.run)
    names["prep"] = d.fn(picked.prep)
    names["pick"] = d.fn("pick_entry")
    names["cls"] = d.type_name(picked.cls.lower())
    for key, word in (
        ("chosen", "picked_entry"),
        ("spare", "spare_entry"),
        ("flag", "mode_flag"),
        ("preset", "preset_entry"),
    ):
        names[key] = d.var(word)
    return names


class _File:
    """The lines of one output file, built from a skeleton with placeholders."""

    def __init__(self, path: str, template: str) -> None:
        self.path = path
        self.template = template

    def render(self, d: Dialect, blocks: dict[str, list[Line]], texts: dict[str, str]):
        out: list[tuple[str, tuple[str, ...]]] = []
        for raw in self.template.split("\n"):
            stripped = raw.strip()
            key = stripped[1:-1] if stripped.startswith("{") and stripped.endswith("}") else ""
            if key in blocks:
                pad = raw[: len(raw) - len(raw.lstrip())]
                for item in blocks[key]:
                    text = pad + d.indent * item.level + item.text if item.text else ""
                    out.append((text, item.tags))
                continue
            tags = ("signature",) if "{params}" in raw else ()
            out.append((fill(raw, **texts), tags))
        kept: list[tuple[str, tuple[str, ...]]] = []
        for text, tags in out:
            if not text and not tags and (not kept or not kept[-1][0]):
                continue
            kept.append((text, tags))
        while kept and not kept[-1][0]:
            kept.pop()
        return kept


def _join(groups: list[list[Line]]) -> list[Line]:
    out: list[Line] = []
    for group in groups:
        if out:
            out.append(line(""))
        out += group
    return out


def build(spec: Spec, role: str, seed: int = 0, reason: str = "") -> Program:
    """The files of one member of a pair. Both members share every name and axis.

    An ``unknown`` member leaves out one part of the vulnerable program; ``reason`` says which.
    """
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}")
    d = DIALECTS[spec.language]
    framework = d.frameworks[spec.framework]
    sink = sink_for(d, framework, spec.cwe)
    if sink is None:
        raise ValueError(f"{spec.cwe} does not apply to {spec.language}/{spec.framework}")
    if spec.layout in HOLDS_SINK and (sink.responds or spec.flow in SINKED):
        raise ValueError("this sink cannot leave the handler")
    if spec.layout != "single" and not d.projects:
        raise ValueError(f"{spec.language} cases stay in one file")
    reason = (reason or PROVIDER) if role == "unknown" else ""
    if reason and reason not in reasons_of(sink):
        raise ValueError(f"{spec.cwe} on {spec.framework} cannot be unknown for {reason}")
    names = _names(d, spec, seed)
    main = Ctx(d, names, asynchronous=framework.asynchronous)
    main.imports.update(framework.imports)
    safe = role == "safe"
    technique = TECHNIQUES[spec.safe_kind]
    raw = names["raw"]

    channel = None if reason == PROVIDER else framework.channels[spec.channel]
    route = ((channel and channel.route) or framework.route).replace("%raw%", raw)
    body: list[Line] = []
    params = ""
    if channel is None:
        main.imports.update(d.opaque_imports)
        body.append(line(fill(d.decl, n=raw, e=d.opaque), "anchor", *main.hop(raw)))
    else:
        main.imports.update(channel.imports)
        if channel.param:
            params = fill(channel.param, raw=raw)
        if channel.read:
            body += [line(text) for text in channel.before]
            read = fill(d.decl, n=raw, e=channel.read)
            body.append(line(read, "source", "anchor", *main.hop(raw)))
    in_signature = channel is not None and not channel.read
    source_hops = main.hop(raw) if in_signature else ()

    middleware = Ctx(d, names, hops=0)
    carrier = raw
    if spec.layout == "pipeline":
        forward_fn = d.fn("forward_entry")
        forward_param = d.var("carried_text")
        forwarded = d.var("forwarded_entry")
        crossing_in = main.hop(raw, forward_fn)
        middleware.hops = main.hops
        inside_in = middleware.hop(forward_fn, forward_param)
        handed = line(fill(d.ret, e=forward_param), *middleware.hop(forward_param))
        block = d.function(forward_fn, d.parameters(forward_param), [handed])
        block[0] = Line(d.module_prefix + block[0].text, 0, block[0].tags + inside_in)
        middleware.decls.append(block)
        main.hops = middleware.hops
        call = fill(d.module_call, m=d.type_name("middleware"), f=forward_fn, args=raw)
        body.append(
            line(fill(d.decl, n=forwarded, e=call), *crossing_in, *main.hop(forward_fn, forwarded))
        )
        if d.module_import:
            main.imports.add(
                fill(
                    d.module_import,
                    m=d.file(d.module_name("middleware"))[: -len(d.extension)],
                    f=forward_fn,
                )
            )
        carrier = forwarded

    service = Ctx(d, names, hops=0, asynchronous=framework.asynchronous)
    repository = Ctx(d, names, hops=0)
    exports = Ctx(d, names, hops=0)
    files: list[tuple[_File, Ctx, list[Line], str]] = []
    modules = spec.layout != "single"
    flow_ctx = service if modules else main
    flow_ctx.hops = main.hops

    moved: list[Line] = []
    value = raw
    entry_fn = d.fn("prepare_entry")
    service_param = d.var("given_text") if modules else ""
    if modules:
        value = service_param
    if spec.flow not in SINKED:
        start = value
        if modules:
            main.hops = flow_ctx.hops
            crossing = main.hop(carrier, entry_fn)
            flow_ctx.hops = main.hops
            inside = flow_ctx.hop(entry_fn, start)
        moved, value = run_flow(flow_ctx, spec.flow, value)
    if reason == HELPER:
        flow_ctx.imports.update(d.opaque_apply_imports or d.opaque_imports)
        resolved = d.var("resolved_entry")
        moved = [*moved, flow_ctx.bind(resolved, fill(d.opaque_apply, e=value), value)]
        value = resolved

    def sink_part(ctx: Ctx, v: str, stop: str) -> list[Line]:
        def core(current: str, leave: str) -> list[Line]:
            lines = technique(Place(ctx, sink, current, leave, safe), safe)
            if reason in GATES:
                ctx.imports.update(d.opaque_imports)
                return d.cond(d.opaque, lines)
            return lines

        return wrap(ctx, spec.control, v, core, stop)

    if spec.layout == "single":
        body += moved
        if spec.flow == SINK_FUNCTION:
            name, param = names["run"], names["param"]
            call = line(
                f"{name}({value}){';' if d.decl.endswith(';') else ''}", *main.hop(value, name)
            )
            inside = main.hop(name, param)
            block = d.function(
                name, d.parameters(param), sink_part(main, param, d.stop), returns=False
            )
            block[0] = Line(block[0].text, 0, block[0].tags + inside)
            main.decls.append(block)
            body.append(call)
        elif spec.flow == COMPONENT_FLOW:
            name, param = d.type_name("entry_frame"), names["param"]
            call = line(fill(d.component_call, name=name, n=param, v=value), *main.hop(value, name))
            inside = main.hop(name, param)
            header = fill(d.component_func, name=name, params=fill(d.component_params, n=param))
            block = d.block(header, sink_part(main, param, framework.reject), "def:" + name)
            block[0] = Line(block[0].text, 0, block[0].tags + inside)
            main.decls.append(block)
            body.append(call)
        else:
            body += sink_part(main, value, framework.reject)
    else:
        ret = line(fill(d.ret, e=value), *flow_ctx.hop(value))
        # A flow that awaits can only live in an asynchronous function, and its caller waits.
        awaits = any(re.search(r"\bawait\b", x.text) for x in moved)
        block = d.function(entry_fn, d.parameters(service_param), [*moved, ret], awaits=awaits)
        block[0] = Line(d.module_prefix + block[0].text, 0, block[0].tags + inside)
        service.decls.append(block)
        main.hops = flow_ctx.hops
        if d.module_import:
            facade = "exports" if spec.layout == "reexport" else "service"
            main.imports.add(
                fill(
                    d.module_import,
                    m=d.file(d.module_name(facade))[: -len(d.extension)],
                    f=entry_fn,
                )
            )
            if spec.layout == "reexport":
                exports.imports.add(
                    fill(
                        d.reexport,
                        m=d.file(d.module_name("service"))[: -len(d.extension)],
                        f=entry_fn,
                    )
                )
        result = d.var("service_entry")
        call = fill(d.module_call, m=d.type_name("service"), f=entry_fn, args=carrier)
        if awaits:
            call = fill(d.await_call, e=call)
        body.append(line(fill(d.decl, n=result, e=call), *crossing, *main.hop(entry_fn, result)))
        value = result
        if spec.layout in HOLDS_SINK:
            store_fn = d.fn("load_entry")
            store_param = d.var("lookup_key")
            call = fill(d.module_call, m=d.type_name("repository"), f=store_fn, args=value)
            body.append(
                line(call + (";" if d.decl.endswith(";") else ""), *main.hop(value, store_fn))
            )
            if d.module_import:
                main.imports.add(
                    fill(
                        d.module_import,
                        m=d.file(d.module_name("repository"))[: -len(d.extension)],
                        f=store_fn,
                    )
                )
            repository.hops = main.hops
            inside_store = repository.hop(store_fn, store_param)
            block = d.function(
                store_fn,
                d.parameters(store_param),
                sink_part(repository, store_param, d.stop),
                returns=False,
            )
            block[0] = Line(d.module_prefix + block[0].text, 0, block[0].tags + inside_store)
            repository.decls.append(block)
        else:
            body += sink_part(main, value, framework.reject)

    last = next((x for x in reversed(body) if x.text and x.text != d.end), None)
    ends = last is not None and last.level == 0 and last.text.lstrip().startswith("return")
    if framework.done and not ends:
        body.append(line(framework.done))

    ext = d.extension
    entry_path = d.file(d.module_name("handler"))
    files.append((_File(entry_path, framework.template), main, body, params))
    if modules:
        files.append((_File(d.file(d.module_name("service")), d.module), service, [], ""))
    if spec.layout == "pipeline":
        files.append((_File(d.file(d.module_name("middleware")), d.module), middleware, [], ""))
    if spec.layout == "reexport":
        files.append((_File(d.file(d.module_name("exports")), d.module), exports, [], ""))
    if spec.layout in HOLDS_SINK:
        files.append((_File(d.file(d.module_name("repository")), d.module), repository, [], ""))

    contents: dict[str, str] = {}
    locations: dict[str, dict[str, Any]] = {}
    witness: list[tuple[int, str, int]] = []
    barrier: list[Any] = []
    anchor: list[Any] = []
    for file, ctx, file_body, signature in files:
        name = file.path[: -len(ext)]
        imports = sorted(ctx.imports)
        blocks = {
            "imports": [line(text) for item in imports for text in item.split("\n")],
            "decls": _join(ctx.decls),
            "body": file_body,
        }
        texts = {
            "params": signature,
            "module": name,
            "package": framework.package,
            "route": route,
        }
        rendered = file.render(d, blocks, texts)
        if signature and in_signature:
            rendered = [
                (
                    t,
                    (
                        *tags,
                        "source",
                        "anchor",
                        *(f"{h.rsplit(':', 1)[0]}:{raw}" for h in source_hops),
                    ),
                )
                if "signature" in tags
                else (t, tags)
                for t, tags in rendered
            ]
        contents[file.path] = "\n".join(t for t, _ in rendered) + "\n"
        for number, (_, tags) in enumerate(rendered, start=1):
            for tag in tags:
                kind, _, rest = tag.partition(":")
                if kind in ("source", "sink") and kind not in locations:
                    locations[kind] = dict(
                        id=kind, role=kind, file=file.path, start_line=number, end_line=number
                    )
                elif kind == "hop":
                    order, _, carrier = rest.partition(":")
                    witness.append((int(order), file.path, number, carrier))
                elif kind == "barrier" and not barrier:
                    barrier = [file.path, number, rest]
                elif kind == "anchor":
                    anchor = [file.path, number]

    if spec.layout in HOLDS_SINK:
        contents.update(d.support_files(spec, framework))

    features = {
        "input_channel": "opaque" if reason == PROVIDER else spec.channel,
        "data_flow": spec.flow,
        "control_flow": spec.control,
        "prelude": "none",
        "layout": spec.layout,
        "technique": spec.safe_kind,
        "variant": sink.api,
        "sink_callee": (
            sink.good_api
            if safe and spec.safe_kind in ("mitigation", "wrong-context", "decoy-sink")
            else ""
        )
        or sink.api,
        "mitigation": spec.safe_kind if safe else None,
        "source_api": d.opaque if channel is None else (channel.read or channel.param),
        "taint": sink.taint,
        "witness": [[f, n, c] for _, f, n, c in sorted(witness)],
        "barrier": barrier if safe else [],
        "anchor": anchor,
        "source_bound": not in_signature,
        "hash_scheme": "semantic-1",
        "spec": spec.key,
    }
    if reason:
        features["unknown_reason"] = reason
        features["opaque_call"] = d.opaque_apply.split("{e}")[0] if reason == HELPER else d.opaque
    entry = {"file": entry_path, "function": framework.entry, "kind": framework.kind}
    ordered = [locations[k] for k in ("source", "sink") if k in locations]
    return Program(contents, ordered, [entry], features)
