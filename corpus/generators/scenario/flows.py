"""Data flows and control flows, written once over a dialect.

A flow writes statements that carry ``value`` to a new variable and records each hop of the
value as ``(line, name)`` pairs, the witness that validation checks against the parsed code.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from corpus.generators.scenario.model import Dialect, Line, fill, line


@dataclass
class Ctx:
    """What a flow or technique adds to a file, and the witness it leaves behind."""

    d: Dialect
    names: dict[str, str]
    decls: list[list[Line]] = field(default_factory=list)
    imports: set[str] = field(default_factory=set)
    hops: int = 0
    #: Statements of the asynchronous flow that the handler's framework needs, if any.
    asynchronous: tuple[str, ...] = ()

    def hop(self, *names: str) -> tuple[str, ...]:
        """Tags for one line that the value passes, naming the carriers in order."""
        tags = []
        for name in names:
            self.hops += 1
            tags.append(f"hop:{self.hops:03d}:{name}")
        return tuple(tags)

    def bind(self, target: str, expression: str, source: str) -> Line:
        return line(fill(self.d.decl, n=target, e=expression), *self.hop(source, target))


def _direct(ctx: Ctx, v: str) -> tuple[list[Line], str]:
    return [], v


def _local_chain(ctx: Ctx, v: str):
    a, b = ctx.names["chain_a"], ctx.names["chain_b"]
    return [ctx.bind(a, v, v), ctx.bind(b, a, a)], b


def _reassign(ctx: Ctx, v: str):
    a = ctx.names["chain_a"]
    first = line(fill(ctx.d.decl, n=a, e=ctx.d.q(ctx.d.constant)))
    return [first, line(fill(ctx.d.assign, n=a, e=v), *ctx.hop(v, a))], a


def _helper(
    ctx: Ctx, v: str, name: str, param: str, body: Callable[[], list[Line]], call: str, out: str
):
    """A function declared next to the handler and called once with the value."""
    d = ctx.d
    before = ctx.hop(v, name)
    inside = ctx.hop(name, param)
    block = d.function(name, d.parameters(param), body())
    block[0] = Line(block[0].text, 0, block[0].tags + inside)
    ctx.decls.append(block)
    after = ctx.hop(name, out)
    return [line(fill(d.decl, n=out, e=call), *before, *after)], out


def _returns(ctx: Ctx, expression: str, *names: str) -> Line:
    """A return statement the value passes through."""
    return line(fill(ctx.d.ret, e=expression), *ctx.hop(*names))


def _return_value(ctx: Ctx, v: str):
    name, param = ctx.names["prep"], ctx.names["param"]

    def body() -> list[Line]:
        return [_returns(ctx, param, param)]

    return _helper(ctx, v, name, param, body, f"{name}({v})", ctx.names["value"])


def _multi_call(ctx: Ctx, v: str):
    d, outer, inner = ctx.d, ctx.names["run"], ctx.names["prep"]
    param = ctx.names["param"]

    def body() -> list[Line]:
        entered = ctx.hop(param, inner)
        inside = ctx.hop(inner, param)
        nested = [_returns(ctx, param, param)]
        block = d.function(inner, d.parameters(param), nested)
        block[0] = Line(block[0].text, 0, block[0].tags + inside)
        ctx.decls.append(block)
        leaving = ctx.hop(inner)
        return [line(fill(d.ret, e=f"{inner}({param})"), *entered, *leaving)]

    return _helper(ctx, v, outer, param, body, f"{outer}({v})", ctx.names["value"])


def _recursion(ctx: Ctx, v: str):
    d, name, param, count = ctx.d, ctx.names["prep"], ctx.names["param"], ctx.names["size"]
    less = fill("{n} - 1", n=count)
    entered = ctx.hop(v, name)
    inside = ctx.hop(name, param)
    body = [
        *d.cond(d.equal_ints(count, "0"), [_returns(ctx, param, param)]),
        line(fill(d.ret, e=f"{name}({param}, {less})")),
    ]
    params = d.parameters(param) + ", " + fill(d.int_param, n=count)
    block = d.function(name, params, body)
    block[0] = Line(block[0].text, 0, block[0].tags + inside)
    ctx.decls.append(block)
    out = ctx.names["value"]
    return [line(fill(d.decl, n=out, e=f"{name}({v}, 2)"), *entered, *ctx.hop(name, out))], out


def _collection(ctx: Ctx, v: str):
    d, holder, out = ctx.d, ctx.names["holder"], ctx.names["value"]
    ctx.imports.update(d.collection_imports)
    pair = fill(d.list_of, a=d.q(d.constant), b=v)
    return [ctx.bind(holder, pair, v), ctx.bind(out, d.element(holder, 1), holder)], out


def _map(ctx: Ctx, v: str):
    d, holder, out = ctx.d, ctx.names["holder"], ctx.names["value"]
    ctx.imports.update(d.collection_imports)
    key = d.q("entry")
    built = fill(d.map_of, k=key, v=v)
    return [
        ctx.bind(holder, built, v),
        ctx.bind(out, fill(d.map_get, m=holder, k=key), holder),
    ], out


def _object_property(ctx: Ctx, v: str):
    d, box, out = ctx.d, ctx.names["box"], ctx.names["value"]
    ctx.imports.update(d.record_imports)
    if d.record_decl:
        ctx.decls.append([line(text) for text in d.record_decl.split("\n")])
    built = line(fill(d.record, n=box, v=v), *ctx.hop(v, box))
    return [built, ctx.bind(out, fill(d.field_of, o=box), box)], out


def _class_of(ctx: Ctx, v: str, shape: Sequence[str], new: str, get: str):
    cls, box, out = ctx.names["cls"], ctx.names["box"], ctx.names["value"]
    ctx.decls.append([line(fill(text, cls=cls)) for text in shape])
    return [ctx.bind(box, fill(new, cls=cls, v=v), v), ctx.bind(out, fill(get, o=box), box)], out


def _class_field(ctx: Ctx, v: str):
    d = ctx.d
    return _class_of(ctx, v, d.holder, d.holder_new, d.holder_get)


def _dependency_injection(ctx: Ctx, v: str):
    d = ctx.d
    ctx.imports.update(d.injected_imports)
    return _class_of(ctx, v, d.injected, d.injected_new, d.injected_get)


def _closure(ctx: Ctx, v: str):
    d, read, out = ctx.d, ctx.names["run"], ctx.names["value"]
    ctx.imports.update(d.closure_imports)
    read = d.as_var(read)
    made = line(fill(d.closure, f=read, e=v), *ctx.hop(v, read))
    return [made, ctx.bind(out, fill(d.call_closure, f=read), read)], out


def _callback(ctx: Ctx, v: str):
    d, out = ctx.d, ctx.names["value"]
    ctx.imports.update(d.callback_imports)
    return [ctx.bind(out, fill(d.callback, v=v), v)], out


def _statements(ctx: Ctx, v: str, templates: Sequence[str]):
    """Statements of one language. The value goes from ``v`` through an intermediate to ``n``."""
    out = ctx.names["value"]
    param, run = ctx.names["param"], ctx.names["run"]
    names = {"v": v, "n": out, "p": param, "f": run}
    carriers = (v, "results", param + "Ref", param + "State", out)
    lines, started = [], False
    for template in templates:
        text = fill(template, **names)
        started = started or re.search(rf"(?<![\w$]){re.escape(v)}(?!\w)", text) is not None
        present = [c for c in carriers if re.search(rf"(?<![\w$]){re.escape(c)}(?!\w)", text)]
        lines.append(line(text, *(ctx.hop(*present) if started else ())))
    return lines, out


def _asynchronous(ctx: Ctx, v: str):
    ctx.imports.update(ctx.d.asynchronous_imports)
    return _statements(ctx, v, ctx.asynchronous or ctx.d.asynchronous)


def _promise(ctx: Ctx, v: str):
    return _statements(ctx, v, ctx.d.promise)


def _reference(ctx: Ctx, v: str):
    return _statements(ctx, v, ctx.d.reference)


Flow = Callable[[Ctx, str], tuple[list[Line], str]]
FLOWS: dict[str, Flow] = {
    "direct": _direct,
    "local-chain": _local_chain,
    "reassignment": _reassign,
    "return-value": _return_value,
    "multi-call": _multi_call,
    "recursion": _recursion,
    "collection": _collection,
    "map": _map,
    "object-property": _object_property,
    "class-field": _class_field,
    "dependency-injection": _dependency_injection,
    "closure": _closure,
    "callback": _callback,
    "async": _asynchronous,
    "promise": _promise,
    "reference": _reference,
}
#: The sink itself sits in a function that receives the value; ``build`` writes it.
SINK_FUNCTION = "sink-function"
#: The sink sits in a child component that receives the value as a prop; ``build`` writes it.
COMPONENT_FLOW = "child-component"


def flows_of(d: Dialect) -> tuple[str, ...]:
    """The flows the language can express."""
    optional = {"async": d.asynchronous, "promise": d.promise, "reference": d.reference}
    return (*(name for name in FLOWS if optional.get(name, True)), *d.extra_flows)


def run_flow(ctx: Ctx, name: str, v: str) -> tuple[list[Line], str]:
    if name in ctx.d.extra_flows:
        ctx.imports.update(ctx.d.extra_flow_imports)
        return _statements(ctx, v, ctx.d.extra_flows[name])
    return FLOWS[name](ctx, v)


CONTROLS = (
    "straight",
    "branch",
    "nested-branch",
    "switch",
    "loop",
    "early-return",
    "exception",
    "short-circuit",
)


def wrap(ctx: Ctx, control: str, v: str, core: Callable[[str, str], list[Line]], stop: str):
    """``core`` placed inside the requested control flow. ``stop`` leaves the current function."""
    d = ctx.d
    nonempty = d.differs(v, d.q(""))
    short = f"{d.size(v)} < 4096"
    if control == "straight":
        return core(v, stop)
    if control == "branch":
        return d.cond(nonempty, core(v, stop))
    if control == "nested-branch":
        return d.cond(nonempty, d.cond(short, core(v, stop)))
    if control == "switch":
        mode = ctx.names["default"]
        start = line(fill(d.decl, n=mode, e=d.q("detail")))
        other = [line(d.noop)] if d.noop else []
        return [start, *d.choose(mode, "detail", core(v, stop), other)]
    if control == "loop":
        item = ctx.names["item"]
        header = fill(d.for_, i=item, c=fill(d.one, a=v))
        tags = ctx.hop(v, item)
        return d.block(header, core(item, stop), *tags)
    if control == "early-return":
        return [*d.cond(d.equals(v, d.q("")), [line(stop)]), *core(v, stop)]
    if control == "exception":
        return d.guarded(core(v, d.stop if d.guard_is_function else stop))
    if control == "short-circuit":
        ready = ctx.names["shown"]
        both = line(fill(d.decl, n=ready, e=nonempty + d.and_ + short))
        return [both, *d.cond(ready, core(v, stop))]
    raise ValueError(f"unknown control flow {control!r}")
