"""Contrast techniques: what separates the two members of a pair.

Each technique writes both members from the same parts, so they differ only in what decides the
weakness. All but ``mitigation`` are hard negatives: the safe member still looks dangerous.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from corpus.generators.scenario.flows import Ctx
from corpus.generators.scenario.model import Dialect, Line, Sink, fill, line

#: A statement that stores a result of the value under a name: ``size, _ := f({v})``.
_STORED = re.compile(r"(?:(?:var|val|const)\s+)?(\$?[A-Za-z_]\w*)\s*(?:,\s*_\s*)?:?=")


@dataclass
class Place:
    """Where a technique writes: the value in scope and how to leave the function."""

    ctx: Ctx
    sink: Sink
    value: str
    stop: str
    safe: bool

    @property
    def d(self) -> Dialect:
        return self.ctx.d

    def use(self, expression: str, *, good: bool = False) -> list[Line]:
        """The sink statement on ``expression``; the line with the callee is the sink."""
        template = self.sink.good if good else self.sink.bad
        api = (self.sink.good_api if good else "") or self.sink.api
        imports = self.sink.imports
        if good and self.sink.good_imports is not None:
            imports = self.sink.good_imports
        self.ctx.imports.update(imports)
        lines = template.split("\n")
        # The last line that names the callee: an import path above it may contain the name.
        at = next((i for i in reversed(range(len(lines))) if api in lines[i]), len(lines) - 1)
        # A safe member that sinks another value does not extend the taint path.
        flows = good or not self.safe
        found = re.match(r"\$?\w+", expression)  # a constant carries nothing
        carrier = found.group() if found else ""
        passed = ""
        # The line that reads the value, where a safe member can show what replaced it.
        operand = (
            at if "{v}" in lines[at] else next((i for i in range(at) if "{v}" in lines[i]), at)
        )
        out = []
        for index, text in enumerate(lines):
            tags: tuple[str, ...] = ()
            stored = _STORED.match(text)
            if index < at and flows and "{v}" in text and stored:
                name = stored.group(1)
                if re.search(rf"(?<![\w$]){re.escape(name)}(?!\w)", lines[at]):
                    tags, passed = self.ctx.hop(carrier, name), name
            if index == at:
                hops: tuple[str, ...] = ()
                if passed:
                    hops = self.ctx.hop(passed)
                elif flows and "{v}" in text:
                    hops = self.ctx.hop(carrier)
                tags = ("sink", *hops, *(("barrier:" + api,) if good else ()))
            if index == operand:
                tags = (*tags, "operand")
            out.append(line(fill(text, v=expression), *tags))
        return out

    def decl(self, name: str, expression: str, *tags: str) -> Line:
        return line(fill(self.d.decl, n=name, e=expression), *tags)

    def set(self, name: str, expression: str, *tags: str) -> Line:
        return line(fill(self.d.assign, n=name, e=expression), *tags)

    @property
    def literal(self) -> str:
        """The safe constant as the bare text that a barrier tag names."""
        return self.sink.constant or self.d.constant

    @property
    def allowed(self) -> tuple[str, ...]:
        return self.sink.allowed or self.d.allowed

    def constant(self) -> str:
        return self.d.q(self.literal)

    def discard(self, name: str) -> list[Line]:
        return [line(fill(self.d.discard, n=name))] if self.d.discard else []

    def rejects(self, value: str) -> list[Line]:
        """Leave unless ``value`` is one of the listed constants."""
        d = self.d
        condition = d.and_.join(d.differs(value, d.q(item)) for item in self.allowed)
        block = d.cond(condition, [line(self.stop)])
        return [Line(block[0].text, 0, ("barrier:" + self.allowed[0],)), *block[1:]]


def mitigation(p: Place, safe: bool) -> list[Line]:
    return p.use(p.value, good=safe)


def overwrite(p: Place, safe: bool) -> list[Line]:
    kept, spare = p.ctx.names["chosen"], p.ctx.names["spare"]
    target, tags = (kept, ("barrier:" + p.literal,)) if safe else (spare, ())
    return [
        p.decl(kept, p.value, *p.ctx.hop(p.value, kept)),
        p.decl(spare, p.value),
        p.set(target, p.constant(), *tags),
        *p.discard(spare),
        *p.use(kept),
    ]


def unreachable(p: Place, safe: bool) -> list[Line]:
    flag = p.ctx.names["flag"]
    value = p.d.false if safe else p.d.true
    tags = ("barrier:" + value,) if safe else ()
    return [p.decl(flag, value, *tags), *p.d.cond(flag, p.use(p.value))]


def trusted_source(p: Place, safe: bool) -> list[Line]:
    preset = p.ctx.names["preset"]
    tags = ("barrier:" + p.literal,) if safe else ()
    declared = p.decl(preset, p.constant(), *tags)
    # Each member leaves the other value unread, which Go refuses to compile.
    unread = p.value if safe else preset
    return [declared, *p.discard(unread), *p.use(preset if safe else p.value)]


def validated_input(p: Place, safe: bool) -> list[Line]:
    if safe:
        return [*p.rejects(p.value), *p.use(p.value)]
    too_long = f"{p.d.size(p.value)} > 4096"
    return [*p.d.cond(too_long, [line(p.stop)]), *p.use(p.value)]


def partial_validation(p: Place, safe: bool) -> list[Line]:
    """The same check, made for every value or only for short ones.

    A value of 32 characters or more skips it, and a payload may be that long for every weakness
    that has one: an XML document, a token, a regular expression attack.
    """
    d = p.d
    guard = d.differs(p.value, d.q("")) if safe else f"{d.size(p.value)} < 32"
    check = d.cond(guard, p.rejects(p.value))
    return [*check, *p.use(p.value)]


def _picker(p: Place, name: str, param: str, body: list[Line]) -> None:
    p.ctx.decls.append(p.d.function(name, p.d.parameters(param), body))


def validated_return(p: Place, safe: bool) -> list[Line]:
    d, name, param, out = p.d, p.ctx.names["pick"], p.ctx.names["param"], p.ctx.names["chosen"]
    fallback = [line(fill(d.ret, e=p.constant()))]
    keep = line(fill(d.ret, e=param))
    if safe:
        listed = line(fill(d.ret, e=param))
        body = [*d.cond(d.equals(param, d.q(p.allowed[0])), [listed]), *fallback]
        body[0] = Line(body[0].text, 0, ("barrier:" + p.allowed[0],))
    else:
        body = [*d.cond(d.equals(param, d.q("")), fallback), keep]
    _picker(p, name, param, body)
    bound = p.decl(out, f"{name}({p.value})", *p.ctx.hop(p.value, name, out))
    return [bound, *p.use(out)]


def shadowing(p: Place, safe: bool) -> list[Line]:
    """A function whose parameter has the name of the outer variable."""
    name, out = p.ctx.names["pick"], p.ctx.names["chosen"]
    _picker(p, name, p.value, [line(fill(p.d.ret, e=p.value))])
    argument = p.constant() if safe else p.value
    tags = ("barrier:" + p.literal,) if safe else p.ctx.hop(p.value, name, out)
    return [p.decl(out, f"{name}({argument})", *tags), *p.discard(p.value), *p.use(out)]


def context_sensitive(p: Place, safe: bool) -> list[Line]:
    """One function called with the input and with a constant; only one result is used."""
    name, param = p.ctx.names["pick"], p.ctx.names["param"]
    mine, other = p.ctx.names["chosen"], p.ctx.names["spare"]
    _picker(p, name, param, [line(fill(p.d.ret, e=param))])
    used = other if safe else mine
    return [
        p.decl(mine, f"{name}({p.value})", *p.ctx.hop(p.value, name, mine)),
        p.decl(other, f"{name}({p.constant()})"),
        *p.discard(mine),
        *p.discard(other),
        *[_with(x, "barrier:" + used) if safe and "operand" in x.tags else x for x in p.use(used)],
    ]


def _with(item: Line, tag: str) -> Line:
    return Line(item.text, item.level, (*item.tags, tag))


def independent_element(p: Place, safe: bool) -> list[Line]:
    holder = p.ctx.names["holder"]
    p.ctx.imports.update(p.d.collection_imports)
    pair = fill(p.d.list_of, a=p.value, b=p.constant())
    element = p.d.element(holder, 1 if safe else 0)
    # Declared first: hops are numbered in the order that they are written.
    declared = p.decl(holder, pair, *p.ctx.hop(p.value, holder))
    used = p.use(element)
    if safe:
        used = [_with(x, "barrier:" + element) if "operand" in x.tags else x for x in used]
    return [declared, *used]


def independent_field(p: Place, safe: bool) -> list[Line]:
    """An object holds the input in one field and a constant in another; one field is used."""
    d, box = p.d, p.ctx.names["holder"]
    p.ctx.imports.update(d.record_imports)
    if d.record_pair_decl:
        p.ctx.decls.append([line(text) for text in d.record_pair_decl.split("\n")])
    built = line(fill(d.record_pair, n=box, a=p.value, b=p.constant()), *p.ctx.hop(p.value, box))
    field = fill(d.field_pair if safe else d.field_of, o=box)
    used = p.use(field)
    if safe:
        used = [_with(x, "barrier:" + field) if "operand" in x.tags else x for x in used]
    return [built, *used]


def safe_branch(p: Place, safe: bool) -> list[Line]:
    d, mode, out = p.d, p.ctx.names["flag"], p.ctx.names["chosen"]
    taken = p.constant() if safe else p.value
    other = p.value if safe else p.constant()
    hit = [p.set(out, taken, *(("barrier:" + p.literal,) if safe else p.ctx.hop(p.value, out)))]
    return [
        p.decl(mode, d.q("summary")),
        p.decl(out, d.q("")),
        *d.choose(mode, "summary", hit, [p.set(out, other)]),
        *p.use(out),
    ]


def unrelated_sink(p: Place, safe: bool) -> list[Line]:
    """The input goes to a harmless call and the dangerous one receives a constant."""
    preset = p.ctx.names["preset"]
    logged = p.value if safe else preset
    used = preset if safe else p.value
    p.ctx.imports.update(p.d.log_imports)
    note = line(fill(p.d.log, v=logged))
    use = p.use(used)
    if safe:
        use = [_with(x, "barrier:" + preset) if "operand" in x.tags else x for x in use]
    return [p.decl(preset, p.constant()), note, *use]


def decoy_sink(p: Place, safe: bool) -> list[Line]:
    """The dangerous call is also made with a constant, which is not the location to report."""
    decoy = [line(x.text) for x in p.use(p.constant())]
    return [*decoy, *p.use(p.value, good=safe)]


def wrong_context(p: Place, safe: bool) -> list[Line]:
    """Escaping for another context is present in both members; only one also mitigates."""
    out = p.ctx.names["chosen"]
    p.ctx.imports.update(p.sink.weak_imports)
    escaped = fill(p.sink.weak, v=p.value)
    return [p.decl(out, escaped, *p.ctx.hop(p.value, out)), *p.use(out, good=safe)]


Technique = Callable[[Place, bool], list[Line]]
TECHNIQUES: dict[str, Technique] = {
    "mitigation": mitigation,
    "overwrite": overwrite,
    "unreachable": unreachable,
    "trusted-source": trusted_source,
    "validated-input": validated_input,
    "partial-validation": partial_validation,
    "validated-return": validated_return,
    "shadowing": shadowing,
    "context-sensitive": context_sensitive,
    "independent-element": independent_element,
    "independent-field": independent_field,
    "safe-branch": safe_branch,
    "unrelated-sink": unrelated_sink,
    "decoy-sink": decoy_sink,
    "wrong-context": wrong_context,
}
HARD_NEGATIVES = tuple(t for t in TECHNIQUES if t != "mitigation")


def techniques_of(sink: Sink) -> tuple[str, ...]:
    """The techniques that decide something for ``sink``."""
    if not sink.taint:
        return ("mitigation", "unreachable")
    dropped = set(sink.skip) | (set() if sink.weak else {"wrong-context"})
    if not _repeatable(sink):
        dropped.add("decoy-sink")
    return tuple(t for t in TECHNIQUES if t not in dropped)


def _repeatable(sink: Sink) -> bool:
    """Whether both forms are one statement that declares nothing, so they can be written twice."""
    return not sink.responds and all(
        "\n" not in text and not _declares(text) for text in (sink.bad, sink.good)
    )


def _declares(text: str) -> bool:
    stored = _STORED.match(text)
    discards = stored is not None and stored.group(1) == "_"
    return (stored is not None and not discards) or text.startswith(("var ", "val "))
