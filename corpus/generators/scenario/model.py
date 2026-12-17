"""The parts a language contributes: syntax, frameworks, input channels and sinks.

A dialect is a table of one-line syntax templates with a few methods for blocks. Placeholders are
replaced literally (``{v}``), so braces of the target language need no escaping.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field


def fill(template: str, /, **values: str) -> str:
    for name, value in values.items():
        template = template.replace("{" + name + "}", value)
    return template


@dataclass(frozen=True)
class Line:
    text: str
    level: int = 0
    tags: tuple[str, ...] = ()


def line(text: str, *tags: str) -> Line:
    return Line(text, 0, tags)


def indent(lines: Sequence[Line]) -> list[Line]:
    return [Line(x.text, x.level + 1, x.tags) for x in lines]


@dataclass(frozen=True)
class Channel:
    """How a framework hands over one kind of input: an expression, or a handler parameter."""

    read: str = ""
    param: str = ""
    imports: tuple[str, ...] = ()
    #: Statements needed before ``read``, such as decoding the body.
    before: tuple[str, ...] = ()
    #: The route this channel needs, where it differs from the framework's; ``%raw%`` is the name
    #: of the input variable. A path value is only set when the route declares it.
    route: str = ""


@dataclass(frozen=True)
class Sink:
    """A dangerous operation and its mitigated form, each one or more statement lines."""

    api: str
    bad: str
    good: str
    mitigation: str
    good_api: str = ""
    imports: tuple[str, ...] = ()
    #: An expression that escapes for another context; it does not remove this weakness.
    weak: str = ""
    weak_imports: tuple[str, ...] = ()
    #: Whether the input value decides the label. When not, only the operation does.
    taint: bool = True
    #: The statement builds the response of the handler, so it cannot move out of the handler.
    responds: bool = False
    #: Imports of the mitigated form, when they differ; ``None`` means the same.
    good_imports: tuple[str, ...] | None = None
    #: A value the operation can take safely, and values an allow-list would hold, where the
    #: dialect's text values would not make sense, such as a number or a document.
    constant: str = ""
    allowed: tuple[str, ...] = ()
    #: Techniques that mean nothing for this operation, such as an allow-list of tokens.
    skip: tuple[str, ...] = ()
    #: The operation is an access check: what decides it is a guard, not the input value.
    access: bool = False


@dataclass(frozen=True)
class Framework:
    """The handler around a scenario."""

    #: The entry file, with ``{imports}``, ``{decls}``, ``{params}`` and ``{body}``.
    template: str
    channels: dict[str, Channel]
    imports: tuple[str, ...] = ()
    #: Statements of the asynchronous flow where the dialect's own would not run in the handler.
    asynchronous: tuple[str, ...] = ()
    #: Leaves the handler early, and answers normally; empty when the handler just ends.
    reject: str = "return;"
    done: str = ""
    entry: str = "handle"
    kind: str = "http-handler"
    #: The response statement that renders markup or redirects to ``{v}``, and its callee.
    html: tuple[str, str] | None = None
    redirect: tuple[str, str] | None = None
    #: Sinks that only this framework can express, by weakness.
    sinks: dict[str, Sink] = field(default_factory=dict)
    dependency: str = ""
    package: str = ""
    #: The route of the entry, written for ``{route}`` in the template.
    route: str = "/items"


def _broken(body: Sequence[Line]) -> list[Line]:
    """``body`` with the ``break`` that ends a case, unless it already leaves the function."""
    last = next((x for x in reversed(body) if x.level == 0), None)
    ends = last is not None and last.text.startswith("return")
    return list(body) if ends else [*body, line("break;")]


class Dialect:
    """Brace-language defaults. A language overrides the templates that differ."""

    language = ""
    version = "1"
    extension = ""
    indent = "    "
    case = "camel"
    reserved: frozenset[str] = frozenset()

    decl = "var {n} = {e};"
    assign = "{n} = {e};"
    ret = "return {e};"
    stop = "return;"
    discard = ""
    if_ = "if ({c}) {"
    else_ = "} else {"
    end = "}"
    for_ = "for (const {i} of {c}) {"
    try_ = "try {"
    catch = "} catch (error) {"
    #: The guarded block is a function of its own, so only ``stop`` can leave it.
    guard_is_function = False
    #: Whether a case can be split into a handler, a service and a repository file.
    projects = True
    #: A statement that does nothing, where a block may not be empty.
    noop = ""
    true = "true"
    false = "false"
    eq = "{a} === {b}"
    ne = "{a} !== {b}"
    length = "{v}.length"
    and_ = " && "
    list_of = "[{a}, {b}]"
    one = "[{a}]"
    index = "{c}[{i}]"
    func = "function {name}({params}) {"
    proc = "function {name}({params}) {"
    #: A function that awaits, and the call that waits for it; empty when the language has none.
    async_func = ""
    await_call = "await {e}"
    #: Comparison of two integers, where ``eq`` is meant for strings.
    int_eq = ""
    param = "{n}"
    int_param = "{n}"
    log = "console.log({v});"
    closure = "const {f} = () => {e};"
    call_closure = "{f}()"
    callback = "[{v}].map((x) => x)[0]"
    callback_imports: tuple[str, ...] = ()
    asynchronous: tuple[str, ...] = ()  # statements that bind {n} to the awaited {v}
    promise: tuple[str, ...] = ()
    reference: tuple[str, ...] = ()
    asynchronous_imports: tuple[str, ...] = ()
    record = "const {n} = { data: {v} };"
    field_of = "{o}.data"
    record_decl = ""
    #: A record of two fields, ``{a}`` in the first and ``{b}`` in the second, and the second one.
    record_pair = "const {n} = { data: {a}, label: {b} };"
    field_pair = "{o}.label"
    record_pair_decl = ""
    record_imports: tuple[str, ...] = ()
    closure_imports: tuple[str, ...] = ()
    log_imports: tuple[str, ...] = ()
    #: Flows only this language has, as statements like ``asynchronous``.
    extra_flows: dict[str, tuple[str, ...]] = {}
    extra_flow_imports: tuple[str, ...] = ()
    collection_imports: tuple[str, ...] = ()
    map_of = "new Map([[{k}, {v}]])"
    map_get = "{m}.get({k})"
    #: A class holding one value, and how to build and read it.
    holder = (
        "class {cls} {",
        "    constructor(data) {",
        "        this.data = data;",
        "    }",
        "}",
    )
    holder_new = "new {cls}({v})"
    holder_get = "{o}.data"
    #: A class that receives the provider of its value when it is built.
    injected = (
        "class {cls} {",
        "    constructor(source) {",
        "        this.source = source;",
        "    }",
        "    read() {",
        "        return this.source();",
        "    }",
        "}",
    )
    injected_new = "new {cls}(() => {v})"
    injected_get = "{o}.read()"
    injected_imports: tuple[str, ...] = ()

    import_line = "{line}"
    #: Another source file of the same case: its text, how it is imported and called.
    module = "{imports}\n\n{decls}\n"
    module_import = ""
    #: A child component that holds the sink and receives the value as a prop: the props of its
    #: signature, and the statement that renders it. Empty where the language has no components.
    component_func = ""
    component_params = ""
    component_call = ""
    #: A statement that makes ``{f}`` of module ``{m}`` available from another module.
    reexport = ""
    module_call = "{f}({args})"
    module_prefix = ""  # before an exported function
    preamble = ""
    opaque = "Provider.read()"
    opaque_imports: tuple[str, ...] = ()
    #: A call of a function the case does not contain, on the value: ``{e}`` is the argument.
    opaque_apply = "Provider.resolve({e})"
    opaque_apply_imports: tuple[str, ...] = ()
    carrier = "[{e}][0]"
    manifest: tuple[str, str] = ("", "")
    allowed = ("daily", "weekly")
    constant = "reports"
    settings = ""

    frameworks: dict[str, Framework] = {}
    sinks: dict[str, Sink] = {}

    # ------------------------------------------------------------------ names and literals

    def ident(self, name: str) -> str:
        """``name`` in the casing of the language, away from its keywords."""
        if self.case != "snake":
            head, *rest = name.split("_")
            name = head + "".join(part.capitalize() for part in rest)
            if self.case == "pascal":
                name = name[0].upper() + name[1:]
        return name + "Value" if name in self.reserved else name

    def var(self, name: str) -> str:
        return self.ident(name)

    def fn(self, name: str) -> str:
        return self.ident(name)

    def as_var(self, name: str) -> str:
        """A function-style name used where the language wants a variable."""
        return name

    def type_name(self, name: str) -> str:
        return "".join(part.capitalize() for part in name.split("_"))

    def module_name(self, module: str) -> str:
        """The base name of a source file; languages that name files after types override it."""
        return module

    def support_files(self, spec, framework: Framework) -> dict[str, str]:
        """The configuration file and dependency manifest of a layered project."""
        name, text = self.manifest
        files = {name: fill(text, dependency=framework.dependency)} if name else {}
        config = self.file(self.module_name("settings"))
        files[config] = self.settings
        return files

    def file(self, module: str) -> str:
        return module + self.extension

    def q(self, text: str) -> str:
        return f'"{text}"'

    # ------------------------------------------------------------------ expressions

    def equals(self, a: str, b: str) -> str:
        return fill(self.eq, a=a, b=b)

    def differs(self, a: str, b: str) -> str:
        return fill(self.ne, a=a, b=b)

    def equal_ints(self, a: str, b: str) -> str:
        return fill(self.int_eq or self.eq, a=a, b=b)

    def size(self, v: str) -> str:
        return fill(self.length, v=v)

    def element(self, collection: str, index: int) -> str:
        return fill(self.index, c=collection, i=str(index))

    # ------------------------------------------------------------------ statements

    def block(self, header: str, body: Sequence[Line], *tags: str) -> list[Line]:
        closing = [line(self.end)] if self.end else []
        return [line(header, *tags), *indent(body), *closing]

    def cond(self, condition: str, body: Sequence[Line]) -> list[Line]:
        return self.block(fill(self.if_, c=condition), body)

    def choose(self, subject: str, key: str, hit: Sequence[Line], miss: Sequence[Line]):
        return [
            line("switch (" + subject + ") {"),
            line(f"    case {self.q(key)}:"),
            *indent(indent(_broken(hit))),
            line("    default:"),
            *indent(indent(_broken(miss))),
            line("}"),
        ]

    def guarded(self, body: Sequence[Line]) -> list[Line]:
        return [line(self.try_), *indent(body), line(self.catch), line(self.end)]

    def parameters(self, *names: str) -> str:
        return ", ".join(fill(self.param, n=name) for name in names)

    def function(
        self,
        name: str,
        params: str,
        body: Sequence[Line],
        *,
        returns: bool = True,
        awaits: bool = False,
    ):
        template = self.async_func if awaits else (self.func if returns else self.proc)
        return self.block(fill(template, name=name, params=params), body, "def:" + name)
