"""CWE-79: HTML built from input and sent as the response."""

from __future__ import annotations

from corpus.generators.builder import compose
from corpus.generators.templates.base import Category, Ctx, Mitigation, Sink, Variant

NO_SINK = Sink("", ())

SHAPES = {
    "fstring": ("<h1>Results for ", "</h1>"),
    "concat": ("<p>", "</p>"),
    "format": ("<li>", "</li>"),
    "percent": ("<div>", "</div>"),
}


def _page(style: str, expr: str, c: Ctx) -> None:
    prefix, suffix = SHAPES[style]
    c.add(f"{c.names.result} = {compose(style, prefix, expr, suffix)}")


def _vulnerable(style: str):
    def emit(c: Ctx) -> Sink:
        _page(style, c.val, c)
        return NO_SINK

    return emit


def _escape_inline(style: str):
    def emit(c: Ctx) -> Sink:
        c.imp("html")
        _page(style, f"html.escape({c.val})", c)
        return NO_SINK

    return emit


def _escape_variable(style: str):
    def emit(c: Ctx) -> Sink:
        c.imp("html")
        c.add(f"{c.names.shown} = html.escape({c.val})")
        _page(style, c.names.shown, c)
        return NO_SINK

    return emit


def _final(c: Ctx, result: str) -> Sink:
    line, callee, args = c.fw.html_response(c.file, result)
    c.add(line, tag="sink")
    return Sink(callee, args)


def _variant(style: str, two_step: bool = False) -> Variant:
    mitigations = {"escape-inline": Mitigation(_escape_inline(style), ("call:html.escape",))}
    if two_step:
        mitigations["escape-variable"] = Mitigation(_escape_variable(style), ("call:html.escape",))
    return Variant(f"html-{style}", _vulnerable(style), mitigations, constant='"guest"')


CATEGORY = Category(
    cwe="CWE-79",
    name="cross-site-scripting",
    frameworks=("flask", "django", "fastapi"),
    subject="an HTML response",
    variants=(
        _variant("fstring", True),
        _variant("concat"),
        _variant("format"),
        _variant("percent"),
    ),
    constant='"guest"',
    final=_final,
)
