"""CWE-601: redirect targets taken from input."""

from __future__ import annotations

from corpus.generators.templates.base import Category, Ctx, Mitigation, Sink, Variant

NO_SINK = Sink("", ())
ROUTES = '{"home": "/", "account": "/account", "docs": "/docs"}'
HOSTS = '{"main": "app.example.com", "docs": "docs.example.com"}'


def _direct(c: Ctx) -> Sink:
    c.add(f"{c.names.result} = {c.val}")
    return NO_SINK


def _fallback(c: Ctx) -> Sink:
    c.add(f'{c.names.result} = {c.val} or "/"')
    return NO_SINK


def _join(c: Ctx) -> Sink:
    c.imp_from("urllib.parse", "urljoin")
    c.const("BASE_URL", '"https://app.example.com/"')
    c.add(f"{c.names.result} = urljoin(BASE_URL, {c.val})")
    return NO_SINK


def _scheme(c: Ctx) -> Sink:
    c.add(f'{c.names.result} = "https://" + {c.val}')
    return NO_SINK


def _route_table(c: Ctx) -> Sink:
    c.const("ROUTES", ROUTES)
    c.add(f'{c.names.result} = ROUTES.get({c.val}, "/")')
    return NO_SINK


def _joined_route_table(c: Ctx) -> Sink:
    c.imp_from("urllib.parse", "urljoin")
    c.const("BASE_URL", '"https://app.example.com/"')
    c.const("ROUTES", ROUTES)
    c.add(f'{c.names.result} = urljoin(BASE_URL, ROUTES.get({c.val}, "/"))')
    return NO_SINK


def _host_table(c: Ctx) -> Sink:
    c.const("HOSTS", HOSTS)
    c.add(f'{c.names.result} = "https://" + HOSTS.get({c.val}, "app.example.com")')
    return NO_SINK


def _final(c: Ctx, result: str) -> Sink:
    line, callee, args = c.fw.redirect_response(c.file, result)
    c.add(line, tag="sink")
    return Sink(callee, args)


def _table(emit) -> dict[str, Mitigation]:
    return {"lookup-table": Mitigation(emit, ("table-lookup",))}


CATEGORY = Category(
    cwe="CWE-601",
    name="open-redirect",
    frameworks=("flask", "django", "fastapi"),
    subject="a redirect response",
    variants=(
        Variant("target-direct", _direct, _table(_route_table), constant='"/home"'),
        Variant("target-fallback", _fallback, _table(_route_table), constant='"/home"'),
        Variant("target-urljoin", _join, _table(_joined_route_table), constant='"/home"'),
        Variant("target-scheme", _scheme, _table(_host_table), constant='"app.example.com"'),
    ),
    constant='"/home"',
    final=_final,
)
