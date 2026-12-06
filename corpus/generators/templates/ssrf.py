"""CWE-918: outgoing requests whose target comes from input."""

from __future__ import annotations

from corpus.generators.builder import compose
from corpus.generators.templates.base import Category, Ctx, Mitigation, Sink, Variant

SERVICES = '{"status": "https://status.example.com/api", "docs": "https://docs.example.com/api"}'
HOSTS = '{"main": "app.example.com", "docs": "docs.example.com"}'


def _fetch(c: Ctx, target: str) -> Sink:
    c.imp("urllib.request")
    with c.block(f"with urllib.request.urlopen({target}, timeout=5) as response:", tag="sink"):
        c.add(f"{c.names.result} = response.read()")
    return Sink("urlopen", (0,))


def _direct(c: Ctx) -> Sink:
    return _fetch(c, c.val)


def _service_table(c: Ctx) -> Sink:
    c.const("SERVICES", SERVICES)
    c.add(f"url = SERVICES.get({c.val})")
    with c.block("if url is None:"):
        c.exit("unknown service")
    return _fetch(c, "url")


def _host_variant(style: str, suffix: str, scheme: str) -> Variant:
    def vulnerable(c: Ctx) -> Sink:
        return _fetch(c, compose(style, scheme, c.val, suffix))

    def host_table(c: Ctx) -> Sink:
        c.const("HOSTS", HOSTS)
        c.add(f"host = HOSTS.get({c.val})")
        with c.block("if host is None:"):
            c.exit("unknown host")
        return _fetch(c, compose(style, scheme, "host", suffix))

    return Variant(
        f"host-{style}",
        vulnerable,
        {"host-table": Mitigation(host_table, ("table-lookup",))},
        constant='"status.example.com"',
    )


def _request_object() -> Variant:
    def vulnerable(c: Ctx) -> Sink:
        c.imp("urllib.request")
        c.add(f"request_obj = urllib.request.Request({c.val})")
        return _fetch(c, "request_obj")

    def fixed_base(c: Ctx) -> Sink:
        c.imp("urllib.request")
        c.imp("urllib.parse")
        c.const("API_BASE", '"https://api.example.com/items/"')
        c.add(
            f'request_obj = urllib.request.Request(API_BASE + urllib.parse.quote({c.val}, safe=""))'
        )
        return _fetch(c, "request_obj")

    return Variant(
        "request-object",
        vulnerable,
        {"fixed-base": Mitigation(fixed_base, ("call:urllib.parse.quote",))},
        constant='"https://status.example.com/api"',
    )


CATEGORY = Category(
    cwe="CWE-918",
    name="server-side-request-forgery",
    frameworks=("flask", "django", "fastapi", "none"),
    subject="an outgoing HTTP request",
    variants=(
        Variant(
            "url-direct",
            _direct,
            {"service-table": Mitigation(_service_table, ("table-lookup",))},
            constant='"https://status.example.com/api"',
        ),
        _host_variant("concat", "/health", "https://"),
        _host_variant("fstring", "/status", "http://"),
        _request_object(),
    ),
    constant='"https://status.example.com/api"',
)
