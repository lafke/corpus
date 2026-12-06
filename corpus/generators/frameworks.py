"""Scaffolds for the supported frameworks and the input channels of each.

Every scaffold only writes text. The frameworks are never imported or run.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from corpus.generators.builder import Body, FileBuilder, Line, literal
from corpus.generators.names import Names


@dataclass(frozen=True)
class Channel:
    """Where untrusted input enters a handler."""

    id: str
    #: ``param``: the input is a parameter of the handler. ``call``: a statement reads it.
    kind: str
    #: Dotted name that must appear on the source line (``param`` for a parameter).
    source_api: str
    #: Statements for a ``call`` channel, ``{raw}`` being the variable.
    #: The statement flagged ``True`` is the source.
    statements: tuple[tuple[str, bool], ...] = ()
    #: Parameter declarations for a ``param`` channel, with ``{raw}`` for the variable.
    params: tuple[str, ...] = ()
    methods: str = "GET"
    route_suffix: str = ""
    #: ``(module, name)`` imports for ``from`` imports, ``(module, "")`` for plain ones.
    imports: tuple[tuple[str, str], ...] = ()


def _stmt(text: str) -> tuple[tuple[str, bool], ...]:
    return ((text, True),)


@dataclass(frozen=True)
class Framework:
    id: str
    entry_kind: str
    entry_files: tuple[str, ...]
    channels: dict[str, Channel] = field(default_factory=dict)
    #: Frameworks that serve HTTP can build HTML and redirect responses.
    http: bool = True

    # --- module scaffolding -------------------------------------------------------------
    def setup(self, fb: FileBuilder) -> None:
        return None

    def decorators(self, names: Names, channel: Channel) -> list[str]:
        return []

    def handler_params(self, names: Names, channel: Channel) -> list[str]:
        return [p.format(raw=names.raw) for p in channel.params]

    def tail(self, names: Names) -> list[Line]:
        return []

    # --- responses ----------------------------------------------------------------------
    def respond(self, body: Body, expr: str) -> None:
        raise NotImplementedError

    def exit(self, body: Body, message: str) -> None:
        raise NotImplementedError

    def html_response(self, fb: FileBuilder, expr: str) -> tuple[str, str, tuple[int | str, ...]]:
        raise NotImplementedError

    def redirect_response(
        self, fb: FileBuilder, expr: str
    ) -> tuple[str, str, tuple[int | str, ...]]:
        raise NotImplementedError


class Flask(Framework):
    def setup(self, fb: FileBuilder) -> None:
        fb.imp_from("flask", "Flask")
        fb.imp_from("flask", "jsonify")
        fb.add_block([Line(0, "app = Flask(__name__)")])

    def decorators(self, names: Names, channel: Channel) -> list[str]:
        path = "/" + names.route + channel.route_suffix.format(raw=names.raw)
        return [f'@app.route({literal(path)}, methods=["{channel.methods}"])']

    def respond(self, body: Body, expr: str) -> None:
        body.add(f"return jsonify(result=str({expr}))")

    def exit(self, body: Body, message: str) -> None:
        body.add(f"return jsonify(error={literal(message)})")

    def html_response(self, fb, expr):
        return f"return {expr}", "return", (0,)

    def redirect_response(self, fb, expr):
        fb.imp_from("flask", "redirect")
        return f"return redirect({expr})", "redirect", (0,)


class Django(Framework):
    def setup(self, fb: FileBuilder) -> None:
        fb.imp_from("django.http", "JsonResponse")

    def handler_params(self, names: Names, channel: Channel) -> list[str]:
        return ["request"] + [p.format(raw=names.raw) for p in channel.params]

    def respond(self, body: Body, expr: str) -> None:
        body.add(f'return JsonResponse({{"result": str({expr})}})')

    def exit(self, body: Body, message: str) -> None:
        body.add(f'return JsonResponse({{"error": {literal(message)}}}, status=400)')

    def html_response(self, fb, expr):
        fb.imp_from("django.http", "HttpResponse")
        return f"return HttpResponse({expr})", "HttpResponse", (0,)

    def redirect_response(self, fb, expr):
        fb.imp_from("django.http", "HttpResponseRedirect")
        return f"return HttpResponseRedirect({expr})", "HttpResponseRedirect", (0,)


class FastApi(Framework):
    def setup(self, fb: FileBuilder) -> None:
        fb.imp_from("fastapi", "FastAPI")
        fb.add_block([Line(0, "app = FastAPI()")])

    def decorators(self, names: Names, channel: Channel) -> list[str]:
        path = "/" + names.route + channel.route_suffix.format(raw=names.raw)
        return [f"@app.{channel.methods.lower()}({literal(path)})"]

    def respond(self, body: Body, expr: str) -> None:
        body.add(f'return {{"result": str({expr})}}')

    def exit(self, body: Body, message: str) -> None:
        body.add(f'return {{"error": {literal(message)}}}')

    def html_response(self, fb, expr):
        fb.imp_from("fastapi.responses", "HTMLResponse")
        return f"return HTMLResponse(content={expr})", "HTMLResponse", ("content",)

    def redirect_response(self, fb, expr):
        fb.imp_from("fastapi.responses", "RedirectResponse")
        return f"return RedirectResponse(url={expr})", "RedirectResponse", ("url",)


class CommandLine(Framework):
    def tail(self, names: Names) -> list[Line]:
        return [Line(0, 'if __name__ == "__main__":'), Line(1, f"{names.main}()")]

    def respond(self, body: Body, expr: str) -> None:
        body.add(f"print({expr})")

    def exit(self, body: Body, message: str) -> None:
        body.add(f"print({literal(message)})")
        body.add("return")


def _flask_channels() -> dict[str, Channel]:
    flask_request = (("flask", "request"),)
    return {
        "query-arg": Channel(
            "query-arg",
            "call",
            "request.args.get",
            _stmt('{raw} = request.args.get("q", "")'),
            imports=flask_request,
        ),
        "query-subscript": Channel(
            "query-subscript",
            "call",
            "request.args",
            _stmt('{raw} = request.args["q"]'),
            imports=flask_request,
        ),
        "form-field": Channel(
            "form-field",
            "call",
            "request.form.get",
            _stmt('{raw} = request.form.get("q", "")'),
            methods="POST",
            imports=flask_request,
        ),
        "route-param": Channel(
            "route-param", "param", "param", params=("{raw}",), route_suffix="/<{raw}>"
        ),
        "header": Channel(
            "header",
            "call",
            "request.headers.get",
            _stmt('{raw} = request.headers.get("X-Query", "")'),
            imports=flask_request,
        ),
        "cookie": Channel(
            "cookie",
            "call",
            "request.cookies.get",
            _stmt('{raw} = request.cookies.get("q", "")'),
            imports=flask_request,
        ),
        "json-body": Channel(
            "json-body",
            "call",
            "request.get_json",
            _stmt('{raw} = (request.get_json(silent=True) or {{}}).get("q", "")'),
            methods="POST",
            imports=flask_request,
        ),
    }


def _django_channels() -> dict[str, Channel]:
    return {
        "query-arg": Channel(
            "query-arg", "call", "request.GET.get", _stmt('{raw} = request.GET.get("q", "")')
        ),
        "query-subscript": Channel(
            "query-subscript", "call", "request.GET", _stmt('{raw} = request.GET["q"]')
        ),
        "form-field": Channel(
            "form-field", "call", "request.POST.get", _stmt('{raw} = request.POST.get("q", "")')
        ),
        "route-param": Channel("route-param", "param", "param", params=("{raw}",)),
        "header": Channel(
            "header",
            "call",
            "request.headers.get",
            _stmt('{raw} = request.headers.get("X-Query", "")'),
        ),
        "cookie": Channel(
            "cookie", "call", "request.COOKIES.get", _stmt('{raw} = request.COOKIES.get("q", "")')
        ),
        "body": Channel(
            "body", "call", "request.body.decode", _stmt('{raw} = request.body.decode("utf-8")')
        ),
    }


def _fastapi_channels() -> dict[str, Channel]:
    return {
        "query-param": Channel("query-param", "param", "param", params=("{raw}: str",)),
        "query-default": Channel("query-default", "param", "param", params=('{raw}: str = ""',)),
        "path-param": Channel(
            "path-param", "param", "param", params=("{raw}: str",), route_suffix="/{{{raw}}}"
        ),
        "header": Channel(
            "header",
            "param",
            "param",
            params=('{raw}: str = Header("")',),
            imports=(("fastapi", "Header"),),
        ),
        "cookie": Channel(
            "cookie",
            "param",
            "param",
            params=('{raw}: str = Cookie("")',),
            imports=(("fastapi", "Cookie"),),
        ),
        "body-field": Channel(
            "body-field",
            "call",
            "document.get",
            _stmt('{raw} = document.get("q", "")'),
            params=("document: dict = Body(...)",),
            methods="POST",
            imports=(("fastapi", "Body"),),
        ),
    }


def _cli_channels() -> dict[str, Channel]:
    return {
        "argv": Channel(
            "argv",
            "call",
            "sys.argv",
            _stmt('{raw} = sys.argv[1] if len(sys.argv) > 1 else ""'),
            imports=(("sys", ""),),
        ),
        "input": Channel("input", "call", "input", _stmt("{raw} = input()")),
        "environment": Channel(
            "environment",
            "call",
            "os.environ.get",
            _stmt('{raw} = os.environ.get("TERM_VALUE", "")'),
            imports=(("os", ""),),
        ),
        "stdin-line": Channel(
            "stdin-line",
            "call",
            "sys.stdin.readline",
            _stmt("{raw} = sys.stdin.readline().strip()"),
            imports=(("sys", ""),),
        ),
        "stdin-read": Channel(
            "stdin-read",
            "call",
            "sys.stdin.read",
            _stmt("{raw} = sys.stdin.read()"),
            imports=(("sys", ""),),
        ),
        "argparse": Channel(
            "argparse",
            "call",
            "parser.parse_args",
            (
                ("parser = argparse.ArgumentParser()", False),
                ('parser.add_argument("name")', False),
                ("args = parser.parse_args()", True),
                ("{raw} = args.name", False),
            ),
            imports=(("argparse", ""),),
        ),
    }


FRAMEWORKS: dict[str, Framework] = {
    "flask": Flask(
        "flask", "http-handler", ("app.py", "server.py", "web.py", "routes.py"), _flask_channels()
    ),
    "django": Django("django", "http-handler", ("views.py", "handlers.py"), _django_channels()),
    "fastapi": FastApi(
        "fastapi", "http-handler", ("main.py", "api.py", "endpoints.py"), _fastapi_channels()
    ),
    "none": CommandLine(
        "none",
        "command-line",
        ("main.py", "cli.py", "tool.py", "run.py"),
        _cli_channels(),
        http=False,
    ),
}
