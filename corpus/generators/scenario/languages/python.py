from corpus.generators.scenario.model import Channel, Dialect, Framework, Line, Sink, indent, line


class Python(Dialect):
    language = "python"
    version = "3.10"
    extension = ".py"
    case = "snake"

    decl = "{n} = {e}"
    assign = "{n} = {e}"
    ret = "return {e}"
    stop = "return"
    if_ = "if {c}:"
    end = ""
    noop = "pass"
    for_ = "for {i} in {c}:"
    true = "True"
    false = "False"
    eq = "{a} == {b}"
    ne = "{a} != {b}"
    length = "len({v})"
    and_ = " and "
    func = "def {name}({params}):"
    proc = "def {name}({params}):"
    async_func = "async def {name}({params}):"
    log = "print({v})"
    closure = "{f} = lambda: {e}"
    callback = "list(map(lambda entry: entry, [{v}]))[0]"
    asynchronous = ("{n} = asyncio.run(asyncio.sleep(0, {v}))",)
    asynchronous_imports = ("import asyncio",)
    record = "{n} = types.SimpleNamespace(data={v})"
    record_pair = "{n} = types.SimpleNamespace(data={a}, label={b})"
    record_imports = ("import types",)
    map_of = "{{k}: {v}}"
    map_get = "{m}[{k}]"
    holder = (
        "class {cls}:",
        "    def __init__(self, data):",
        "        self.data = data",
    )
    holder_new = "{cls}({v})"
    injected = (
        "class {cls}:",
        "    def __init__(self, source):",
        "        self.source = source",
        "",
        "    def read(self):",
        "        return self.source()",
    )
    injected_new = "{cls}(lambda: {v})"
    module = "{imports}\n\n{decls}\n"
    module_import = "from {m} import {f}"
    reexport = "from {m} import {f}"
    opaque = 'fetch_value("key")'
    opaque_imports = ("from config_store import fetch_value",)
    opaque_apply = "resolve_value({e})"
    opaque_apply_imports = ("from config_store import resolve_value",)
    manifest = ("requirements.txt", "{dependency}\n")
    settings = 'SERVICE_NAME = "reports"\n'

    def choose(self, subject, key, hit, miss) -> list[Line]:
        return [
            line(f"match {subject}:"),
            line(f"    case {self.q(key)}:"),
            *indent(indent(hit)),
            line("    case _:"),
            *indent(indent(miss)),
        ]

    def guarded(self, body) -> list[Line]:
        return [line("try:"), *indent(body), line("except Exception:"), line("    pass")]


APP = "{imports}\n\n{decls}\n\ndef handle({params}):\n    {body}\n"


def _routed(application: str, route: str) -> str:
    head = "{imports}\n\napp = " + application + "\n\n{decls}\n\n" + route
    return head + "\ndef handle({params}):\n    {body}\n"


ARGS = 'request.{}.get("term", "")'


def _flask() -> Framework:
    request = ("from flask import request",)
    channels = {
        "query": Channel(ARGS.format("args"), imports=request),
        "path": Channel(param="{raw}", route="/items/<%raw%>"),
        "json": Channel('str(request.get_json().get("term", ""))', imports=request),
        "form": Channel(ARGS.format("form"), imports=request),
        "header": Channel('request.headers.get("X-Term", "")', imports=request),
        "cookie": Channel(ARGS.format("cookies"), imports=request),
        "upload": Channel('request.files["upload"].filename', imports=request),
    }
    return Framework(
        _routed("Flask(__name__)", '@app.route("{route}", methods=["GET", "POST"])'),
        channels,
        reject='return "missing", 400',
        done='return "ok"',
        html=('return make_response("<p>" + {v} + "</p>")', "make_response"),
        redirect=("return redirect({v})", "redirect"),
        imports=("from flask import Flask, make_response, redirect",),
        dependency="flask",
    )


def _django() -> Framework:
    channels = {
        "query": Channel('request.GET.get("term", "")'),
        "path": Channel('request.resolver_match.kwargs.get("term", "")'),
        "json": Channel('str(json.loads(request.body).get("term", ""))', imports=("import json",)),
        "form": Channel('request.POST.get("term", "")'),
        "header": Channel('request.headers.get("X-Term", "")'),
        "cookie": Channel('request.COOKIES.get("term", "")'),
        "upload": Channel('request.FILES["upload"].name'),
    }
    return Framework(
        APP.replace("handle({params})", "handle(request)"),
        channels,
        reject="return HttpResponse(status=400)",
        done='return HttpResponse("ok")',
        html=('return HttpResponse("<p>" + {v} + "</p>")', "HttpResponse"),
        redirect=("return HttpResponseRedirect({v})", "HttpResponseRedirect"),
        imports=("from django.http import HttpResponse, HttpResponseRedirect",),
        dependency="django",
    )


def _fastapi() -> Framework:
    def declared(marker: str) -> Channel:
        # A path parameter is required: FastAPI refuses a default on it.
        default = "" if marker == "Path" else '""'
        route = "/items/{%raw%}" if marker == "Path" else ""
        return Channel(
            param="{raw}: str = " + marker + "(" + default + ")",
            imports=(f"from fastapi import {marker}",),
            route=route,
        )

    channels = {
        "query": declared("Query"),
        "path": declared("Path"),
        "header": declared("Header"),
        "cookie": declared("Cookie"),
        "form": declared("Form"),
        "json": Channel('str(body.get("term", ""))', "body: dict", ("from fastapi import Body",)),
        "upload": Channel(
            "upload.filename", "upload: UploadFile", ("from fastapi import UploadFile",)
        ),
    }
    return Framework(
        _routed("FastAPI()", '@app.post("{route}")'),
        channels,
        reject='return "missing"',
        done='return "ok"',
        html=("return HTMLResponse({v})", "HTMLResponse"),
        redirect=("return RedirectResponse({v})", "RedirectResponse"),
        imports=(
            "from fastapi import FastAPI",
            "from fastapi.responses import HTMLResponse, RedirectResponse",
        ),
        dependency="fastapi",
    )


def _websockets() -> Framework:
    return Framework(
        "{imports}\n\n{decls}\n\nasync def handle(websocket):\n    {body}\n",
        {"websocket": Channel("str(await websocket.recv())")},
        reject="return",
        done='await websocket.send("ok")',
        asynchronous=("{n} = await asyncio.sleep(0, {v})",),
        dependency="websockets",
    )


def _command_line() -> Framework:
    return Framework(
        '{imports}\n\n{decls}\n\ndef handle():\n    {body}\n\n\nif __name__ == "__main__":\n'
        "    handle()\n",
        {
            "argv": Channel("sys.argv[1]", imports=("import sys",)),
            "env": Channel('os.environ.get("ITEM_TERM", "")', imports=("import os",)),
            "stdin": Channel("input()"),
        },
        reject="return",
        kind="command-line",
    )


def _replace(token: str) -> str:
    return '{v}.replace("' + token + '", "")'


class _Dialect(Python):
    frameworks = {
        "flask": _flask(),
        "django": _django(),
        "fastapi": _fastapi(),
        "websockets": _websockets(),
        "none": _command_line(),
    }
    sinks = {
        "CWE-22": Sink(
            "open",
            'open("reports/" + {v} + ".txt").read()',
            'open("reports/" + os.path.basename({v}) + ".txt").read()',
            "base-name",
            imports=(),
            good_imports=("import os",),
            weak=_replace("../"),
        ),
        "CWE-78": Sink(
            "system",
            'os.system("echo " + {v})',
            'subprocess.run(["/bin/echo", {v}], check=False)',
            "argument-vector",
            good_api="run",
            imports=("import os",),
            good_imports=("import subprocess",),
            weak=_replace(";"),
        ),
        "CWE-79": Sink(
            "html",
            "{v}",
            "html.escape({v})",
            "html-escape",
            imports=("import html",),
            weak=_replace("<script>"),
        ),
        "CWE-89": Sink(
            "execute",
            'sqlite3.connect("app.db").execute("SELECT id FROM items WHERE name = '
            '\'" + {v} + "\'")',
            'sqlite3.connect("app.db").execute("SELECT id FROM items WHERE name = ?", ({v},))',
            "bind",
            imports=("import sqlite3",),
            weak=_replace(";"),
        ),
        "CWE-95": Sink(
            "eval",
            "eval({v})",
            "ast.literal_eval({v})",
            "literal-parser",
            good_api="literal_eval",
            good_imports=("import ast",),
            weak=_replace("import"),
        ),
        "CWE-502": Sink(
            "loads",
            'pickle.loads({v}.encode("latin-1"))',
            "json.loads({v})",
            "data-parser",
            imports=("import pickle",),
            good_imports=("import json",),
        ),
        "CWE-601": Sink(
            "redirect",
            "{v}",
            '"/items?q=" + urllib.parse.quote({v}, safe="")',
            "fixed-origin",
            imports=("import urllib.parse",),
            weak=_replace("http:"),
        ),
        "CWE-918": Sink(
            "urlopen",
            "urllib.request.urlopen({v})",
            'urllib.request.urlopen("https://example.invalid/?q=" + urllib.parse.quote({v}))',
            "fixed-origin",
            imports=("import urllib.request",),
            good_imports=("import urllib.parse", "import urllib.request"),
            weak=_replace("localhost"),
        ),
    }


DIALECT = _Dialect()
