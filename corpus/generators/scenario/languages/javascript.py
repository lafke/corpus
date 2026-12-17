"""JavaScript handlers. TypeScript and TSX build on the same tables."""

from corpus.generators.scenario.model import Channel, Dialect, Framework, Sink


class JavaScript(Dialect):
    language = "javascript"
    version = "2022"
    extension = ".js"

    decl = "let {n} = {e};"
    proc = "async function {name}({params}) {"
    async_func = "async function {name}({params}) {"
    asynchronous = ("const {n} = await (async (entry) => entry)({v});",)
    promise = ("const {n} = await Promise.resolve({v}).then((entry) => entry);",)
    module_prefix = "export "
    module_import = 'import { {f} } from "./{m}.js";'
    reexport = 'export { {f} } from "./{m}.js";'
    opaque = "readExternal()"
    opaque_imports = ('import { readExternal } from "external-provider";',)
    opaque_apply = "resolveExternal({e})"
    opaque_apply_imports = ('import { resolveExternal } from "external-provider";',)
    manifest = (
        "package.json",
        '{"name": "items", "private": true, "type": "module", '
        '"dependencies": {"{dependency}": "*"}}\n',
    )
    settings = 'export const serviceName = "reports";\n'


def _value(expression: str, imports: tuple[str, ...] = (), before=()) -> Channel:
    return Channel(f'String({expression} ?? "")', imports=imports, before=before)


def frameworks(typed: bool) -> dict[str, Framework]:
    def signature(module: str, types: tuple[str, ...], names: tuple[str, ...]):
        if not typed:
            return ", ".join(names), ()
        params = ", ".join(f"{n}: {t}" for n, t in zip(names, types, strict=True))
        return params, (f'import type {{ {", ".join(types)} }} from "{module}";',)

    def handler(args: str, name: str = "handle") -> str:
        return (
            "{imports}\n\n{decls}\n\nexport async function "
            + name
            + "("
            + args
            + ") {\n    {body}\n}\n"
        )

    express_args, express_types = signature("express", ("Request", "Response"), ("req", "res"))
    express = Framework(
        handler(express_args),
        {
            "query": _value("req.query.term"),
            "path": _value("req.params.term"),
            "json": _value("req.body.term"),
            "form": _value("req.body.field"),
            "header": _value('req.get("x-term")'),
            "cookie": _value("req.cookies.term"),
            "upload": _value("req.file?.originalname"),
        },
        imports=express_types,
        reject='return res.status(400).send("missing");',
        done='return res.send("ok");',
        html=('return res.type("html").send({v});', "send"),
        redirect=("return res.redirect({v});", "redirect"),
        dependency="express",
    )
    fastify_args, fastify_types = signature(
        "fastify", ("FastifyRequest", "FastifyReply"), ("request", "reply")
    )
    loose = "(request.body as any)" if typed else "request.body"
    query = "(request.query as any)" if typed else "request.query"
    params = "(request.params as any)" if typed else "request.params"
    fastify = Framework(
        handler(fastify_args),
        {
            "query": _value(f"{query}.term"),
            "path": _value(f"{params}.term"),
            "json": _value(f"{loose}.term"),
            "form": _value(f"{loose}.field"),
            "header": _value('request.headers["x-term"]'),
            "cookie": _value("request.cookies.term"),
        },
        imports=fastify_types,
        reject='return reply.code(400).send("missing");',
        done='return reply.send("ok");',
        html=('return reply.type("text/html").send({v});', "send"),
        redirect=("return reply.redirect({v});", "redirect"),
        dependency="fastify",
    )
    hono_args, hono_types = signature("hono", ("Context",), ("c",))
    hono = Framework(
        handler(hono_args),
        {
            "query": _value('c.req.query("term")'),
            "path": _value('c.req.param("term")'),
            "json": _value("(await c.req.json()).term"),
            "form": _value('(await c.req.formData()).get("field")'),
            "header": _value('c.req.header("x-term")'),
            "cookie": _value('getCookie(c, "term")', ('import { getCookie } from "hono/cookie";',)),
            "upload": _value("(await c.req.parseBody()).upload?.name"),
        },
        imports=hono_types,
        reject='return c.text("missing", 400);',
        done='return c.text("ok");',
        html=("return c.html({v});", "html"),
        redirect=("return c.redirect({v});", "redirect"),
        dependency="hono",
    )
    request = "request: Request" if typed else "request"
    nextjs = Framework(
        handler(request, "POST"),
        {
            "query": _value('new URL(request.url).searchParams.get("term")'),
            "path": _value('new URL(request.url).pathname.split("/").pop()'),
            "json": _value("(await request.json()).term"),
            "form": _value('(await request.formData()).get("field")'),
            "header": _value('request.headers.get("x-term")'),
            "cookie": _value('request.headers.get("cookie")'),
            "upload": _value(
                '((await request.formData()).get("upload") as File | null)?.name'
                if typed
                else '(await request.formData()).get("upload")?.name'
            ),
        },
        reject='return new Response("missing", { status: 400 });',
        done='return new Response("ok");',
        entry="POST",
        html=(
            'return new Response({v}, { headers: { "content-type": "text/html" } });',
            "Response",
        ),
        redirect=("return Response.redirect(new URL({v}, request.url));", "redirect"),
        dependency="next",
    )
    socket = "socket: WebSocket" if typed else "socket"
    websocket = Framework(
        "{imports}\n\n{decls}\n\nexport function handle(" + socket + ") {\n"
        '    socket.on("message", async (message) => {\n        {body}\n    });\n}\n',
        {"websocket": Channel("String(message)")},
        reject="return;",
        done='socket.send("ok");',
        imports=('import type { WebSocket } from "ws";',) if typed else (),
        dependency="ws",
    )
    command = Framework(
        "{imports}\n\n{decls}\n\nexport async function main() {\n    {body}\n}\n\nmain();\n",
        {
            "argv": _value("process.argv[2]"),
            "env": _value("process.env.ITEM_TERM"),
            "stdin": Channel(
                'readFileSync(0, "utf8").trim()',
                imports=('import { readFileSync } from "node:fs";',),
            ),
        },
        entry="main",
        kind="command-line",
    )
    return {
        "express": express,
        "fastify": fastify,
        "hono": hono,
        "nextjs": nextjs,
        "ws": websocket,
        "none": command,
    }


SINKS = {
    "CWE-22": Sink(
        "readFile",
        'await readFile("reports/" + {v} + ".txt");',
        'await readFile("reports/" + path.basename({v}) + ".txt");',
        "base-name",
        imports=('import { readFile } from "node:fs/promises";',),
        good_imports=(
            'import path from "node:path";',
            'import { readFile } from "node:fs/promises";',
        ),
        weak='{v}.replace("../", "")',
    ),
    "CWE-78": Sink(
        "exec",
        'exec("echo " + {v});',
        'execFile("/bin/echo", [{v}]);',
        "argument-vector",
        good_api="execFile",
        imports=('import { exec } from "node:child_process";',),
        good_imports=('import { execFile } from "node:child_process";',),
        weak='{v}.replace(";", "")',
    ),
    "CWE-79": Sink(
        "escape",
        "{v}",
        "escape({v})",
        "html-escape",
        imports=('import escape from "escape-html";',),
        weak='{v}.replace("<script>", "")',
    ),
    "CWE-89": Sink(
        "query",
        'await db.query("SELECT id FROM items WHERE name = \'" + {v} + "\'");',
        'await db.query("SELECT id FROM items WHERE name = $1", [{v}]);',
        "bind",
        imports=('import { db } from "database";',),
        weak='{v}.replace(";", "")',
    ),
    "CWE-95": Sink(
        "eval",
        "globalThis.eval({v});",
        "Number.parseFloat({v});",
        "number-parser",
        good_api="parseFloat",
        weak='{v}.replace("import", "")',
    ),
    "CWE-502": Sink(
        "unserialize",
        "serialize.unserialize({v});",
        "JSON.parse({v});",
        "data-parser",
        good_api="parse",
        imports=('import serialize from "node-serialize";',),
        good_imports=(),
    ),
    "CWE-601": Sink(
        "encodeURIComponent",
        "{v}",
        '"/items?q=" + encodeURIComponent({v})',
        "fixed-origin",
        weak='{v}.replace("http:", "")',
    ),
    "CWE-918": Sink(
        "fetch",
        "await fetch({v});",
        'await fetch("https://example.invalid/?q=" + encodeURIComponent({v}));',
        "fixed-origin",
        weak='{v}.replace("localhost", "")',
    ),
}


class _Dialect(JavaScript):
    frameworks = frameworks(typed=False)
    sinks = SINKS


DIALECT = _Dialect()
