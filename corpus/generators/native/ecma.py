"""Node handlers. Typed imports, inputs and carriers are specific to TypeScript."""

from corpus.generators.native.profile import Frame, Profile, Sink
from corpus.generators.spec import Spec

SINKS = {
    "CWE-89": Sink(
        "query",
        """return db.query("SELECT id FROM items WHERE name = '" + value + "'");""",
        """return db.query("SELECT id FROM items WHERE name = $1", [value]);""",
        "bind",
        'import { Pool } from "pg";\nconst db = new Pool();',
    ),
    "CWE-78": Sink(
        "exec",
        'return exec("echo " + value);',
        'return execFile("/bin/echo", [value]);',
        "argument-vector",
        'import { exec, execFile } from "node:child_process";',
    ),
    "CWE-22": Sink(
        "readFile",
        'return readFile("reports/" + value + ".txt");',
        'return readFile("reports/" + encodeURIComponent(value) + ".txt");',
        "encoded-segment",
        'import { readFile } from "node:fs/promises";',
    ),
    "CWE-918": Sink(
        "fetch",
        "return fetch(value);",
        'return fetch("https://example.invalid/?q=" + encodeURIComponent(value));',
        "fixed-origin",
    ),
    "CWE-95": Sink(
        "eval", "return globalThis.eval(value);", "return JSON.parse(value);", "data-parser"
    ),
    "CWE-79": Sink(
        "html", "value", "escape(value)", "html-escape", 'import escape from "escape-html";'
    ),
    "CWE-601": Sink(
        "redirect",
        "value",
        '"https://example.invalid/?q=" + encodeURIComponent(value)',
        "fixed-origin",
    ),
}


def render(spec: Spec, frame: Frame, sink: Sink, source: str, statement: str):
    typed = spec.language == "typescript"
    imports = [sink.imports]
    if not source:
        imports.append('import { read } from "./provider";')
        context = {
            "express": "req",
            "fastify": "request.server",
            "hono": "c.env",
            "nextjs": "request.headers.get('x-context')",
            "none": "",
        }
        source = f"read({context[spec.framework]})"
    header = "\n".join(filter(None, [*imports, frame.header]))
    annotation = ": string" if typed else ""
    assignment = f"  let input{annotation} = {source};"
    if spec.cwe == "CWE-79":
        statement = {
            "express": f'return res.type("html").send({statement});',
            "fastify": f'return reply.type("text/html").send({statement});',
            "hono": f"return c.html({statement});",
            "nextjs": f"return new Response({statement}, "
            '{headers: {"Content-Type": "text/html"}});',
        }[spec.framework]
    if spec.cwe == "CWE-601":
        receiver = {"express": "res", "fastify": "reply", "hono": "c", "nextjs": "Response"}[
            spec.framework
        ]
        statement = f"return {receiver}.redirect({statement});"
    callee = sink.api
    if spec.cwe == "CWE-79":
        callee = {"hono": "html", "nextjs": "Response"}.get(spec.framework, "send")
    elif statement == sink.safe:
        callee = {"CWE-78": "execFile", "CWE-95": "parse"}.get(spec.cwe, sink.api)
    return header, assignment, "  " + statement, frame.footer, callee


def profile(typed: bool) -> Profile:
    def handler(module: str, types: str, args: str) -> str:
        names = types.split(", ")
        params = args.split(", ")
        if typed:
            args = ", ".join(f"{p}: {t}" for p, t in zip(params, names, strict=True))
            imports = f'import type {{ {types} }} from "{module}";'
        else:
            imports = ""
        return (imports + "\n" if imports else "") + f"export function handle({args}) {{"

    frames = {
        "express": Frame(
            handler("express", "Request, Response", "req, res"),
            'String(req.query.q ?? "")',
            "handle",
        ),
        "fastify": Frame(
            handler("fastify", "FastifyRequest, FastifyReply", "request, reply"),
            'String((request.query as {q?: string}).q ?? "")'
            if typed
            else 'String(request.query?.q ?? "")',
            "handle",
        ),
        "hono": Frame(handler("hono", "Context", "c"), 'c.req.query("q") ?? ""', "handle"),
        "nextjs": Frame(
            "export function GET(request: Request) {"
            if typed
            else "export function GET(request) {",
            'new URL(request.url).searchParams.get("q") ?? ""',
            "GET",
        ),
        "none": Frame("export function main() {", 'process.argv[2] ?? ""', "main"),
    }
    annotation = ": string" if typed else ""
    return Profile(
        "typescript" if typed else "javascript",
        "5" if typed else "2022",
        frames,
        SINKS,
        {
            "direct": "  const value = input;",
            "destructure": "  const [value]: [string] = [input];"
            if typed
            else "  const { value } = { value: input };",
            "callback": f"  const [value] = [input].map((x{annotation}) => x.trimEnd());",
            "closure": "  const get = <T>(v: T): T => v;\n  const value = get(input);"
            if typed
            else "  const get = () => input;\n  const value = get();",
        },
        {
            "straight": "",
            "nonempty": "  if (!input) return;",
            "bounded": "  if (input.length > 256) return;",
        },
        {"none": "", "trim": "  input = input.trim();"},
        {"array-slot": "[@][0]", "object-field": "({ item: @ }).item"},
        render,
    )
