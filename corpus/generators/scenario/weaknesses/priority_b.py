"""Authorization, authentication, signatures, request forgery, resources, races and regexes."""

from __future__ import annotations

from dataclasses import replace

from corpus.generators.scenario.model import Sink


def _go(*packages: str) -> tuple[str, ...]:
    return tuple(f'import "{package}"' for package in packages)


def _bounded(api: str, bad: str, good: str, **more) -> Sink:
    return Sink(api, bad, good, "upper-bound", **more)


def _linear(api: str, bad: str, good: str, **more) -> Sink:
    return Sink(api, bad, good, "linear-pattern", **more)


def _atomic(api: str, bad: str, good: str, good_api: str, **more) -> Sink:
    return Sink(api, bad, good, "exclusive-create", good_api=good_api, taint=False, **more)


def _verified(api: str, bad: str, good: str, good_api: str = "", **more) -> Sink:
    return Sink(api, bad, good, "signature-verification", good_api=good_api, **more)


PYTHON = {
    "CWE-347": _verified(
        "decode",
        'jwt.decode({v}, options={"verify_signature": False})',
        'jwt.decode({v}, os.environ["SIGNING_KEY"], algorithms=["HS256"])',
        imports=("import jwt",),
        good_imports=("import os", "import jwt"),
    ),
    "CWE-362": _atomic(
        "open",
        'if not os.path.exists("reports/latest.txt"):\n'
        '    open("reports/latest.txt", "w").write({v})',
        'open("reports/latest.txt", "x").write({v})',
        "open",
        imports=("import os",),
        good_imports=(),
    ),
    "CWE-400": _bounded("bytearray", "bytearray(int({v}))", "bytearray(min(int({v}), 4096))"),
    "CWE-1333": _linear(
        "re.match",
        're.match(r"^(a+)+$", {v})',
        're.match(r"^a+$", {v})',
        imports=("import re",),
    ),
}

_NODE_CREATE = 'writeFile("reports/latest.txt", {v}'
NODE = {
    "CWE-347": _verified(
        "jwt.decode",
        "jwt.decode({v});",
        'jwt.verify({v}, process.env.SIGNING_KEY, { algorithms: ["HS256"] });',
        "jwt.verify",
        imports=('import jwt from "jsonwebtoken";',),
    ),
    "CWE-362": _atomic(
        "writeFile",
        'if (!existsSync("reports/latest.txt")) {\n    await ' + _NODE_CREATE + ");\n}",
        "await " + _NODE_CREATE + ', { flag: "wx" });',
        "wx",
        imports=(
            'import { existsSync } from "node:fs";',
            'import { writeFile } from "node:fs/promises";',
        ),
        good_imports=('import { writeFile } from "node:fs/promises";',),
    ),
    "CWE-400": _bounded(
        "Buffer.alloc",
        "Buffer.alloc(Number({v}));",
        "Buffer.alloc(Math.min(Number({v}), 4096));",
    ),
    "CWE-1333": _linear("test", "/^(a+)+$/.test({v});", "/^a+$/.test({v});"),
}

GO = {
    "CWE-347": _verified(
        "ParseUnverified",
        "_, _, _ = jwt.NewParser().ParseUnverified({v}, jwt.MapClaims{})",
        "_, _ = jwt.Parse({v}, func(token *jwt.Token) (any, error) { "
        'return []byte(os.Getenv("SIGNING_KEY")), nil }, '
        'jwt.WithValidMethods([]string{"HS256"}))',
        "jwt.Parse",
        imports=_go("github.com/golang-jwt/jwt/v5"),
        good_imports=_go("github.com/golang-jwt/jwt/v5", "os"),
    ),
    "CWE-362": _atomic(
        "os.WriteFile",
        'if _, err := os.Stat("reports/latest.txt"); os.IsNotExist(err) {\n'
        '    _ = os.WriteFile("reports/latest.txt", []byte({v}), 0600)\n}',
        '_, _ = os.OpenFile("reports/latest.txt", os.O_CREATE|os.O_EXCL, 0600)\n_ = {v}',
        "O_EXCL",
        imports=_go("os"),
    ),
    "CWE-400": _bounded(
        "make",
        "size, _ := strconv.Atoi({v})\n_ = make([]byte, size)",
        "size, _ := strconv.Atoi({v})\n_ = make([]byte, min(size, 4096))",
        imports=_go("strconv"),
    ),
}

PHP = {
    "CWE-347": _verified(
        "base64_decode",
        "json_decode(base64_decode(explode('.', {v})[1]), true);",
        "\\Firebase\\JWT\\JWT::decode({v}, new \\Firebase\\JWT\\Key(getenv('SIGNING_KEY'), "
        "'HS256'));",
        "JWT::decode",
    ),
    "CWE-362": _atomic(
        "file_put_contents",
        "if (!file_exists('reports/latest.txt')) {\n"
        "    file_put_contents('reports/latest.txt', {v});\n}",
        "$handle = fopen('reports/latest.txt', 'x'); fwrite($handle, {v});",
        "fopen",
    ),
    "CWE-400": _bounded(
        "str_repeat",
        "str_repeat('a', (int) {v});",
        "str_repeat('a', min((int) {v}, 4096));",
    ),
    "CWE-1333": _linear(
        "preg_match", "preg_match('/^(a+)+$/', {v});", "preg_match('/^a+$/', {v});"
    ),
}

_JAVA_FILE = 'java.nio.file.Path.of("reports/latest.txt")'
JAVA = {
    "CWE-362": _atomic(
        "writeString",
        "if (!java.nio.file.Files.exists(" + _JAVA_FILE + ")) {\n"
        "    java.nio.file.Files.writeString(" + _JAVA_FILE + ", {v});\n}",
        "java.nio.file.Files.writeString(" + _JAVA_FILE + ", {v}, "
        "java.nio.file.StandardOpenOption.CREATE_NEW);",
        "CREATE_NEW",
    ),
    "CWE-400": _bounded(
        "new byte",
        "var buffer = new byte[Integer.parseInt({v})];",
        "var buffer = new byte[Math.min(Integer.parseInt({v}), 4096)];",
    ),
    "CWE-1333": _linear(
        "matches",
        'java.util.regex.Pattern.matches("^(a+)+$", {v});',
        'java.util.regex.Pattern.matches("^a+$", {v});',
    ),
}

CSHARP = {
    "CWE-362": _atomic(
        "WriteAllText",
        'if (!System.IO.File.Exists("reports/latest.txt")) {\n'
        '    System.IO.File.WriteAllText("reports/latest.txt", {v});\n}',
        'new System.IO.FileStream("reports/latest.txt", System.IO.FileMode.CreateNew)'
        ".Write(System.Text.Encoding.UTF8.GetBytes({v}));",
        "CreateNew",
    ),
    "CWE-400": _bounded(
        "new byte",
        "var buffer = new byte[int.Parse({v})];",
        "var buffer = new byte[System.Math.Min(int.Parse({v}), 4096)];",
    ),
    "CWE-1333": _linear(
        "Regex.IsMatch",
        'System.Text.RegularExpressions.Regex.IsMatch({v}, "^(a+)+$");',
        'System.Text.RegularExpressions.Regex.IsMatch({v}, "^a+$");',
    ),
}

KOTLIN = {
    "CWE-362": _atomic(
        "writeText",
        'if (!java.io.File("reports/latest.txt").exists()) {\n'
        '    java.io.File("reports/latest.txt").writeText({v})\n}',
        'java.nio.file.Files.writeString(java.nio.file.Path.of("reports/latest.txt"), {v}, '
        "java.nio.file.StandardOpenOption.CREATE_NEW)",
        "CREATE_NEW",
    ),
    "CWE-400": _bounded(
        "ByteArray", "ByteArray({v}.toInt())", "ByteArray(minOf({v}.toInt(), 4096))"
    ),
    "CWE-1333": _linear("matches", 'Regex("^(a+)+$").matches({v})', 'Regex("^a+$").matches({v})'),
}

RUBY = {
    "CWE-347": _verified(
        "JWT.decode",
        "JWT.decode({v}, nil, false)",
        'JWT.decode({v}, ENV.fetch("SIGNING_KEY"), true, algorithm: "HS256")',
        imports=('require "jwt"',),
    ),
    "CWE-362": _atomic(
        "File.write",
        'if !File.exist?("reports/latest.txt")\n  File.write("reports/latest.txt", {v})\nend',
        'File.open("reports/latest.txt", File::WRONLY | File::CREAT | File::EXCL) '
        "{ |file| file.write({v}) }",
        "File::EXCL",
    ),
    "CWE-400": _bounded("Array.new", "Array.new({v}.to_i)", "Array.new([{v}.to_i, 4096].min)"),
    "CWE-1333": _linear("match?", "/^(a+)+$/.match?({v})", "/^a+$/.match?({v})"),
}

SINKS = {
    "python": PYTHON,
    "javascript": NODE,
    "typescript": NODE,
    "go": GO,
    "php": PHP,
    "java": JAVA,
    "csharp": CSHARP,
    "kotlin": KOTLIN,
    "ruby": RUBY,
}


# ------------------------------------------------------------- authentication and authority


def _guard(api: str, operation: str, guard: str, kind: str, broken: str = "") -> Sink:
    """``operation`` with the check ``guard``; without it, or with the ``broken`` one."""
    bad = broken + "\n" + operation if broken else operation
    return Sink(
        api,
        bad,
        guard + "\n" + operation,
        kind,
        taint=False,
        responds=True,
    )


def _access(api: str, delete: str, owned: str, guards: dict[str, str], **more) -> dict[str, Sink]:
    """The access-control weaknesses of one framework."""
    sinks = {
        "CWE-306": _guard(api, delete, guards["authenticated"], "authentication-check"),
        "CWE-862": _guard(api, delete, guards["admin"], "role-check"),
        "CWE-863": _guard(
            api, delete, guards["admin"], "server-side-role", broken=guards["claimed"]
        ),
        "CWE-639": Sink(api, delete, owned, "ownership-filter", taint=False, responds=True),
    }
    if "token" in guards:
        sinks["CWE-352"] = _guard(api, delete, guards["token"], "request-token")
    return sinks


_PY_SQL = 'sqlite3.connect("app.db").execute("DELETE FROM items WHERE id = ?", ({v},))'
_FLASK = _access(
    "execute",
    _PY_SQL,
    'sqlite3.connect("app.db").execute("DELETE FROM items WHERE id = ? AND owner = ?", '
    '({v}, session["user_id"]))',
    {
        "authenticated": 'if "user_id" not in session:\n    return "denied", 401',
        "admin": 'if session.get("role") != "admin":\n    return "denied", 403',
        "claimed": 'if request.args.get("role") != "admin":\n    return "denied", 403',
        "token": 'if request.headers.get("X-Token") != session.get("form_token", ""):\n'
        '    return "denied", 403',
    },
)
_DJANGO = _access(
    "execute",
    _PY_SQL,
    'sqlite3.connect("app.db").execute("DELETE FROM items WHERE id = ? AND owner = ?", '
    "({v}, request.user.id))",
    {
        "authenticated": "if not request.user.is_authenticated:\n"
        "    return HttpResponse(status=401)",
        "admin": "if not request.user.is_staff:\n    return HttpResponse(status=403)",
        "claimed": 'if request.GET.get("role") != "admin":\n    return HttpResponse(status=403)',
    },
)
_EXPRESS = _access(
    "query",
    'await db.query("DELETE FROM items WHERE id = $1", [{v}]);',
    'await db.query("DELETE FROM items WHERE id = $1 AND owner = $2", [{v}, req.session.userId]);',
    {
        "authenticated": "if (!req.session.userId) {\n"
        '    return res.status(401).send("denied");\n}',
        "admin": 'if (req.session.role !== "admin") {\n'
        '    return res.status(403).send("denied");\n}',
        "claimed": 'if (req.query.role !== "admin") {\n'
        '    return res.status(403).send("denied");\n}',
        "token": 'if (req.get("x-token") !== req.session.formToken) {\n'
        '    return res.status(403).send("denied");\n}',
    },
)
_LARAVEL = _access(
    "delete",
    "\\DB::delete('DELETE FROM items WHERE id = ?', [{v}]);",
    "\\DB::delete('DELETE FROM items WHERE id = ? AND owner = ?', [{v}, \\Auth::id()]);",
    {
        "authenticated": "if (!\\Auth::check()) {\n    return 'denied';\n}",
        "admin": "if (!\\Auth::user()->is_admin) {\n    return 'denied';\n}",
        "claimed": "if ($request->input('role') !== 'admin') {\n    return 'denied';\n}",
    },
)
_RAILS = _access(
    "delete",
    "Item.where(id: {v}).delete_all",
    "Item.where(id: {v}, owner: session[:user_id]).delete_all",
    {
        "authenticated": "return head(:unauthorized) unless session[:user_id]",
        "admin": 'return head(:forbidden) unless session[:role] == "admin"',
        "claimed": 'return head(:forbidden) unless params[:role] == "admin"',
    },
)
_NODE_IMPORT = ('import { db } from "database";',)


def _with(sinks: dict[str, Sink], imports: tuple[str, ...]) -> dict[str, Sink]:
    return {cwe: replace(sink, imports=imports) for cwe, sink in sinks.items()}


FRAMEWORK_SINKS = {
    "python": {
        "flask": _with(_FLASK, ("import sqlite3", "from flask import session")),
        "django": _with(_DJANGO, ("import sqlite3",)),
    },
    "javascript": {"express": _with(_EXPRESS, _NODE_IMPORT)},
    "typescript": {"express": _with(_EXPRESS, _NODE_IMPORT)},
    "php": {"laravel": _LARAVEL},
    "ruby": {"rails": _RAILS},
}
