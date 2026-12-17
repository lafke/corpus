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
        'claims = jwt.decode({v}, options={"verify_signature": False})\nprint(claims["sub"])',
        'claims = jwt.decode({v}, os.environ["SIGNING_KEY"], algorithms=["HS256"])\n'
        'print(claims["sub"])',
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
        "const claims = jwt.decode({v});\nconsole.log(claims?.sub);",
        'const claims = jwt.verify({v}, process.env.SIGNING_KEY, { algorithms: ["HS256"] });\n'
        "console.log(claims.sub);",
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
        "claims := jwt.MapClaims{}\n"
        "_, _, _ = jwt.NewParser().ParseUnverified({v}, claims)\n"
        'log.Println(claims["sub"])',
        "claims := jwt.MapClaims{}\n"
        "if _, err := jwt.ParseWithClaims({v}, claims, func(token *jwt.Token) (any, error) { "
        'return []byte(os.Getenv("SIGNING_KEY")), nil }, '
        'jwt.WithValidMethods([]string{"HS256"})); err == nil {\n'
        '    log.Println(claims["sub"])\n}',
        "jwt.ParseWithClaims",
        imports=_go("github.com/golang-jwt/jwt/v5", "log"),
        good_imports=_go("github.com/golang-jwt/jwt/v5", "log", "os"),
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
        "$claims = json_decode(base64_decode(explode('.', {v})[1]), true);\n"
        "error_log($claims['sub']);",
        "$claims = (array) \\Firebase\\JWT\\JWT::decode({v}, "
        "new \\Firebase\\JWT\\Key(getenv('SIGNING_KEY'), 'HS256'));\n"
        "error_log($claims['sub']);",
        "JWT::decode",
    ),
    "CWE-362": _atomic(
        "file_put_contents",
        "if (!file_exists('reports/latest.txt')) {\n"
        "    file_put_contents('reports/latest.txt', {v});\n}",
        "$handle = fopen('reports/latest.txt', 'x'); fwrite($handle, {v});",
        "fopen",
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
}

RUBY = {
    "CWE-347": _verified(
        "JWT.decode",
        'claims = JWT.decode({v}, nil, false)\nputs(claims[0]["sub"])',
        'claims = JWT.decode({v}, ENV.fetch("SIGNING_KEY"), true, algorithm: "HS256")\n'
        'puts(claims[0]["sub"])',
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


def _guarded(api: str, bad: str, good: str, kind: str) -> Sink:
    """The label comes from the checks before the operation, not from the value it takes."""
    return Sink(api, bad, good, kind, taint=False, responds=True)


def _access(guards: dict[str, str], ops: dict[str, tuple[str, str]]) -> dict[str, Sink]:
    """The access-control weaknesses of one framework.

    Every weakness has an operation and a set of checks of its own, so no two render the same
    program: a missing login is CWE-306 only when nothing identifies the user, and the others
    assume a signed-in user. ``ops`` maps a name to the callee and the statement.
    """
    login, admin, role, claimed = (guards[k] for k in ("login", "admin", "role", "claimed"))

    def op(name: str, owned: str = "") -> tuple[str, str]:
        return ops[name][0], owned or ops[name][1]

    delete_api, delete_item = op("delete-item")
    user_api, delete_user = op("delete-user")
    read_api, read_item = op("read-item")
    _, read_owned = op("read-item", ops["read-owned"][1])
    update_api, update_item = op("update-item")

    def sequence(*parts: str) -> str:
        return "\n".join(parts)

    sinks = {
        "CWE-306": _guarded(
            delete_api,
            delete_item,
            sequence(login, delete_item),
            "authentication-check",
        ),
        "CWE-862": _guarded(
            user_api,
            sequence(login, delete_user),
            sequence(login, admin, delete_user),
            "role-check",
        ),
        "CWE-863": _guarded(
            user_api,
            sequence(login, claimed, delete_user),
            sequence(login, role, delete_user),
            "server-side-role",
        ),
        "CWE-639": _guarded(
            read_api,
            sequence(login, read_item),
            sequence(login, read_owned),
            "ownership-filter",
        ),
    }
    if "token" in guards:
        sinks["CWE-352"] = _guarded(
            update_api,
            sequence(login, update_item),
            sequence(login, guards["token"], update_item),
            "request-token",
        )
    return {cwe: replace(sink, access=True) for cwe, sink in sinks.items()}


_SQLITE = 'sqlite3.connect("app.db", isolation_level=None)'
_PY_OPS = {
    "delete-item": ("execute", _SQLITE + '.execute("DELETE FROM items WHERE id = ?", ({v},))'),
    "delete-user": ("execute", _SQLITE + '.execute("DELETE FROM users WHERE id = ?", ({v},))'),
    "update-item": (
        "execute",
        _SQLITE + '.execute("UPDATE items SET archived = 1 WHERE id = ?", ({v},))',
    ),
}


def _python_ops(owner: str, respond: str) -> dict[str, tuple[str, str]]:
    """The Python operations; ``respond`` wraps a read in the response of the framework."""
    read = _SQLITE + '.execute("SELECT * FROM items WHERE id = ?", ({v},))'
    owned = (
        _SQLITE + '.execute("SELECT * FROM items WHERE id = ? AND owner = ?", ({v}, ' + owner + "))"
    )
    return {
        **_PY_OPS,
        "read-item": ("execute", respond.replace("{q}", read)),
        "read-owned": ("execute", respond.replace("{q}", owned)),
    }


_FLASK = _access(
    {
        "login": 'if "user_id" not in session:\n    return "denied", 401',
        "admin": 'if not session.get("is_admin"):\n    return "denied", 403',
        "role": 'if session.get("role") != "admin":\n    return "denied", 403',
        "claimed": 'if request.args.get("role") != "admin":\n    return "denied", 403',
        "token": 'expected = session.get("form_token")\n'
        'if not expected or request.headers.get("X-Token") != expected:\n'
        '    return "denied", 403',
    },
    _python_ops('session["user_id"]', "return str({q}.fetchall())"),
)
_DJANGO = _access(
    {
        "login": "if not request.user.is_authenticated:\n    return HttpResponse(status=401)",
        "admin": "if not request.user.is_staff:\n    return HttpResponse(status=403)",
        "role": 'if not request.user.groups.filter(name="admin").exists():\n'
        "    return HttpResponse(status=403)",
        "claimed": 'if request.GET.get("role") != "admin":\n    return HttpResponse(status=403)',
    },
    _python_ops("request.user.id", "return HttpResponse(str({q}.fetchall()))"),
)
_QUERY = 'await db.query("{sql}", [{v}{value}])'
_EXPRESS = _access(
    {
        "login": 'if (!req.session.userId) {\n    return res.status(401).send("denied");\n}',
        "admin": 'if (!req.session.isAdmin) {\n    return res.status(403).send("denied");\n}',
        "role": 'if (req.session.role !== "admin") {\n'
        '    return res.status(403).send("denied");\n}',
        "claimed": 'if (req.query.role !== "admin") {\n'
        '    return res.status(403).send("denied");\n}',
        "token": "const expected = req.session.formToken;\n"
        'if (!expected || req.get("x-token") !== expected) {\n'
        '    return res.status(403).send("denied");\n}',
    },
    {
        "delete-item": (
            "query",
            _QUERY.replace("{sql}", "DELETE FROM items WHERE id = $1").replace("{value}", "") + ";",
        ),
        "delete-user": (
            "query",
            _QUERY.replace("{sql}", "DELETE FROM users WHERE id = $1").replace("{value}", "") + ";",
        ),
        "update-item": (
            "query",
            _QUERY.replace("{sql}", "UPDATE items SET archived = true WHERE id = $1").replace(
                "{value}", ""
            )
            + ";",
        ),
        "read-item": (
            "query",
            "return res.json("
            + _QUERY.replace("{sql}", "SELECT * FROM items WHERE id = $1").replace("{value}", "")
            + ");",
        ),
        "read-owned": (
            "query",
            "return res.json("
            + _QUERY.replace("{sql}", "SELECT * FROM items WHERE id = $1 AND owner = $2").replace(
                "{value}", ", req.session.userId"
            )
            + ");",
        ),
    },
)
_LARAVEL = _access(
    {
        "login": "if (!\\Auth::check()) {\n    return 'denied';\n}",
        "admin": "if (!\\Auth::user()->is_admin) {\n    return 'denied';\n}",
        "role": "if (\\Auth::user()->role !== 'admin') {\n    return 'denied';\n}",
        "claimed": "if ($request->input('role') !== 'admin') {\n    return 'denied';\n}",
    },
    {
        "delete-item": ("delete", "\\DB::delete('DELETE FROM items WHERE id = ?', [{v}]);"),
        "delete-user": ("delete", "\\DB::delete('DELETE FROM users WHERE id = ?', [{v}]);"),
        "update-item": (
            "update",
            "\\DB::update('UPDATE items SET archived = 1 WHERE id = ?', [{v}]);",
        ),
        "read-item": (
            "select",
            "return response()->json(\\DB::select('SELECT * FROM items WHERE id = ?', [{v}]));",
        ),
        "read-owned": (
            "select",
            "return response()->json(\\DB::select("
            "'SELECT * FROM items WHERE id = ? AND owner = ?', [{v}, \\Auth::id()]));",
        ),
    },
)
_RAILS = _access(
    {
        "login": "return head(:unauthorized) unless session[:user_id]",
        "admin": "return head(:forbidden) unless session[:admin]",
        "role": 'return head(:forbidden) unless session[:role] == "admin"',
        "claimed": 'return head(:forbidden) unless params[:role] == "admin"',
    },
    {
        "delete-item": ("delete_all", "Item.where(id: {v}).delete_all"),
        "delete-user": ("delete_all", "User.where(id: {v}).delete_all"),
        "update-item": ("update_all", "Item.where(id: {v}).update_all(archived: true)"),
        "read-item": ("where", "return render(json: Item.where(id: {v}).to_a)"),
        "read-owned": (
            "where",
            "return render(json: Item.where(id: {v}, owner: session[:user_id]).to_a)",
        ),
    },
)
_JDBC = 'var connection = java.sql.DriverManager.getConnection("jdbc:sqlite:app.db");\n'


def _jdbc(sql: str, call: str, owner: str = "") -> str:
    """A prepared statement over the key ``{v}``, and the call that runs it."""
    bind = "\nstatement.setString(2, " + owner + ");" if owner else ""
    return (
        _JDBC
        + f'var statement = connection.prepareStatement("{sql}");\n'
        + "statement.setString(1, {v});"
        + bind
        + "\n"
        + call
    )


def _denied(code: int) -> str:
    return f"    response.sendError({code});\n    return;\n}}"


_SERVLET = _access(
    {
        "login": "if (request.getUserPrincipal() == null) {\n" + _denied(401),
        "admin": 'if (!request.isUserInRole("admin")) {\n' + _denied(403),
        "role": 'if (!"admin".equals(request.getSession().getAttribute("role"))) {\n'
        + _denied(403),
        "claimed": 'if (!"admin".equals(request.getParameter("role"))) {\n' + _denied(403),
        "token": 'var expected = (String) request.getSession().getAttribute("formToken");\n'
        'if (expected == null || !expected.equals(request.getHeader("X-Token"))) {\n'
        + _denied(403),
    },
    {
        "delete-item": (
            "executeUpdate",
            _jdbc("DELETE FROM items WHERE id = ?", "statement.executeUpdate();"),
        ),
        "delete-user": (
            "executeUpdate",
            _jdbc("DELETE FROM users WHERE id = ?", "statement.executeUpdate();"),
        ),
        "update-item": (
            "executeUpdate",
            _jdbc("UPDATE items SET archived = 1 WHERE id = ?", "statement.executeUpdate();"),
        ),
        "read-item": (
            "executeQuery",
            _jdbc(
                "SELECT name FROM items WHERE id = ?",
                "var rows = statement.executeQuery();\n"
                'response.getWriter().write(rows.next() ? rows.getString("name") : "");\nreturn;',
            ),
        ),
        "read-owned": (
            "executeQuery",
            _jdbc(
                "SELECT name FROM items WHERE id = ? AND owner = ?",
                "var rows = statement.executeQuery();\n"
                'response.getWriter().write(rows.next() ? rows.getString("name") : "");\nreturn;',
                'String.valueOf(request.getSession().getAttribute("userId"))',
            ),
        ),
    },
)

_CS_COMMAND = (
    'using var connection = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=app.db");\n'
    "connection.Open();\nvar command = connection.CreateCommand();\n"
)


def _command(sql: str, call: str, owner: str = "") -> str:
    bind = '\ncommand.Parameters.AddWithValue("@owner", ' + owner + ");" if owner else ""
    return (
        _CS_COMMAND
        + f'command.CommandText = "{sql}";\n'
        + 'command.Parameters.AddWithValue("@id", {v});'
        + bind
        + "\n"
        + call
    )


_ASPNET = _access(
    {
        "login": "if (User.Identity?.IsAuthenticated != true) {\n    return Unauthorized();\n}",
        "admin": 'if (!User.IsInRole("admin")) {\n    return Forbid();\n}',
        "role": 'if (User.FindFirst("role")?.Value != "admin") {\n    return Forbid();\n}',
        "claimed": 'if (Request.Query["role"] != "admin") {\n    return Forbid();\n}',
    },
    {
        "delete-item": (
            "ExecuteNonQuery",
            _command("DELETE FROM items WHERE id = @id", "command.ExecuteNonQuery();"),
        ),
        "delete-user": (
            "ExecuteNonQuery",
            _command("DELETE FROM users WHERE id = @id", "command.ExecuteNonQuery();"),
        ),
        "update-item": (
            "ExecuteNonQuery",
            _command("UPDATE items SET archived = 1 WHERE id = @id", "command.ExecuteNonQuery();"),
        ),
        "read-item": (
            "ExecuteScalar",
            _command(
                "SELECT name FROM items WHERE id = @id", "return Ok(command.ExecuteScalar());"
            ),
        ),
        "read-owned": (
            "ExecuteScalar",
            _command(
                "SELECT name FROM items WHERE id = @id AND owner = @owner",
                "return Ok(command.ExecuteScalar());",
                "User.Identity?.Name",
            ),
        ),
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
    "java": {"servlet": _SERVLET},
    "csharp": {"aspnet": _ASPNET},
}
