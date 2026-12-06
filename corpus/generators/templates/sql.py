"""CWE-89: SQL built from input, using the sqlite3 interface."""

from __future__ import annotations

from corpus.generators.builder import compose
from corpus.generators.templates.base import Category, Ctx, Mitigation, Sink, Variant

SELECT = "SELECT id, name FROM items"


def _connect(c: Ctx) -> None:
    c.imp("sqlite3")
    c.add('connection = sqlite3.connect("app.db")')
    c.add("cursor = connection.cursor()")


def _run(c: Ctx, query: str) -> Sink:
    _connect(c)
    c.add(f"cursor.execute({query})", tag="sink")
    c.add(f"{c.names.result} = cursor.fetchall()")
    return Sink("execute", (0,))


def _bound(c: Ctx, query: str, bound: str) -> Sink:
    _connect(c)
    c.add(f"cursor.execute({query}, ({bound},))", tag="sink")
    c.add(f"{c.names.result} = cursor.fetchall()")
    return Sink("execute", (0,))


def _where_variant(style: str) -> Variant:
    prefix = f"{SELECT} WHERE name = '"

    def vulnerable(c: Ctx) -> Sink:
        return _run(c, compose(style, prefix, c.val, "'"))

    def parameterized(c: Ctx) -> Sink:
        return _bound(c, f'"{SELECT} WHERE name = ?"', c.val)

    return Variant(
        f"where-{style}",
        vulnerable,
        {"parameterized": Mitigation(parameterized, ("param-binding",))},
        constant='"alice"',
    )


def _connection_execute() -> Variant:
    prefix = f"{SELECT} WHERE name = '"

    def vulnerable(c: Ctx) -> Sink:
        c.imp("sqlite3")
        c.add('connection = sqlite3.connect("app.db")')
        query = compose("concat", prefix, c.val, "'")
        c.add(f"{c.names.result} = connection.execute({query}).fetchall()", tag="sink")
        return Sink("execute", (0,))

    def parameterized(c: Ctx) -> Sink:
        c.imp("sqlite3")
        c.add('connection = sqlite3.connect("app.db")')
        query = f'"{SELECT} WHERE name = ?"'
        c.add(f"{c.names.result} = connection.execute({query}, ({c.val},)).fetchall()", tag="sink")
        return Sink("execute", (0,))

    return Variant(
        "connection-concat",
        vulnerable,
        {"parameterized": Mitigation(parameterized, ("param-binding",))},
        constant='"alice"',
    )


def _like() -> Variant:
    def vulnerable(c: Ctx) -> Sink:
        return _run(c, compose("fstring", f"{SELECT} WHERE name LIKE '%", c.val, "%'"))

    def parameterized(c: Ctx) -> Sink:
        return _bound(c, f'"{SELECT} WHERE name LIKE ?"', f'"%" + {c.val} + "%"')

    return Variant(
        "like-fstring",
        vulnerable,
        {"parameterized": Mitigation(parameterized, ("param-binding",))},
        constant='"ali"',
    )


def _numeric() -> Variant:
    prefix = f"{SELECT} WHERE id = "

    def vulnerable(c: Ctx) -> Sink:
        return _run(c, compose("fstring", prefix, c.val))

    def cast(c: Ctx) -> Sink:
        return _run(c, compose("fstring", prefix, f"int({c.val})"))

    def parameterized(c: Ctx) -> Sink:
        return _bound(c, f'"{prefix}?"', c.val)

    return Variant(
        "numeric-fstring",
        vulnerable,
        {
            "int-cast": Mitigation(cast, ("call:int",)),
            "parameterized": Mitigation(parameterized, ("param-binding",)),
        },
        constant='"7"',
    )


def _order() -> Variant:
    def vulnerable(c: Ctx) -> Sink:
        return _run(c, compose("fstring", f"{SELECT} ORDER BY ", c.val))

    def allowlist(c: Ctx) -> Sink:
        c.const("SORT_COLUMNS", '{"name": "name", "id": "id"}')
        c.add(f'column = SORT_COLUMNS.get({c.val}, "name")')
        return _run(c, compose("fstring", f"{SELECT} ORDER BY ", "column"))

    return Variant(
        "order-fstring",
        vulnerable,
        {"column-allowlist": Mitigation(allowlist, ("table-lookup",))},
        constant='"name"',
    )


CATEGORY = Category(
    cwe="CWE-89",
    name="sql-injection",
    frameworks=("flask", "django", "fastapi", "none"),
    subject="a database query",
    variants=(
        _where_variant("fstring"),
        _where_variant("concat"),
        _where_variant("percent"),
        _where_variant("format"),
        _connection_execute(),
        _like(),
        _numeric(),
        _order(),
    ),
    constant='"alice"',
)
