"""CWE-95: dynamic evaluation of input."""

from __future__ import annotations

from corpus.generators.builder import compose
from corpus.generators.templates.base import Category, Ctx, Mitigation, Sink, Variant


def _eval(expr: str):
    def emit(c: Ctx) -> Sink:
        c.add(f"{c.names.result} = eval({expr(c.val)})", tag="sink")
        return Sink("eval", (0,))

    return emit


def _literal_eval(c: Ctx) -> Sink:
    c.imp("ast")
    c.add(f"{c.names.result} = ast.literal_eval({c.val})", tag="sink")
    return Sink("literal_eval", ())


def _int_cast(c: Ctx) -> Sink:
    c.add(f"{c.names.result} = int({c.val})", tag="sink")
    return Sink("int", ())


def _exec(c: Ctx) -> Sink:
    c.add(f"exec({c.val})", tag="sink")
    c.add(f'{c.names.result} = "done"')
    return Sink("exec", (0,))


def _action_table(c: Ctx) -> Sink:
    c.const("ACTIONS", '{"first": lambda: 1, "second": lambda: 2}')
    c.add(f"action = ACTIONS.get({c.val})")
    with c.block("if action is None:"):
        c.exit("unknown action")
    c.add(f"{c.names.result} = action()", tag="sink")
    return Sink("action", ())


CATEGORY = Category(
    cwe="CWE-95",
    name="eval-injection",
    frameworks=("flask", "django", "fastapi", "none"),
    subject="a dynamic code evaluation",
    variants=(
        Variant(
            "eval-direct",
            _eval(lambda v: v),
            {
                "literal-eval": Mitigation(_literal_eval, ("call:ast.literal_eval",)),
                "int-cast": Mitigation(_int_cast, ("call:int",)),
            },
            constant='"1 + 1"',
        ),
        Variant(
            "eval-concat",
            _eval(lambda v: compose("concat", "1 + ", v)),
            {
                "int-cast": Mitigation(
                    _eval(lambda v: compose("concat", "1 + ", f"str(int({v}))")), ("call:int",)
                )
            },
            constant='"2"',
        ),
        Variant(
            "eval-fstring",
            _eval(lambda v: compose("fstring", "", v, " * 2")),
            {
                "int-cast": Mitigation(
                    _eval(lambda v: compose("fstring", "", f"int({v})", " * 2")), ("call:int",)
                )
            },
            constant='"3"',
        ),
        Variant(
            "exec-direct",
            _exec,
            {"table-lookup": Mitigation(_action_table, ("table-lookup",))},
            constant='"first"',
        ),
    ),
    constant='"1 + 1"',
)
