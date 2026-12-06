"""CWE-22: file paths built from input."""

from __future__ import annotations

from corpus.generators.templates.base import Category, Ctx, Mitigation, Sink, Variant

BASE = 'BASE_DIR = "/srv/files"'
REGEX = 'r"[A-Za-z0-9_-]+"'


def join_expr(join: str, value: str, extension: str = "") -> str:
    """How a variant spells the path it opens, given the input expression."""
    if join == "join":
        suffix = f' + "{extension}"' if extension else ""
        return f"os.path.join(BASE_DIR, {value}{suffix})"
    if join == "concat":
        suffix = f' + "{extension}"' if extension else ""
        return f'BASE_DIR + "/" + {value}{suffix}'
    return f'f"{{BASE_DIR}}/{{{value}}}{extension}"'


def _open_vulnerable(join: str):
    def emit(c: Ctx) -> Sink:
        c.imp("os")
        c.const("BASE_DIR", '"/srv/files"')
        with c.block(f"with open({join_expr(join, c.val)}) as handle:", tag="sink"):
            c.add(f"{c.names.result} = handle.read()")
        return Sink("open", (0,))

    return emit


def _open_contained(join: str):
    def emit(c: Ctx) -> Sink:
        c.imp("os")
        c.const("BASE_DIR", '"/srv/files"')
        c.add(f"full_path = os.path.realpath({join_expr(join, c.val)})")
        c.add("base_path = os.path.realpath(BASE_DIR)")
        with c.block("if os.path.commonpath([base_path, full_path]) != base_path:"):
            c.exit("not found")
        with c.block("with open(full_path) as handle:", tag="sink"):
            c.add(f"{c.names.result} = handle.read()")
        return Sink("open", (0,))

    return emit


def _open_allowlist(join: str):
    def emit(c: Ctx) -> Sink:
        c.imp("os")
        c.imp("re")
        c.const("BASE_DIR", '"/srv/files"')
        with c.block(f"if re.fullmatch({REGEX}, {c.val}) is None:"):
            c.exit("not found")
        with c.block(f"with open({join_expr(join, c.val, '.txt')}) as handle:", tag="sink"):
            c.add(f"{c.names.result} = handle.read()")
        return Sink("open", (0,))

    return emit


def _pathlib_vulnerable(c: Ctx) -> Sink:
    c.imp_from("pathlib", "Path")
    c.const("BASE_DIR", '"/srv/files"')
    c.add(f"{c.names.result} = (Path(BASE_DIR) / {c.val}).read_text()", tag="sink")
    return Sink("read_text", ("receiver",))


def _pathlib_contained(c: Ctx) -> Sink:
    c.imp_from("pathlib", "Path")
    c.const("BASE_DIR", '"/srv/files"')
    c.add(f"target_path = (Path(BASE_DIR) / {c.val}).resolve()")
    with c.block("if not target_path.is_relative_to(Path(BASE_DIR).resolve()):"):
        c.exit("not found")
    c.add(f"{c.names.result} = target_path.read_text()", tag="sink")
    return Sink("read_text", ("receiver",))


def _variant(join: str) -> Variant:
    return Variant(
        f"open-{join}",
        _open_vulnerable(join),
        {
            "contained-path": Mitigation(_open_contained(join), ("guard:os.path.commonpath",)),
            "name-allowlist": Mitigation(_open_allowlist(join), ("guard:re.fullmatch",)),
        },
        constant='"report.txt"',
    )


CATEGORY = Category(
    cwe="CWE-22",
    name="path-traversal",
    frameworks=("flask", "django", "fastapi", "none"),
    subject="a file open",
    variants=(
        _variant("join"),
        _variant("concat"),
        _variant("fstring"),
        Variant(
            "pathlib-read",
            _pathlib_vulnerable,
            {"contained-path": Mitigation(_pathlib_contained, ("guard:is_relative_to",))},
            constant='"report.txt"',
        ),
    ),
    constant='"report.txt"',
)
