"""CWE-78: operating system commands built from input."""

from __future__ import annotations

from corpus.generators.builder import compose
from corpus.generators.templates.base import Category, Ctx, Mitigation, Sink, Variant

PREFIX = "wc -l -- "


def _argv_list(c: Ctx) -> Sink:
    c.imp("subprocess")
    c.add(
        f'{c.names.result} = subprocess.run(["wc", "-l", "--", {c.val}], check=False).returncode',
        tag="sink",
    )
    return Sink("run", ())


def _quoted(expr_style: str, callee: str, shell: bool):
    def emit(c: Ctx) -> Sink:
        c.imp("shlex")
        c.imp("os" if callee == "system" else "subprocess")
        command = compose(expr_style, PREFIX, f"shlex.quote({c.val})")
        c.add(f"{c.names.result} = {_call(callee, command, shell)}", tag="sink")
        return Sink(callee, (0,))

    return emit


def _call(callee: str, command: str, shell: bool) -> str:
    if callee == "system":
        return f"os.system({command})"
    if callee == "popen":
        return f"os.popen({command}).read()"
    if callee == "check_output":
        return f"subprocess.check_output({command}{', shell=True' if shell else ''})"
    return f"subprocess.run({command}, shell=True, check=False).returncode"


def _vulnerable(style: str, callee: str, shell: bool):
    def emit(c: Ctx) -> Sink:
        c.imp("os" if callee in ("system", "popen") else "subprocess")
        c.add(
            f"{c.names.result} = {_call(callee, compose(style, PREFIX, c.val), shell)}",
            tag="sink",
        )
        return Sink(callee, (0,))

    return emit


def _checked_argv(c: Ctx) -> Sink:
    c.imp("subprocess")
    c.add(f'{c.names.result} = subprocess.check_output(["wc", "-l", "--", {c.val}])', tag="sink")
    return Sink("check_output", ())


def _table(commands: str, run: str, callee: str, args: tuple[int, ...]):
    def emit(c: Ctx) -> Sink:
        c.imp("subprocess" if callee == "check_output" else "os")
        c.const("COMMANDS", commands)
        c.add(f"command = COMMANDS.get({c.val})")
        with c.block("if command is None:"):
            c.exit("unknown command")
        c.add(f"{c.names.result} = {run}", tag="sink")
        return Sink(callee, args)

    return emit


def _direct(c: Ctx) -> Sink:
    c.imp("os")
    c.add(f"{c.names.result} = os.system({c.val})", tag="sink")
    return Sink("system", (0,))


LIST_COMMANDS = '{"lines": ["wc", "-l", "/etc/hostname"], "words": ["wc", "-w", "/etc/hostname"]}'
STRING_COMMANDS = '{"uptime": "uptime", "calendar": "date"}'

CATEGORY = Category(
    cwe="CWE-78",
    name="command-injection",
    frameworks=("flask", "django", "fastapi", "none"),
    subject="an operating system command",
    variants=(
        Variant(
            "system-concat",
            _vulnerable("concat", "system", False),
            {
                "shlex-quote": Mitigation(
                    _quoted("concat", "system", False), ("call:shlex.quote",)
                ),
                "argv-list": Mitigation(_argv_list, ("argv-list",)),
            },
            constant='"report.txt"',
        ),
        Variant(
            "run-fstring",
            _vulnerable("fstring", "run", True),
            {
                "argv-list": Mitigation(_argv_list, ("argv-list",)),
                "shlex-quote": Mitigation(_quoted("fstring", "run", True), ("call:shlex.quote",)),
            },
            constant='"report.txt"',
        ),
        Variant(
            "popen-format",
            _vulnerable("format", "popen", False),
            {"argv-list": Mitigation(_checked_argv, ("argv-list",))},
            constant='"report.txt"',
        ),
        Variant(
            "check-output-percent",
            _vulnerable("percent", "check_output", True),
            {
                "shlex-quote": Mitigation(
                    _quoted("percent", "check_output", True), ("call:shlex.quote",)
                ),
                "table-lookup": Mitigation(
                    _table(
                        LIST_COMMANDS,
                        "subprocess.check_output(command)",
                        "check_output",
                        (),
                    ),
                    ("table-lookup",),
                ),
            },
            constant='"report.txt"',
        ),
        Variant(
            "system-direct",
            _direct,
            {
                "table-lookup": Mitigation(
                    _table(STRING_COMMANDS, "os.system(command)", "system", (0,)),
                    ("table-lookup",),
                )
            },
            constant='"uptime"',
        ),
    ),
    constant='"report.txt"',
)
