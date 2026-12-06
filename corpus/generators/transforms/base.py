"""The transformation framework.

A rule rewrites the syntax tree of a case in a way that keeps its meaning and therefore its expected
label. A rule states when it applies, when it does not, and what it preserves. ``propose`` chooses
parameters from a random stream; ``apply`` is deterministic in its parameters, rechecks every
precondition, and is what replays a recorded transformation.
"""

from __future__ import annotations

import ast
import builtins
import copy
import keyword
from abc import ABC, abstractmethod
from collections.abc import Iterator
from typing import Any

from corpus.generators.assemble import Program
from corpus.generators.rng import DetRandom
from corpus.validators.realization import find_sink_nodes, find_source_node


class NotApplicable(Exception):
    """A precondition of a rule does not hold. The case is left unchanged."""


#: Calls without side effects that depend on nothing but their arguments and the request.
PURE_CALLS = frozenset(
    {
        "str",
        "int",
        "len",
        "bool",
        "float",
        "html.escape",
        "shlex.quote",
        "urllib.parse.quote",
        "os.path.join",
        "os.path.realpath",
        "request.args.get",
        "request.form.get",
        "request.headers.get",
        "request.cookies.get",
        "request.GET.get",
        "request.POST.get",
        "request.COOKIES.get",
    }
)
PURE_METHODS = frozenset({"strip", "get", "lower", "upper", "encode", "decode"})
RESERVED = frozenset(dir(builtins)) | frozenset(keyword.kwlist) | {"match", "case", "type", "_"}


def dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def is_pure(node: ast.AST) -> bool:
    """Whether evaluating ``node`` has no side effect, so it may move or be evaluated twice."""
    if isinstance(node, ast.Constant | ast.Name):
        return True
    if isinstance(node, ast.Attribute):
        return is_pure(node.value)
    if isinstance(node, ast.Subscript):
        return is_pure(node.value) and is_pure(node.slice)
    if isinstance(node, ast.BinOp):
        return is_pure(node.left) and is_pure(node.right)
    if isinstance(node, ast.JoinedStr | ast.Tuple | ast.List | ast.Dict | ast.Set):
        return all(
            is_pure(c) for c in ast.iter_child_nodes(node) if not isinstance(c, ast.expr_context)
        )
    if isinstance(node, ast.FormattedValue):
        return is_pure(node.value) and (node.format_spec is None or is_pure(node.format_spec))
    if isinstance(node, ast.Call):
        name = dotted(node.func)
        arguments = [*node.args, *(k.value for k in node.keywords)]
        if name in PURE_CALLS:
            return all(is_pure(a) for a in arguments)
        if isinstance(node.func, ast.Attribute) and node.func.attr in PURE_METHODS:
            return is_pure(node.func.value) and all(is_pure(a) for a in arguments)
    return False


def identifiers(trees: dict[str, ast.Module]) -> set[str]:
    """Every identifier a new name must avoid."""
    names: set[str] = set(RESERVED)
    for tree in trees.values():
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                names.add(node.name)
            elif isinstance(node, ast.arg):
                names.add(node.arg)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)
            elif isinstance(node, ast.keyword) and node.arg:
                names.add(node.arg)
            elif isinstance(node, ast.alias):
                names.add((node.asname or node.name).split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.update(node.module.split("."))
            elif isinstance(node, ast.ExceptHandler) and node.name:
                names.add(node.name)
    return names


def fresh_name(taken: set[str], preferred: str) -> str:
    """``preferred``, or the first ``preferred_2``, ``preferred_3`` ... not in ``taken``."""
    candidate, number = preferred, 1
    while candidate in taken:
        number += 1
        candidate = f"{preferred}_{number}"
    return candidate


def statement_lists(tree: ast.AST) -> Iterator[list[ast.stmt]]:
    """Every list of statements in a tree: bodies, else branches, handlers, finally blocks."""
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            value = getattr(node, field, None)
            if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                yield value


def enclosing_function(tree: ast.Module) -> dict[int, ast.FunctionDef | ast.AsyncFunctionDef]:
    """Map the id of every node to its innermost function definition."""
    owner: dict[int, ast.FunctionDef | ast.AsyncFunctionDef] = {}

    def visit(node: ast.AST, current: Any) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            current = node
        if current is not None:
            owner[id(node)] = current
        for child in ast.iter_child_nodes(node):
            visit(child, current)

    visit(tree, None)
    return owner


class Session:
    """A program open for editing. Tagged nodes keep their location through the edit."""

    def __init__(self, program: Program) -> None:
        self.program = program
        self.trees: dict[str, ast.Module] = {}
        for path, text in program.files.items():
            try:
                self.trees[path] = ast.parse(text)
            except (SyntaxError, ValueError) as error:
                raise NotApplicable(f"{path} does not parse: {error}") from error
        self.entrypoints = copy.deepcopy(program.entrypoints)
        self.tagged: dict[str, tuple[str, ast.AST]] = {}
        features = program.features
        for loc in program.locations:
            tree = self.trees[loc["file"]]
            if loc["id"] == "sink":
                nodes = find_sink_nodes(tree, features["sink_callee"], loc)
                node = nodes[0] if nodes else None
            else:
                node = find_source_node(tree, features, loc)
            if node is None:
                raise NotApplicable(f"cannot find the {loc['id']} location in {loc['file']}")
            self.tagged[loc["id"]] = (loc["file"], node)

    def protected(self) -> set[int]:
        """Ids of every node inside a tagged node: edits must not delete or move these."""
        ids: set[int] = set()
        for _, node in self.tagged.values():
            ids.update(id(n) for n in ast.walk(node))
        return ids

    def contains_tagged(self, node: ast.AST) -> bool:
        inside = {id(n) for n in ast.walk(node)}
        return any(id(tagged) in inside for _, tagged in self.tagged.values())

    def commit(self, text_edit: Any = None) -> Program:
        """Write the trees back and recompute the locations from the rewritten text.

        Unparsing and parsing again must give the same tree; otherwise the edit is refused.
        """
        files: dict[str, str] = {}
        position: dict[int, tuple[int, int]] = {}
        for path, tree in self.trees.items():
            text = ast.unparse(tree) + "\n"
            reparsed = ast.parse(text)
            if ast.dump(tree) != ast.dump(reparsed):
                raise NotApplicable(f"{path} does not survive unparsing")
            for old, new in zip(ast.walk(tree), ast.walk(reparsed), strict=True):
                position[id(old)] = (
                    (new.lineno, new.end_lineno) if hasattr(new, "lineno") else (0, 0)
                )
            files[path] = text
        locations = []
        for loc in self.program.locations:
            path, node = self.tagged[loc["id"]]
            first, last = position[id(node)]
            locations.append({**loc, "file": path, "start_line": first, "end_line": last})
        program = Program(
            files=files,
            locations=locations,
            entrypoints=self.entrypoints,
            features=copy.deepcopy(self.program.features),
        )
        return text_edit(program) if text_edit else program


class Rule(ABC):
    """One metamorphic rule."""

    name: str
    version: int = 1
    #: ``True`` when the rule changes the shape of the code. Names and layout do not count.
    structural: bool = True
    summary: str
    applies_when: str
    does_not_apply_when: str
    preserves: str

    @abstractmethod
    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        """Parameters for a transformation of ``program``, or ``None`` if the rule cannot apply."""

    @abstractmethod
    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        """Transform ``program``. Raises ``NotApplicable`` when a precondition does not hold."""
