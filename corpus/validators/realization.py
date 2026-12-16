"""Check that a case realizes its label by structure, without running anything.

This is a name-level dependence analysis written for the generator's own shapes, not a general
static analyzer, and it never looks at the output of a tool. It checks that:

* the sink location holds the sink the case declares, and the source location the declared source;
* the value of the source reaches the dangerous arguments of the sink (``vulnerable``), or does not
  once the mitigation the case declares is taken into account (``safe``);
* the constructs a mitigation relies on are present;
* an ``unknown`` case takes its value from something the case does not define.

It is deliberately conservative and incomplete. Passing it does not prove the security property.
"""

from __future__ import annotations

import ast
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from corpus.generators.native import PROFILES
from corpus.validators import Issue

NEUTRAL = frozenset(
    {"int", "len", "bool", "float", "html.escape", "shlex.quote", "urllib.parse.quote"}
)
DEFAULT_PARAMS_EXCLUDED = frozenset({"request", "self"})


def dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def callee_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    if isinstance(call.func, ast.Name):
        return call.func.id
    return None


@dataclass
class _Function:
    path: str
    node: ast.FunctionDef | ast.AsyncFunctionDef

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.path, self.node.name, self.node.lineno)


@dataclass
class _Model:
    trees: dict[str, ast.Module]
    functions: list[_Function] = field(default_factory=list)
    tables: dict[str, set[str]] = field(default_factory=dict)
    module_functions: dict[tuple[str, str], _Function] = field(default_factory=dict)
    imports: dict[tuple[str, str], tuple[str, str]] = field(default_factory=dict)
    owner: dict[int, _Function] = field(default_factory=dict)
    unresolved: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        stems = {path.rsplit("/", 1)[-1].removesuffix(".py"): path for path in self.trees}
        for path, tree in self.trees.items():
            self.tables[path] = set()
            for statement in tree.body:
                if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef):
                    function = _Function(path, statement)
                    self.module_functions[(path, statement.name)] = function
                elif isinstance(statement, ast.Assign) and isinstance(
                    statement.value, ast.Dict | ast.List | ast.Set | ast.Tuple
                ):
                    for target in statement.targets:
                        if isinstance(target, ast.Name):
                            self.tables[path].add(target.id)
                elif isinstance(statement, ast.ImportFrom) and statement.module:
                    top = statement.module.split(".")[0]
                    for alias in statement.names:
                        local = alias.asname or alias.name
                        if statement.module in stems:
                            self.imports[(path, local)] = (stems[statement.module], alias.name)
                        elif top not in sys.stdlib_module_names and top not in KNOWN_LIBRARIES:
                            self.unresolved.add(local)
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    function = _Function(path, node)
                    self.functions.append(function)
                    for inner in ast.walk(node):
                        self.owner[id(inner)] = function

    def resolve(self, path: str, name: str) -> _Function | None:
        if (path, name) in self.module_functions:
            return self.module_functions[(path, name)]
        target = self.imports.get((path, name))
        if target:
            return self.module_functions.get(target)
        return None


#: Third-party packages the generator's frameworks come from. They are not defined by the case but
#: they are not an unknown origin either.
KNOWN_LIBRARIES = frozenset({"flask", "django", "fastapi", "yaml"})


class _Taint:
    def __init__(self, model: _Model, seeds: dict[tuple[str, str, int], set[str]]) -> None:
        self.model = model
        self.seeds = seeds
        self.params: dict[tuple[str, str, int], set[str]] = defaultdict(set)
        self.returns: dict[tuple[str, str, int], bool] = defaultdict(bool)
        self.names: dict[tuple[str, str, int], set[str]] = {}

    def run(self) -> None:
        for _ in range(20):
            before = (
                {k: set(v) for k, v in self.params.items()},
                dict(self.returns),
            )
            for function in self.model.functions:
                self.names[function.key] = self._analyze(function)
            after = ({k: set(v) for k, v in self.params.items()}, dict(self.returns))
            if before == after:
                return

    def _analyze(self, function: _Function) -> set[str]:
        names = set(self.seeds.get(function.key, set())) | set(self.params[function.key])
        for _ in range(10):
            size = len(names)
            for node in ast.walk(function.node):
                if isinstance(node, ast.Assign):
                    if self.expr(node.value, function, names):
                        for target in node.targets:
                            names |= _targets(target)
                elif isinstance(node, ast.AugAssign | ast.AnnAssign):
                    if node.value is not None and self.expr(node.value, function, names):
                        names |= _targets(node.target)
                elif isinstance(node, ast.For):
                    if self.expr(node.iter, function, names):
                        names |= _targets(node.target)
                elif isinstance(node, ast.With):
                    for item in node.items:
                        if item.optional_vars is not None and self.expr(
                            item.context_expr, function, names
                        ):
                            names |= _targets(item.optional_vars)
                elif (
                    isinstance(node, ast.Return)
                    and node.value is not None
                    and self.expr(node.value, function, names)
                ):
                    self.returns[function.key] = True
            if len(names) == size:
                break
        return names

    def expr(self, node: ast.AST | None, function: _Function, names: set[str]) -> bool:
        """Whether the value of ``node`` depends on a tainted name."""
        if node is None or isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Name):
            return node.id in names
        if isinstance(node, ast.Attribute):
            return self.expr(node.value, function, names)
        if isinstance(node, ast.Compare):
            return False
        if isinstance(node, ast.Subscript):
            if (
                isinstance(node.value, ast.Name)
                and node.value.id in self.model.tables[function.path]
            ):
                return False
            return self.expr(node.value, function, names) or self.expr(node.slice, function, names)
        if isinstance(node, ast.Call):
            return self._call(node, function, names)
        return any(self.expr(child, function, names) for child in ast.iter_child_nodes(node))

    def _call(self, call: ast.Call, function: _Function, names: set[str]) -> bool:
        name = dotted(call.func)
        args = [a for a in call.args] + [k.value for k in call.keywords]
        if name in NEUTRAL:
            return False
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "get"
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in self.model.tables[function.path]
        ):
            return False
        target = (
            self.model.resolve(function.path, call.func.id)
            if isinstance(call.func, ast.Name)
            else None
        )
        if target is not None:
            params = [a.arg for a in target.node.args.args]
            for position, arg in enumerate(call.args):
                if position < len(params) and self.expr(arg, function, names):
                    self.params[target.key].add(params[position])
            return self.returns[target.key]
        receiver = call.func.value if isinstance(call.func, ast.Attribute) else None
        return any(self.expr(a, function, names) for a in args) or (
            receiver is not None and self.expr(receiver, function, names)
        )


def _targets(node: ast.AST) -> set[str]:
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, ast.Tuple | ast.List):
        return {n for element in node.elts for n in _targets(element)}
    if isinstance(node, ast.Attribute | ast.Subscript):
        return _targets(node.value)
    if isinstance(node, ast.Starred):
        return _targets(node.value)
    return set()


def _issue(message: str) -> list[Issue]:
    return [Issue("structure", message)]


def _location(case: dict[str, Any], location_id: str) -> dict[str, Any] | None:
    return next((loc for loc in case["locations"] if loc["id"] == location_id), None)


def _dotted_names(node: ast.AST) -> set[str]:
    return {d for n in ast.walk(node) if (d := dotted(n))}


def _guard_present(model: _Model, sink: ast.AST, path: str, token: str) -> bool:
    function = model.owner.get(id(sink))
    if function is None:
        return False
    wanted = token.split(":", 1)[1].split(".")[-1]
    for node in ast.walk(function.node):
        if isinstance(node, ast.If) and node.lineno < sink.lineno and function.path == path:
            calls = [n for n in ast.walk(node.test) if isinstance(n, ast.Call)]
            names = {callee_name(c) for c in calls}
            exits = node.body and isinstance(node.body[-1], ast.Return)
            if wanted in names and exits:
                return True
    return False


def find_sink_nodes(tree: ast.Module, callee: str, loc: dict[str, Any]) -> list[ast.AST]:
    lines = range(loc["start_line"], loc["end_line"] + 1)
    found = []
    for node in ast.walk(tree):
        if getattr(node, "lineno", None) not in lines:
            continue
        is_return = callee == "return" and isinstance(node, ast.Return)
        is_call = isinstance(node, ast.Call) and callee_name(node) == callee
        if is_return or is_call:
            found.append(node)
    return found


def find_source_node(
    tree: ast.Module, features: dict[str, Any], loc: dict[str, Any]
) -> ast.AST | None:
    """The function definition or assignment that is the source of a case."""
    for node in ast.walk(tree):
        if getattr(node, "lineno", None) != loc["start_line"]:
            continue
        if features["source_kind"] == "param" and isinstance(
            node, ast.FunctionDef | ast.AsyncFunctionDef
        ):
            return node
        if features["source_kind"] == "call" and isinstance(node, ast.Assign):
            return node
    return None


def _sink_expressions(sink: ast.AST, args: list[int | str]) -> list[ast.AST]:
    if isinstance(sink, ast.Return):
        return [sink.value] if sink.value is not None else []
    if not isinstance(sink, ast.Call):
        return []
    expressions: list[ast.AST] = []
    for arg in args:
        if arg == "receiver":
            if isinstance(sink.func, ast.Attribute):
                expressions.append(sink.func.value)
        elif isinstance(arg, int):
            if arg < len(sink.args):
                expressions.append(sink.args[arg])
        else:
            expressions += [k.value for k in sink.keywords if k.arg == arg]
    return expressions


def _module_constant(tree: ast.Module | None, name: str) -> ast.expr | None:
    """The value assigned once to ``name`` at module level, if that is the only binding."""
    if tree is None:
        return None
    values = [
        node.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == name
    ]
    return values[0] if len(values) == 1 else None


def _evidence_present(
    item: str, model: _Model, trees: dict[str, ast.Module], sink: ast.AST, sink_path: str
) -> bool:
    nodes = [n for tree in trees.values() for n in ast.walk(tree)]
    if item.startswith("call:"):
        wanted = item[5:]
        return any(isinstance(n, ast.Call) and dotted(n.func) == wanted for n in nodes)
    if item == "table-lookup":
        tables = {t for names in model.tables.values() for t in names}
        for n in nodes:
            if (
                isinstance(n, ast.Subscript)
                and isinstance(n.value, ast.Name)
                and n.value.id in tables
            ):
                return True
            if (
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and n.func.attr == "get"
                and isinstance(n.func.value, ast.Name)
                and n.func.value.id in tables
            ):
                return True
        return False
    if item == "param-binding":
        if not isinstance(sink, ast.Call) or len(sink.args) < 2:
            return False
        first = sink.args[0]
        if isinstance(first, ast.Name):
            first = _module_constant(trees.get(sink_path), first.id)
        return (
            isinstance(first, ast.Constant) and isinstance(first.value, str) and "?" in first.value
        )
    if item == "argv-list":
        if not isinstance(sink, ast.Call) or not sink.args:
            return False
        shell = any(
            k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
            for k in sink.keywords
        )
        return isinstance(sink.args[0], ast.List | ast.Tuple) and not shell
    if item.startswith("guard:"):
        return _guard_present(model, sink, sink_path, item)
    return False


def structure_issues(case: dict[str, Any]) -> list[Issue]:
    """Problems with how the case realizes its expected label. Empty when it does."""
    if case.get("features", {}).get("hash_scheme"):
        from corpus.validators.scenario import scenario_issues

        return scenario_issues(case)
    if profile := PROFILES.get(case.get("language")):
        from corpus.validators.native import matches

        return [] if matches(profile, case) else _issue("case differs from the declared template")
    features = case.get("features", {})
    needed = ("sink_callee", "sink_args", "source_kind", "source_api", "evidence")
    if any(key not in features for key in needed):
        return _issue("features lack the sink or source description")
    trees: dict[str, ast.Module] = {}
    for file in case["files"]:
        try:
            trees[file["path"]] = ast.parse(file["content"])
        except (SyntaxError, ValueError):
            return []  # reported by the syntax validator
    model = _Model(trees)

    sink_loc = _location(case, "sink")
    if sink_loc is None or sink_loc["file"] not in trees:
        return _issue("no sink location in the case")
    sinks = find_sink_nodes(trees[sink_loc["file"]], features["sink_callee"], sink_loc)
    if not sinks:
        return _issue(f"no {features['sink_callee']!r} at the sink location")
    sink = sinks[0]
    sink_function = model.owner.get(id(sink))

    seeds: dict[tuple[str, str, int], set[str]] = {}
    kind = features["source_kind"]
    if kind == "opaque":
        if _location(case, "source") is not None:
            return _issue("an undetermined case must not have a source location")
        if not model.unresolved:
            return _issue("an undetermined case needs a value of unresolved origin")
        for tree in trees.values():
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Assign)
                    and isinstance(node.value, ast.Call)
                    and dotted(node.value.func) in model.unresolved
                    and (function := model.owner.get(id(node))) is not None
                ):
                    seeds.setdefault(function.key, set()).update(
                        *[_targets(t) for t in node.targets]
                    )
        if not seeds:
            return _issue("the unresolved value is never assigned")
    else:
        source_loc = _location(case, "source")
        if source_loc is None or source_loc["file"] not in trees:
            return _issue("no source location in the case")
        tree = trees[source_loc["file"]]
        if kind == "param":
            defs = [
                f
                for f in model.functions
                if f.path == source_loc["file"] and f.node.lineno == source_loc["start_line"]
            ]
            if not defs:
                return _issue("the source location is not a function definition")
            names = {a.arg for a in defs[0].node.args.args} - DEFAULT_PARAMS_EXCLUDED
            seeds[defs[0].key] = names
        else:
            statements = [
                n
                for n in ast.walk(tree)
                if isinstance(n, ast.Assign) and n.lineno == source_loc["start_line"]
            ]
            if not statements:
                return _issue("the source location is not an assignment")
            statement = statements[0]
            if features["source_api"] not in _dotted_names(statement):
                return _issue(f"{features['source_api']!r} is not read at the source location")
            function = model.owner.get(id(statement))
            if function is None:
                return _issue("the source is not inside a function")
            seeds[function.key] = set().union(*[_targets(t) for t in statement.targets])

    taint = _Taint(model, seeds)
    taint.run()
    reaches = False
    if sink_function is not None:
        names = taint.names.get(sink_function.key, set())
        expressions = _sink_expressions(sink, list(features["sink_args"]))
        reaches = any(taint.expr(e, sink_function, names) for e in expressions)
        guards = [t for t in features["evidence"] if t.startswith("guard:")]
        if guards and all(_guard_present(model, sink, sink_loc["file"], token) for token in guards):
            reaches = False

    status = case["expected"]["status"]
    mitigation = features.get("mitigation")
    issues: list[Issue] = []
    if status in ("vulnerable", "unknown"):
        if not features["sink_args"]:
            issues += _issue("the sink has no dangerous argument")
        elif not reaches:
            issues += _issue("the value of the source does not reach the sink")
        if features["evidence"]:
            issues += _issue("a case without a mitigation must not list mitigation evidence")
    else:
        if mitigation == "constant-source":
            if not features["sink_args"]:
                issues += _issue("the contrast case lost the shape of the sink")
            if features["evidence"]:
                issues += _issue("a constant-source case must not list mitigation evidence")
        elif not features["evidence"]:
            issues += _issue("a mitigated case needs evidence of its mitigation")
        if reaches:
            issues += _issue("the value of the source still reaches the dangerous arguments")
        for token in features["evidence"]:
            if not _evidence_present(token, model, trees, sink, sink_loc["file"]):
                issues += _issue(f"mitigation evidence {token!r} is missing")
    return issues
