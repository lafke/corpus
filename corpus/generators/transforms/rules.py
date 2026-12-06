"""The metamorphic rules.

Each rule documents when it applies, when it does not, and what it preserves. None of them runs
the code: they rewrite the syntax tree and the rewritten tree is checked again.
"""

from __future__ import annotations

import ast
from typing import Any, ClassVar

from corpus.generators.assemble import Program
from corpus.generators.rng import DetRandom
from corpus.generators.transforms.base import (
    NotApplicable,
    Rule,
    Session,
    dotted,
    enclosing_function,
    fresh_name,
    identifiers,
    is_pure,
    statement_lists,
)

LOCAL_NAMES = [
    "working_copy",
    "held_value",
    "entry_text",
    "current_text",
    "kept_value",
    "input_copy",
    "active_value",
    "stored_text",
]
FUNCTION_NAMES = [
    "handle_entry",
    "process_value",
    "run_lookup",
    "take_action",
    "serve_request",
    "work_through",
    "complete_step",
    "carry_through",
]
UNUSED_NAMES = ["retries", "limit_total", "spare_label", "default_size", "page_hint", "unit_scale"]
TEMP_NAMES = ["interim", "staged_arg", "built_value", "argument_text", "prepared_arg"]
COMMENTS = [
    "# look up the record",
    "# keep the original value",
    "# prepare the input",
    "# continue below",
    "# handled in the next step",
    "# the result is returned at the end",
    "# read the request",
    "# build the response",
]
LABELS = ["total", "pages", "items", "label", "scale"]
NOT_NAMES = frozenset({"eval", "exec", "locals", "globals", "vars", "compile", "dir"})
FUNCTION_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _functions(tree: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [n for n in ast.walk(tree) if isinstance(n, FUNCTION_TYPES)]


def _replace(tree: ast.AST, old: ast.AST, new: ast.AST) -> None:
    class Swap(ast.NodeTransformer):
        def generic_visit(self, node: ast.AST) -> ast.AST:
            for field, value in ast.iter_fields(node):
                if isinstance(value, list):
                    value[:] = [new if item is old else item for item in value]
                elif value is old:
                    setattr(node, field, new)
            return super().generic_visit(node)

    Swap().visit(tree)


def _params(function: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    args = function.args
    names = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]}
    names |= {a.arg for a in (args.vararg, args.kwarg) if a is not None}
    return names


# ----------------------------------------------------------------------------- identifiers


class RenameLocals(Rule):
    name = "rename-locals"
    structural = False
    summary = "Rename local variables of a function."
    applies_when = (
        "The variable is assigned in a function that has no nested scope, no global or nonlocal "
        "declaration and no call to eval, exec, locals, globals, vars, compile or dir; the new "
        "name is unused anywhere in the case."
    )
    does_not_apply_when = (
        "The variable is a parameter (frameworks bind parameters by name), or part of the recorded "
        "source or sink description, such as the parser of a command line source."
    )
    preserves = "Behavior and data flow: every use of the variable is renamed together."

    def _eligible(
        self, function: ast.FunctionDef | ast.AsyncFunctionDef, keep: frozenset[str] = frozenset()
    ) -> list[str]:
        body = ast.Module(body=function.body, type_ignores=[])
        for node in ast.walk(body):
            if isinstance(
                node, (*FUNCTION_TYPES, ast.Lambda, ast.ClassDef, ast.Global, ast.Nonlocal)
            ):
                return []
            if isinstance(node, ast.Call) and dotted(node.func) in NOT_NAMES:
                return []
        stored = {
            n.id for n in ast.walk(body) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
        }
        return sorted(stored - _params(function) - keep)

    @staticmethod
    def _kept(program: Program) -> frozenset[str]:
        features = program.features
        described = f"{features.get('source_api', '')}.{features.get('sink_callee', '')}"
        return frozenset(part for part in described.split(".") if part)

    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        session = Session(program)
        taken = identifiers(session.trees)
        chosen = []
        for path, tree in sorted(session.trees.items()):
            for function in _functions(tree):
                names = self._eligible(function, self._kept(program))
                picked = [n for n in names if rng.randrange(2) == 0] or names[:1]
                for old in picked:
                    new = fresh_name(taken, rng.choice(LOCAL_NAMES))
                    taken.add(new)
                    chosen.append({"file": path, "function": function.name, "from": old, "to": new})
        return {"renames": chosen} if chosen else None

    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        session = Session(program)
        taken = identifiers(session.trees)
        for entry in params["renames"]:
            tree = session.trees.get(entry["file"])
            functions = [f for f in _functions(tree) if f.name == entry["function"]] if tree else []
            if len(functions) != 1:
                raise NotApplicable(f"function {entry['function']} not found exactly once")
            function = functions[0]
            if entry["from"] not in self._eligible(function, self._kept(program)):
                raise NotApplicable(f"{entry['from']} is not a renamable local of {function.name}")
            new = entry["to"]
            if not new.isidentifier() or new in taken:
                raise NotApplicable(f"{new} is not a fresh identifier")
            taken.add(new)
            for node in ast.walk(function):
                if isinstance(node, ast.Name) and node.id == entry["from"]:
                    node.id = new
        return session.commit()


class RenameFunctions(Rule):
    name = "rename-functions"
    structural = False
    summary = "Rename module-level functions, including entry points, and their references."
    applies_when = (
        "The function is defined at module level, is referenced only by name or by a from-import, "
        "its name appears in no string and in no attribute access, and the new name is unused."
    )
    does_not_apply_when = (
        "The name starts with an underscore, or another file defines the same name."
    )
    preserves = "Behavior: all references and the entrypoint record are renamed together."

    def _references_ok(self, session: Session, path: str, name: str) -> bool:
        stem = path.rsplit("/", 1)[-1].removesuffix(".py")
        for other_path, tree in session.trees.items():
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and node.value == name:
                    return False
                if isinstance(node, ast.Attribute) and node.attr == name:
                    return False
                if other_path != path:
                    if isinstance(node, ast.FunctionDef | ast.ClassDef) and node.name == name:
                        return False
                    if (
                        isinstance(node, ast.ImportFrom)
                        and node.module == stem
                        and any(a.name == name and a.asname for a in node.names)
                    ):
                        return False
        return True

    def _eligible(self, session: Session) -> list[tuple[str, str]]:
        found = []
        for path, tree in sorted(session.trees.items()):
            for node in tree.body:
                if (
                    isinstance(node, FUNCTION_TYPES)
                    and not node.name.startswith("_")
                    and self._references_ok(session, path, node.name)
                ):
                    found.append((path, node.name))
        return found

    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        session = Session(program)
        taken = identifiers(session.trees)
        chosen = []
        for path, old in self._eligible(session):
            if rng.randrange(3) == 0 and chosen:
                continue
            new = fresh_name(taken, rng.choice(FUNCTION_NAMES))
            taken.add(new)
            chosen.append({"file": path, "from": old, "to": new})
        return {"renames": chosen} if chosen else None

    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        session = Session(program)
        taken = identifiers(session.trees)
        eligible = set(self._eligible(session))
        for entry in params["renames"]:
            path, old, new = entry["file"], entry["from"], entry["to"]
            if (path, old) not in eligible:
                raise NotApplicable(f"{old} in {path} cannot be renamed safely")
            if not new.isidentifier() or new in taken:
                raise NotApplicable(f"{new} is not a fresh identifier")
            taken.add(new)
            stem = path.rsplit("/", 1)[-1].removesuffix(".py")
            for other_path, tree in session.trees.items():
                imports_it = any(
                    isinstance(n, ast.ImportFrom)
                    and n.module == stem
                    and any(a.name == old for a in n.names)
                    for n in ast.walk(tree)
                )
                if other_path != path and not imports_it:
                    continue
                for node in ast.walk(tree):
                    if isinstance(node, ast.Name) and node.id == old:
                        node.id = new
                    elif (
                        isinstance(node, FUNCTION_TYPES) and node.name == old and other_path == path
                    ):
                        node.name = new
                    elif isinstance(node, ast.ImportFrom) and node.module == stem:
                        for alias in node.names:
                            if alias.name == old:
                                alias.name = new
            for point in session.entrypoints:
                if point["file"] == path and point["function"] == old:
                    point["function"] = new
        return session.commit()


class ReformatLayout(Rule):
    name = "reformat-layout"
    structural = False
    summary = "Normalize the layout and add neutral comments before statements."
    applies_when = "The files parse. Comments are added only before whole statements."
    does_not_apply_when = "The statement is an elif branch (a comment there is not added)."
    preserves = "The syntax tree. Only comments and layout change; locations are shifted."

    def _statements(self, text: str) -> list[ast.stmt]:
        tree = ast.parse(text)
        lines = text.splitlines()
        found = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.stmt):
                continue
            if isinstance(node, ast.If) and lines[node.lineno - 1].lstrip().startswith("elif"):
                continue
            found.append(node)
        return sorted(found, key=lambda n: (self._first_line(n), n.col_offset))

    @staticmethod
    def _first_line(node: ast.stmt) -> int:
        decorators = getattr(node, "decorator_list", [])
        return min([node.lineno, *(d.lineno for d in decorators)])

    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        session = Session(program)
        normalized = session.commit()
        inserts = []
        for path, text in sorted(normalized.files.items()):
            count = len(self._statements(text))
            chosen = sorted(rng.sample(list(range(count)), min(count, 1 + rng.randrange(3))))
            inserts += [
                {"file": path, "statement": index, "comment": rng.randrange(len(COMMENTS))}
                for index in chosen
            ]
        return {"comments": inserts} if inserts else None

    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        normalized = Session(program).commit()
        files = dict(normalized.files)
        locations = [dict(loc) for loc in normalized.locations]
        for path in sorted({c["file"] for c in params["comments"]}):
            if path not in files:
                raise NotApplicable(f"{path} is not in the case")
            text = files[path]
            statements = self._statements(text)
            lines = text.splitlines()
            marks: list[tuple[int, str]] = []
            for entry in params["comments"]:
                if entry["file"] != path:
                    continue
                if not 0 <= entry["statement"] < len(statements):
                    raise NotApplicable("statement index outside the file")
                node = statements[entry["statement"]]
                first = self._first_line(node)
                indent = " " * node.col_offset
                marks.append((first, indent + COMMENTS[entry["comment"]]))
            marks.sort()
            for first, comment in reversed(marks):
                lines.insert(first - 1, comment)
            starts = [first for first, _ in marks]
            for loc in locations:
                if loc["file"] == path:
                    loc["start_line"] += sum(1 for s in starts if s <= loc["start_line"])
                    loc["end_line"] += sum(1 for s in starts if s <= loc["end_line"])
            rewritten = "\n".join(lines) + "\n"
            if ast.dump(ast.parse(rewritten)) != ast.dump(ast.parse(text)):
                raise NotApplicable("adding comments changed the syntax tree")
            files[path] = rewritten
        return Program(files, locations, normalized.entrypoints, normalized.features)


# ------------------------------------------------------------------------------ structure


class AddIndependentStatement(Rule):
    name = "add-independent-statement"
    summary = "Add a statement that uses no existing name and affects nothing."
    applies_when = (
        "A function has a position that is always reached (no return, raise, break or continue "
        "before it in the same block) and the new name is unused anywhere in the case."
    )
    does_not_apply_when = (
        "The position would be before a docstring or after a terminating statement."
    )
    preserves = "Behavior and data flow: the new statement reads and writes only its own new name."

    KINDS = ("int", "text-upper", "length", "list", "mapping")

    def _statement(self, kind: str, name: str, label: str) -> ast.stmt:
        source = {
            "int": f"{name} = 3",
            "text-upper": f'{name} = "{label}".upper()',
            "length": f'{name} = len("{label}")',
            "list": f"{name} = [1, 2, 3]",
            "mapping": f'{name} = {{"{label}": 1}}',
        }[kind]
        return ast.parse(source).body[0]

    @staticmethod
    def _low(body: list[ast.stmt]) -> int:
        first = body[0]
        is_doc = (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        )
        return 1 if is_doc else 0

    @staticmethod
    def _high(body: list[ast.stmt]) -> int:
        for index, statement in enumerate(body):
            if isinstance(statement, ast.Return | ast.Raise | ast.Break | ast.Continue):
                return index
        return len(body)

    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        session = Session(program)
        options = [
            (path, f.name)
            for path, tree in sorted(session.trees.items())
            for f in _functions(tree)
            if self._low(f.body) <= self._high(f.body)
        ]
        if not options:
            return None
        path, function = rng.choice(options)
        node = next(f for f in _functions(session.trees[path]) if f.name == function)
        low, high = self._low(node.body), self._high(node.body)
        taken = identifiers(session.trees)
        return {
            "file": path,
            "function": function,
            "index": low + rng.randrange(high - low + 1),
            "kind": rng.choice(self.KINDS),
            "name": fresh_name(taken, rng.choice(UNUSED_NAMES)),
            "label": rng.choice(LABELS),
        }

    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        session = Session(program)
        tree = session.trees.get(params["file"])
        matches = [f for f in _functions(tree) if f.name == params["function"]] if tree else []
        if len(matches) != 1:
            raise NotApplicable("function not found exactly once")
        function = matches[0]
        if params["kind"] not in self.KINDS or params["label"] not in LABELS:
            raise NotApplicable("unknown statement kind")
        low, high = self._low(function.body), self._high(function.body)
        if not low <= params["index"] <= high:
            raise NotApplicable("the position is not always reached")
        name = params["name"]
        if not name.isidentifier() or name in identifiers(session.trees):
            raise NotApplicable(f"{name} is not a fresh identifier")
        function.body.insert(
            params["index"], self._statement(params["kind"], name, params["label"])
        )
        return session.commit()


class FstringRewrite(Rule):
    name = "fstring-rewrite"
    summary = "Rewrite an f-string as a concatenation or a str.format call."
    applies_when = (
        "The f-string has at least one replacement field, none has a conversion or format spec, "
        "and none contains another f-string."
    )
    does_not_apply_when = "The f-string is a constant, or a field has !r, !s, !a or a format spec."
    preserves = "The produced string: str() and format() agree for the strings and integers used."

    @staticmethod
    def _eligible(node: ast.JoinedStr) -> bool:
        has_field = False
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                has_field = True
                if part.conversion != -1 or part.format_spec is not None:
                    return False
                if any(isinstance(n, ast.JoinedStr) for n in ast.walk(part.value)):
                    return False
                if isinstance(part.value, ast.Constant):
                    return False
            elif not (isinstance(part, ast.Constant) and isinstance(part.value, str)):
                return False
        return has_field

    def _nodes(self, tree: ast.Module) -> list[ast.JoinedStr]:
        return [n for n in ast.walk(tree) if isinstance(n, ast.JoinedStr)]

    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        session = Session(program)
        options = [
            (path, index)
            for path, tree in sorted(session.trees.items())
            for index, node in enumerate(self._nodes(tree))
            if self._eligible(node)
        ]
        if not options:
            return None
        path, index = rng.choice(options)
        return {"file": path, "index": index, "to": rng.choice(["concat", "format"])}

    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        session = Session(program)
        tree = session.trees.get(params["file"])
        nodes = self._nodes(tree) if tree else []
        if not 0 <= params["index"] < len(nodes):
            raise NotApplicable("f-string index outside the file")
        node = nodes[params["index"]]
        if not self._eligible(node):
            raise NotApplicable("the f-string has a conversion, a format spec or no field")
        if params["to"] == "concat":
            replacement = self._concat(node)
        elif params["to"] == "format":
            replacement = self._format(node)
        else:
            raise NotApplicable("unknown rewrite")
        _replace(tree, node, replacement)
        return session.commit()

    @staticmethod
    def _concat(node: ast.JoinedStr) -> ast.expr:
        parts: list[ast.expr] = []
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                parts.append(ast.Call(ast.Name("str", ast.Load()), [part.value], []))
            else:
                parts.append(part)
        result = parts[0]
        for part in parts[1:]:
            result = ast.BinOp(result, ast.Add(), part)
        return result

    @staticmethod
    def _format(node: ast.JoinedStr) -> ast.expr:
        template, arguments = "", []
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                template += "{}"
                arguments.append(part.value)
            else:
                template += str(part.value).replace("{", "{{").replace("}", "}}")
        func = ast.Attribute(ast.Constant(template), "format", ast.Load())
        return ast.Call(func, arguments, [])


class ComparisonRewrite(Rule):
    name = "comparison-rewrite"
    summary = "Swap the operands of a comparison and mirror the operator."
    applies_when = (
        "A single comparison with <, >, <=, >=, == or != whose operands are names, constants, "
        "attribute reads or len() of one of them."
    )
    does_not_apply_when = (
        "An operand calls anything else, or the comparison is chained or uses is/in."
    )
    preserves = (
        "The truth value: the operands have no side effects, so the order of evaluation is moot."
    )

    MIRROR: ClassVar[dict[type, type]] = {
        ast.Lt: ast.Gt,
        ast.Gt: ast.Lt,
        ast.LtE: ast.GtE,
        ast.GtE: ast.LtE,
        ast.Eq: ast.Eq,
        ast.NotEq: ast.NotEq,
    }

    @classmethod
    def _simple(cls, node: ast.expr) -> bool:
        if isinstance(node, ast.Constant | ast.Name):
            return True
        if isinstance(node, ast.Attribute):
            return cls._simple(node.value)
        return (
            isinstance(node, ast.Call)
            and dotted(node.func) == "len"
            and len(node.args) == 1
            and not node.keywords
            and cls._simple(node.args[0])
        )

    def _eligible(self, node: ast.Compare) -> bool:
        return (
            len(node.ops) == 1
            and type(node.ops[0]) in self.MIRROR
            and self._simple(node.left)
            and self._simple(node.comparators[0])
        )

    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        session = Session(program)
        options = [
            (path, index)
            for path, tree in sorted(session.trees.items())
            for index, node in enumerate(n for n in ast.walk(tree) if isinstance(n, ast.Compare))
            if self._eligible(node)
        ]
        if not options:
            return None
        path, index = rng.choice(options)
        return {"file": path, "index": index}

    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        session = Session(program)
        tree = session.trees.get(params["file"])
        nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Compare)] if tree else []
        if not 0 <= params["index"] < len(nodes):
            raise NotApplicable("comparison index outside the file")
        node = nodes[params["index"]]
        if not self._eligible(node):
            raise NotApplicable("the comparison has an operand that is not simple")
        left, right = node.left, node.comparators[0]
        node.left, node.comparators = right, [left]
        node.ops = [self.MIRROR[type(node.ops[0])]()]
        return session.commit()


class InlineTemporary(Rule):
    name = "inline-temporary"
    summary = "Replace the single use of a temporary variable by the expression assigned to it."
    applies_when = (
        "A variable is assigned once by a statement whose value has no side effect, and used "
        "exactly once, in the statement that follows, which is a simple statement."
    )
    does_not_apply_when = (
        "The assignment is the source or contains the sink, the variable is a parameter or "
        "declared global, or the value calls a function that may have side effects."
    )
    preserves = "Behavior: the expression is pure and nothing runs between the two statements."

    def _candidates(self, session: Session) -> list[tuple[str, str, str, int, int]]:
        found = []
        for path, tree in sorted(session.trees.items()):
            owner = enclosing_function(tree)
            for body in statement_lists(tree):
                for index in range(len(body) - 1):
                    first, second = body[index], body[index + 1]
                    if not (
                        isinstance(first, ast.Assign)
                        and len(first.targets) == 1
                        and isinstance(first.targets[0], ast.Name)
                        and isinstance(second, ast.Assign | ast.Expr | ast.Return | ast.AugAssign)
                    ):
                        continue
                    function = owner.get(id(first))
                    name = first.targets[0].id
                    if (
                        function is None
                        or name in _params(function)
                        or not is_pure(first.value)
                        or session.contains_tagged(first)
                    ):
                        continue
                    nodes = [
                        n for n in ast.walk(function) if isinstance(n, ast.Name) and n.id == name
                    ]
                    if any(isinstance(n, ast.Global | ast.Nonlocal) for n in ast.walk(function)):
                        continue
                    uses = [n for n in ast.walk(second) if isinstance(n, ast.Name) and n.id == name]
                    if len(nodes) == 2 and len(uses) == 1 and isinstance(uses[0].ctx, ast.Load):
                        found.append((path, function.name, name, first.lineno, second.lineno))
        return found

    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        options = self._candidates(Session(program))
        if not options:
            return None
        path, function, name, _, _ = rng.choice(options)
        return {"file": path, "function": function, "name": name}

    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        session = Session(program)
        matches = [
            c
            for c in self._candidates(session)
            if c[0] == params["file"] and c[1] == params["function"] and c[2] == params["name"]
        ]
        if len(matches) != 1:
            raise NotApplicable("the variable is not a single-use temporary")
        tree = session.trees[params["file"]]
        for body in statement_lists(tree):
            for index in range(len(body) - 1):
                first, second = body[index], body[index + 1]
                if (
                    isinstance(first, ast.Assign)
                    and isinstance(first.targets[0], ast.Name)
                    and first.targets[0].id == params["name"]
                    and first.lineno == matches[0][3]
                ):
                    use = next(
                        n
                        for n in ast.walk(second)
                        if isinstance(n, ast.Name) and n.id == params["name"]
                    )
                    _replace(second, use, first.value)
                    del body[index]
                    return session.commit()
        raise NotApplicable("the assignment disappeared")


class IntroduceTemporary(Rule):
    name = "introduce-temporary"
    summary = "Assign the dangerous argument of the sink call to a new variable first."
    applies_when = (
        "The sink call is evaluated unconditionally in a simple statement (or a with header) of a "
        "statement list, and the argument is a side-effect free expression that is not just a name "
        "or a constant."
    )
    does_not_apply_when = (
        "The sink has no suitable argument, or the argument calls an unknown function."
    )
    preserves = (
        "Behavior: the expression is pure, so evaluating it one statement earlier changes nothing."
    )

    def _target(
        self, session: Session
    ) -> tuple[ast.Call, ast.stmt, list[ast.stmt], ast.expr, Any] | None:
        if "sink" not in session.tagged:
            return None
        _, sink = session.tagged["sink"]
        features = session.program.features
        if not isinstance(sink, ast.Call):
            return None
        wanted = next((a for a in features["sink_args"] if a != "receiver"), None)
        if isinstance(wanted, int) and wanted < len(sink.args):
            expression: ast.expr | None = sink.args[wanted]
        elif isinstance(wanted, str):
            expression = next((k.value for k in sink.keywords if k.arg == wanted), None)
        else:
            expression = None
        if (
            expression is None
            or isinstance(expression, ast.Name | ast.Constant)
            or not is_pure(expression)
        ):
            return None
        path = session.tagged["sink"][0]
        for body in statement_lists(session.trees[path]):
            for statement in body:
                if self._evaluates_unconditionally(statement, sink):
                    return sink, statement, body, expression, wanted
        return None

    @staticmethod
    def _evaluates_unconditionally(statement: ast.stmt, sink: ast.Call) -> bool:
        if isinstance(statement, ast.Assign | ast.Expr | ast.Return):
            node: ast.AST | None = statement.value
        elif isinstance(statement, ast.With) and len(statement.items) == 1:
            node = statement.items[0].context_expr
        else:
            return False
        while node is not None:
            if node is sink:
                return True
            if isinstance(node, ast.Call):
                node = node.func
            elif isinstance(node, ast.Attribute):
                node = node.value
            else:
                return False
        return False

    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        session = Session(program)
        if self._target(session) is None:
            return None
        name = fresh_name(identifiers(session.trees), rng.choice(TEMP_NAMES))
        return {"name": name}

    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        session = Session(program)
        target = self._target(session)
        if target is None:
            raise NotApplicable("the sink argument cannot be moved out safely")
        _, statement, body, expression, _ = target
        name = params["name"]
        if not name.isidentifier() or name in identifiers(session.trees):
            raise NotApplicable(f"{name} is not a fresh identifier")
        replacement = ast.Name(name, ast.Load())
        _replace(session.trees[session.tagged["sink"][0]], expression, replacement)
        assign = ast.Assign([ast.Name(name, ast.Store())], expression, lineno=0)
        body.insert(body.index(statement), assign)
        return session.commit()


class HoistConstant(Rule):
    name = "hoist-constant"
    summary = "Move a string literal out of a function into a module-level constant."
    applies_when = (
        "The literal has at least six characters, stands alone (not a part of an f-string, not a "
        "docstring) inside a function, and the new constant name is unused."
    )
    does_not_apply_when = "The literal is short, a docstring, or part of an f-string."
    preserves = "Behavior: the constant is bound at import time to the same immutable string."

    def _nodes(self, tree: ast.Module) -> list[ast.Constant]:
        owner = enclosing_function(tree)
        skip: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                skip.update(id(c) for c in ast.walk(node))
            if isinstance(node, ast.Expr):
                skip.add(id(node.value))
        return [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Constant)
            and isinstance(n.value, str)
            and len(n.value) >= 6
            and id(n) in owner
            and id(n) not in skip
        ]

    def propose(self, program: Program, rng: DetRandom) -> dict[str, Any] | None:
        session = Session(program)
        options = [
            (path, index)
            for path, tree in sorted(session.trees.items())
            for index in range(len(self._nodes(tree)))
        ]
        if not options:
            return None
        path, index = rng.choice(options)
        name = fresh_name(identifiers(session.trees), "TEXT")
        return {"file": path, "index": index, "name": name}

    def apply(self, program: Program, params: dict[str, Any]) -> Program:
        session = Session(program)
        tree = session.trees.get(params["file"])
        nodes = self._nodes(tree) if tree else []
        if not 0 <= params["index"] < len(nodes):
            raise NotApplicable("literal index outside the file")
        name = params["name"]
        if not name.isidentifier() or name in identifiers(session.trees):
            raise NotApplicable(f"{name} is not a fresh identifier")
        literal = nodes[params["index"]]
        _replace(tree, literal, ast.Name(name, ast.Load()))
        position = next(
            (i for i, s in enumerate(tree.body) if isinstance(s, (*FUNCTION_TYPES, ast.ClassDef))),
            len(tree.body),
        )
        tree.body.insert(position, ast.Assign([ast.Name(name, ast.Store())], literal, lineno=0))
        return session.commit()


RULES: dict[str, Rule] = {
    rule.name: rule
    for rule in (
        AddIndependentStatement(),
        FstringRewrite(),
        ComparisonRewrite(),
        InlineTemporary(),
        IntroduceTemporary(),
        HoistConstant(),
        RenameLocals(),
        RenameFunctions(),
        ReformatLayout(),
    )
}
#: Rules run in this order: structure first, then names, then layout (which unparsing would erase).
ORDER = tuple(RULES)
