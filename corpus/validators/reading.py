"""An independent reading of a scenario case.

The scenario validator follows the witness that the generator recorded, so it agrees with the
generator by construction. This module does not use the witness, the technique tables or the
sink tables of the generator. It reads the parse trees of the files and answers what a person
reading the code would check:

* the source line reads input, and the sink line calls the recorded callee;
* a name-based flow analysis takes the value from the source to the sink, through assignments,
  calls of functions that the case defines, returns, containers and fields;
* the sink is not in a branch that cannot run;
* the sink uses a neutralized form or a dangerous one;
* a safe case shows a barrier: a neutralized form, a value that never reaches the sink, a dead
  branch, or an allow-list guard that leaves the function.

The analysis is approximate. It has no types, no alias analysis and no model of libraries beyond
"a call is tainted when an argument is". It treats a result as *confirmed* when its answer agrees
with the label, *contradicted* when it can show the opposite, and *unconfirmed* when the case is
outside what it reads. Only a contradiction is an issue. It never runs, imports or builds code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from tree_sitter import Node

from corpus.parsers import SEMANTIC_GRAMMARS, nodes, parse
from corpus.validators import Issue

ASSIGNS = frozenset(
    {
        "assignment",
        "assignment_expression",
        "variable_declarator",
        "short_var_declaration",
        "assignment_statement",
        "property_declaration",
        "augmented_assignment",
        "reference_assignment_expression",
    }
)
CALLS = frozenset(
    {
        "call",
        "call_expression",
        "method_invocation",
        "invocation_expression",
        "function_call_expression",
        "member_call_expression",
        "object_creation_expression",
        "new_expression",
        "scoped_call_expression",
    }
)
FUNCTIONS = frozenset(
    {
        "function_definition",
        "function_declaration",
        "method_declaration",
        "method_definition",
        "method",
        "constructor_declaration",
    }
)
LITERAL_FUNCTIONS = frozenset(
    {"lambda", "lambda_expression", "arrow_function", "func_literal", "lambda_literal"}
)
RETURNS = frozenset({"return_statement", "return_expression", "return"})
IDENTIFIERS = frozenset(
    {
        "identifier",
        "name",
        "field_identifier",
        "property_identifier",
        "instance_variable",
        # `{ entry }` names the value `entry`, in a pattern and in an object literal
        "shorthand_property_identifier",
        "shorthand_property_identifier_pattern",
    }
)
#: Subtrees that name types, annotations or modifiers, not values.
NOT_VALUES = frozenset(
    {
        "type",
        "type_annotation",
        "user_type",
        "type_identifier",
        "nullable_type",
        "generic_type",
        "qualified_type",
        "predefined_type",
        "named_type",
        "attribute_list",
        "annotation",
        "marker_annotation",
        "modifiers",
        "modifier",
        "decorator",
        "type_arguments",
    }
)
#: A constructor call makes an object that holds its arguments; no summary is needed.
CONSTRUCTORS = frozenset({"object_creation_expression", "new_expression"})
ARGUMENTS = frozenset({"argument_list", "arguments", "value_arguments"})
#: A component used as an element: ``<Frame entry={value} />``.
JSX_CALLS = frozenset({"jsx_self_closing_element", "jsx_opening_element"})
BRANCHES = frozenset(
    {
        "if_statement",
        "if_expression",
        "if",
        "for_statement",
        "for_in_statement",
        "enhanced_for_statement",
        "foreach_statement",
        "while_statement",
        "try_statement",
        "switch_statement",
        "switch_expression",
        "conditional_expression",
        "ternary_expression",
        "case_clause",
        "catch_clause",
        "except_clause",
        "rescue",
        "do_statement",
    }
)
IFS = frozenset({"if_statement", "if_expression", "if"})
#: The reasons of an unknown case, as recorded in ``features.unknown_reason``. The reader names
#: them itself and does not import the generator.
PROVIDER = "unresolved-provider"
GATES = ("missing-configuration", "runtime-authorization")
LOOPS = frozenset(
    {
        "for_statement",
        "for_in_statement",
        "enhanced_for_statement",
        "foreach_statement",
        "for_each_statement",
    }
)
EXITS = ("return", "raise", "throw", "continue", "break", "panic", "head", "abort")

FALSE_LITERALS = frozenset({"false", "False", "FALSE", "0", "nil", "null", "None"})
TRUE_LITERALS = frozenset({"true", "True", "TRUE", "1"})

#: Lines that read input: the vocabulary of request objects, command lines and sockets.
INPUT = re.compile(
    r"request|\breq\b|params|query|argv|\bargs\b|stdin|Scanner|environ|getenv|ENV\b|Environment"
    r"|header|cookie|FormValue|PathValue|URL\.|\.Form|body|upload|formData|searchParams|Input"
    r"|\$_(GET|POST|REQUEST)|ReadLine|readLine|message|socket|decoded|payload|Path\(|Query\(|Body\("
    r"|Header\(|Form\(|File\(|term|ws\.|input|data\b|@RequestParam|@PathVariable|@RequestBody"
    r"|\[Fromq?Query|FromBody|FromRoute|FromForm|FromHeader|IFormFile|MultipartFile|Part\("
    r"|receive|readln|readFileSync|readline|nextLine|readText|FileName|\bpart\b|ClientOriginal|\bcall\b|\bctx\b|\bc\.|\bw\b|props|window|location|URLSearchParams|hash",
    re.IGNORECASE,
)

#: Names that neutralize the value for a weakness, written from the definition of the weakness.
NEUTRAL_NAMES = {
    "CWE-22": re.compile(r"basename|getfilename|secure_filename|realpath|filepath\.base", re.I),
    "CWE-78": re.compile(r"escapeshell|shlex|shellescape|shellwords", re.I),
    "CWE-89": re.compile(r"quote|escape|prepare", re.I),
    "CWE-643": re.compile(r"quote|escape", re.I),
    "CWE-79": re.compile(r"escape|encode|sanitiz|htmlspecialchars|htmlentities|purif", re.I),
    "CWE-90": re.compile(r"escape|encode|equalityfilter|filter\.eq", re.I),
    "CWE-601": re.compile(r"quote|encode|escape", re.I),
    "CWE-918": re.compile(r"quote|encode|escape", re.I),
}
#: Weaknesses whose neutral form passes the value as its own argument, not inside a string.
#: Either form is neutral: escaped, or passed as its own argument and not inside the string.
EITHER = frozenset({"CWE-78", "CWE-89", "CWE-90", "CWE-643"})
WRAPPED = frozenset(NEUTRAL_NAMES) - EITHER
#: Calls that store their argument in the receiver: `items.append(value)`.
MUTATORS = re.compile(
    r"(add|append|push|put|set|insert|update|extend|offer|enqueue|send|write|merge|store|unshift"
    r"|prepend|concat|assign)",
    re.IGNORECASE,
)
STRING_BUILDERS = re.compile(
    r"binary|string|template|interpolation|encapsed|concatenat|format", re.IGNORECASE
)


@dataclass
class Function:
    path: str
    node: Node
    name: str
    params: list[str]
    body: Node | None


@dataclass
class Outcome:
    """What the reader found, as facts. ``verdict`` compares them with the label."""

    source_reads_input: bool | None = None
    #: For an unknown case: whether the opaque provider is called, and not on an input line.
    provider_called: bool | None = None
    sink_found: bool = False
    tainted: bool | None = None
    dead: bool | None = None
    neutral: bool | None = None
    guarded: bool = False
    #: Whether an ``if`` that calls the opaque function holds the sink.
    gated: bool = False
    notes: list[str] = field(default_factory=list)


def _is_name(node: Node) -> bool:
    """An identifier, including one that the grammar wraps around a contextual keyword."""
    if node.type not in IDENTIFIERS:
        return False
    return node.child_count == 0 or (node.child_count == 1 and node.children[0].text == node.text)


def _leaves(node: Node | None) -> list[Node]:
    """Value names under ``node``: identifier leaves outside types, annotations and modifiers."""
    if node is None:
        return []
    found: list[Node] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in NOT_VALUES:
            continue
        if _is_name(current):
            found.append(current)
            continue
        stack.extend(reversed(current.children))
    return found


def _text(node: Node) -> str:
    return node.text.decode() if node.text is not None else ""


def _parameter_name(parameter: Node) -> str:
    """The name that a parameter declares: its ``name`` field, else its first value name."""
    named = parameter.child_by_field_name("name")
    leaves = _leaves(named) if named is not None else _leaves(parameter)
    return _text(leaves[0]) if leaves else ""


def _name_of(text: str) -> str:
    found = re.search(r"([A-Za-z_]\w*)\s*$", text.strip())
    return found.group(1) if found else ""


def _callee_text(node: Node) -> str:
    """Everything before the arguments of a call: ``filepath.Base``, ``Digest::MD5.hexdigest``."""
    _, args = _call_parts(node)
    source = node.text or b""
    cut = (args.start_byte - node.start_byte) if args is not None else len(source)
    return source[:cut].decode(errors="replace")


def _call_parts(node: Node) -> tuple[str, Node | None]:
    """The callee name of a call and its argument list."""
    args = next((c for c in node.children if c.type in ARGUMENTS), None)
    if args is None:
        args = next(
            (
                n
                for c in node.children
                for n in c.children
                if c.type == "call_suffix" and n.type in ARGUMENTS
            ),
            None,
        )
    source = node.text or b""
    cut = (args.start_byte - node.start_byte) if args is not None else len(source)
    return _name_of(source[:cut].decode(errors="replace")), args


def _enclosing(node: Node, kinds: frozenset[str]) -> Node | None:
    current = node.parent
    while current is not None:
        if current.type in kinds:
            return current
        current = current.parent
    return None


def _nearest_function(node: Node) -> Node | None:
    return _enclosing(node, FUNCTIONS | LITERAL_FUNCTIONS)


def _named_function(node: Node) -> Node | None:
    return _enclosing(node, FUNCTIONS)


class Reader:
    """The trees of one case, indexed by function."""

    def __init__(self, language: str, files: dict[str, str]) -> None:
        self.language = language
        self.trees: dict[str, Node] = {}
        for path, text in files.items():
            if path.endswith(SEMANTIC_GRAMMARS[language][0]):
                self.trees[path] = parse(language, text)
        self.functions: dict[str, list[Function]] = {}
        #: Names that an import binds: modules and classes, never values of the request.
        self.imported: set[str] = set()
        for path, root in self.trees.items():
            for node in nodes(root):
                if node.type in FUNCTIONS:
                    self._add(path, node)
                elif "import" in node.type or node.type in (
                    "using_directive",
                    "namespace_use_declaration",
                ):
                    self.imported.update(_text(n) for n in nodes(node) if n.type in IDENTIFIERS)
        self._summaries: dict[tuple[str, int], frozenset[int]] = {}
        #: The line that reads input: what it assigns is tainted, whatever it is assigned from.
        self.source: tuple[str, int] | None = None

    def _add(self, path: str, node: Node) -> None:
        named = node.child_by_field_name("name")
        name = _text(named) if named is not None else ""
        if not name:
            return
        parameters = node.child_by_field_name("parameters") or next(
            (
                c
                for c in node.children
                if c.type.endswith(("parameters", "parameter_list", "value_parameters"))
            ),
            None,
        )
        params = self._parameter_names(parameters)
        body = node.child_by_field_name("body") or next(
            (c for c in node.children if c.type in ("block", "function_body", "body_statement")),
            None,
        )
        self.functions.setdefault(name, []).append(Function(path, node, name, params, body))

    @staticmethod
    def _parameter_names(parameters: Node | None) -> list[str]:
        if parameters is None:
            return []
        names = []
        for child in parameters.named_children:
            if child.type in ("comment", "self"):
                continue
            name = _parameter_name(child)
            if name:
                names.append(name)
        return names

    # ---------------------------------------------------------------------- expressions

    def taint(self, node: Node | None, state: set[str], skip: Node | None = None) -> bool:
        """Whether the value of ``node`` carries a name of ``state``."""
        if node is None:
            return False
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type in NOT_VALUES or (skip is not None and current == skip):
                continue
            if current.type in CALLS and current.type not in CONSTRUCTORS:
                name, args = _call_parts(current)
                if name in self.functions and args is not None:
                    reached = self.summary(name)
                    for index, argument in enumerate(args.named_children):
                        if index in reached and self.taint(argument, state):
                            return True
                    # the receiver of a method call is read too
                    head = current.children[0] if current.children else None
                    if head is not None and head != args and self.taint(head, state, args):
                        return True
                    continue
            if _is_name(current):
                if _text(current).lstrip("$") in state or _text(current) in state:
                    return True
                continue
            stack.extend(current.children)
        return False

    def summary(self, name: str) -> frozenset[int]:
        """The parameter positions of ``name`` whose value can reach one of its returns."""
        reached: set[int] = set()
        for function in self.functions.get(name, []):
            key = (function.path, function.node.start_byte)
            if key not in self._summaries:
                self._summaries[key] = frozenset()  # recursion reads an empty summary
                found = set()
                for index, parameter in enumerate(function.params):
                    flow = self.run(function, {parameter})
                    if flow.returns:
                        found.add(index)
                self._summaries[key] = frozenset(found)
            reached |= self._summaries[key]
        return frozenset(reached)

    # ----------------------------------------------------------------------- statements

    def run(self, function: Function, seeds: set[str], watch: Node | None = None) -> Flow:
        """Walk the body of ``function`` in text order with ``seeds`` tainted."""
        flow = Flow(set(seeds))
        if function.body is None:
            return flow
        state = flow.state
        for node in nodes(function.body):
            inner = _enclosing(node, FUNCTIONS)
            if inner is not None and inner.id != function.node.id:
                continue  # a function of its own is read when it is called
            if watch is not None and node.id == watch.id:
                flow.watched = self._watched(node, state)
            if node.type in ASSIGNS:
                self._assign(node, state, function)
            elif node.type in LOOPS:
                self._loop(node, state)
            elif node.type == "send_statement":
                self._send(node, state)
            elif node.type in LITERAL_FUNCTIONS or node.type in ("do_block", "block"):
                self._literal(node, state)
            elif node.type in CALLS:
                self._call(node, state, flow)
            elif node.type in JSX_CALLS:
                self._component(node, state, flow)
            elif node.type in RETURNS and _nearest_function(node).id == function.node.id:
                flow.returns = flow.returns or any(
                    self._returns_taint(v, state) for v in node.named_children
                )
        return flow

    def _watched(self, node: Node, state: set[str]) -> bool:
        if node.type in CALLS:
            _, args = _call_parts(node)
            return self.taint(args, state) or self._receiver_taint(node, state)
        if node.type in ASSIGNS:
            return self.taint(node, state)
        return self.taint(node, state)

    def _receiver_taint(self, node: Node, state: set[str]) -> bool:
        _, args = _call_parts(node)
        head = node.children[0] if node.children else None
        return head is not None and head != args and self.taint(head, state, args)

    def _returns_taint(self, value: Node, state: set[str]) -> bool:
        if not self.taint(value, state):
            return False
        # `if x == "a": return x` returns a constant: the equality fixes the value
        if value.type in IDENTIFIERS:
            name = _text(value)
            current = value.parent
            while current is not None and current.type not in FUNCTIONS:
                if current.type in IFS:
                    condition = current.child_by_field_name("condition")
                    if condition is not None and _fixes(_text(condition), name):
                        return False
                current = current.parent
        return True

    def _assign(self, node: Node, state: set[str], function: Function) -> None:
        equals = next(
            (c for c in node.children if c.type in ("=", ":=", "+=", "||=", "|=", "=&")), None
        )
        scope = node
        if equals is None:
            for child in node.children:
                equals = next((c for c in child.children if c.type == "="), None)
                if equals is not None:
                    scope = child  # C#: the value sits in an `equals_value_clause`
                    break
        if equals is None:
            return
        left = [n for n in _leaves(node) if n.end_byte <= equals.start_byte]
        right_parts = [c for c in scope.children if c.start_byte >= equals.end_byte]
        tainted = any(self.taint(part, state) for part in right_parts) or self.source == (
            function.path,
            node.start_point[0] + 1,
        )
        targets = self._targets(node, left)
        strong = not _under_branch(node, function.node)
        for name in targets:
            if tainted:
                state.add(name)
            elif strong and equals.type != "+=":
                state.discard(name)

    def _literal(self, node: Node, state: set[str]) -> None:
        """A callback or block: its parameters are tainted when the call that takes it is."""
        call = _enclosing(node, CALLS)
        if call is None or (
            node.type == "block" and node.parent is not None and node.parent.type != "call"
        ):
            return
        if not self.taint(call, state, node):
            return
        body = node.child_by_field_name("body") or (node.children[-1] if node.children else None)
        header = [c for c in node.children if body is None or c.end_byte <= body.start_byte]
        state.add("it")
        for part in header:
            state.update(_text(n) for n in _leaves(part))

    def _send(self, node: Node, state: set[str]) -> None:
        """``channel <- value``: the channel holds the value."""
        parts = [c for c in node.named_children]
        if len(parts) == 2 and self.taint(parts[1], state):
            state.update(_text(n) for n in _leaves(parts[0]))

    def _loop(self, node: Node, state: set[str]) -> None:
        """``for item in values``: the names of the header are tainted when the values are."""
        body = node.child_by_field_name("body") or next(
            (
                c
                for c in node.children
                if c.type in ("block", "statement_block", "compound_statement")
            ),
            None,
        )
        header = [c for c in node.children if body is None or c.end_byte <= body.start_byte]
        if any(self.taint(part, state) for part in header):
            for part in header:
                # the loop variable, not the names of the calls that make the values
                state.update(
                    _text(n)
                    for n in _leaves(part)
                    if _enclosing(n, CALLS) is None
                    or _enclosing(n, CALLS).start_byte < part.start_byte
                )

    @staticmethod
    def _targets(node: Node, left: list[Node]) -> list[str]:
        """The names written: the field of a member write, else the last name before ``=``."""
        if not left:
            return []
        head = _text(node).split("=")[0]
        if any(mark in head for mark in (".", "->", "[", "::")):
            return [_text(left[-1])]  # a member or an element: the last name is the field
        return [_text(n) for n in left if _text(n) != "_"]

    def _component(self, node: Node, state: set[str], flow: Flow) -> None:
        """A JSX element is a call of the component: its attributes are the props, one object."""
        named = node.child_by_field_name("name")
        name = _text(named) if named is not None else ""
        attributes = [c for c in node.named_children if c.type == "jsx_attribute"]
        if name not in self.functions or not any(self.taint(a, state) for a in attributes):
            return
        for function in self.functions[name]:
            if function.params:
                flow.passes.setdefault((function.path, function.node.start_byte), set()).add(
                    function.params[0]
                )

    def _call(self, node: Node, state: set[str], flow: Flow) -> None:
        name, args = _call_parts(node)
        if args is None:
            return
        if name in self.functions and node.type not in CONSTRUCTORS:
            for function in self.functions[name]:
                for index, argument in enumerate(args.named_children):
                    if index < len(function.params) and self.taint(argument, state):
                        flow.passes.setdefault(
                            (function.path, function.node.start_byte), set()
                        ).add(function.params[index])
            return
        # a statement that changes its receiver: `items.append(value)`
        statement = node.parent is not None and node.parent.type == "expression_statement"
        if statement and MUTATORS.match(name) and self.taint(args, state):
            head = node.children[0] if node.children else None
            receiver = _leaves(head)
            if receiver and head is not None and head.type not in IDENTIFIERS:
                first = _text(receiver[0])
                if first not in self.imported:
                    state.add(first)


@dataclass
class Flow:
    state: set[str]
    returns: bool = False
    watched: bool = False
    passes: dict[tuple[str, int], set[str]] = field(default_factory=dict)


def _fixes(condition: str, name: str) -> bool:
    quoted = r"""["'][^"']*["']"""
    word = re.escape(name)
    return bool(
        re.search(rf"\b{word}\s*(===|==|!==|!=)\s*{quoted}", condition)
        or re.search(rf"{quoted}\s*(===|==|!==|!=)\s*\$?{word}\b", condition)
        or re.search(rf"\$?{word}\.[Ee]quals\(\s*{quoted}", condition)
        or re.search(rf"{quoted}\.[Ee]quals\(\s*\$?{word}\b", condition)
    )


BRANCH_WORDS = (
    "switch",
    "case",
    "when",
    "match",
    "else",
    "elif",
    "catch",
    "rescue",
    "except",
    "finally",
)


def _under_branch(node: Node, function: Node) -> bool:
    current = node.parent
    while current is not None and current != function:
        if current.type in BRANCHES or any(w in current.type for w in BRANCH_WORDS):
            return True
        current = current.parent
    return False


# ------------------------------------------------------------------------------------ the case


def _line_nodes(root: Node, line: int, kinds: frozenset[str]) -> list[Node]:
    return [n for n in nodes(root) if n.type in kinds and n.start_point[0] + 1 == line]


def _literal_flags(function: Node) -> dict[str, str]:
    """Variables that are assigned a boolean literal, by name, in the function."""
    flags: dict[str, str] = {}
    for node in nodes(function):
        if node.type in ASSIGNS:
            leaves = _leaves(node)
            literals = [
                _text(c)
                for c in node.children
                if _text(c) in FALSE_LITERALS | TRUE_LITERALS and not c.child_count
            ] or [_text(c) for c in nodes(node) if _text(c) in FALSE_LITERALS | TRUE_LITERALS]
            if leaves and literals:
                flags[_text(leaves[0])] = literals[-1]
    return flags


def _constant(text: str, flags: dict[str, str]) -> bool | None:
    """The value of a condition that is a boolean literal or a variable that holds one."""
    stripped = text.strip().strip("()").strip()
    negate = False
    while stripped.startswith(("!", "not ")):
        stripped = stripped[1:] if stripped.startswith("!") else stripped[4:]
        stripped = stripped.strip().strip("()").strip()
        negate = not negate
    value = flags.get(stripped.lstrip("$"), stripped)
    if value in FALSE_LITERALS:
        return negate
    if value in TRUE_LITERALS:
        return not negate
    return None


def dead_sink(sink: Node, function: Node | None) -> bool:
    """Whether the sink statement is in a branch that cannot run, or after a leaving statement."""
    if function is None:
        return False
    flags = _literal_flags(function)
    current = sink
    while current is not None and current != function:
        parent = current.parent
        if parent is not None and parent.type in IFS:
            condition = parent.child_by_field_name("condition")
            consequence = parent.child_by_field_name("consequence") or parent.child_by_field_name(
                "body"
            )
            if condition is not None and consequence is not None:
                value = _constant(_text(condition), flags)
                inside = consequence.start_byte <= sink.start_byte < consequence.end_byte
                if value is not None and (value is False) == inside:
                    return True
        if parent is not None and parent.type in ("block", "statement_block", "compound_statement"):
            for sibling in parent.named_children:
                if sibling.start_byte >= current.start_byte:
                    break
                if sibling.type in RETURNS or sibling.type in (
                    "throw_statement",
                    "raise_statement",
                ):
                    return True
        current = parent
    return False


def _leaves_function(block: Node) -> bool:
    """Whether the block itself, not a branch inside it, ends the function."""
    items = block.named_children if block.type not in RETURNS else [block]
    if not items:
        items = [block]
    return (
        any(
            x.type in RETURNS
            or x.type
            in ("throw_statement", "raise_statement", "break_statement", "continue_statement")
            or (x.type == "expression_statement" and _text(x).lstrip().startswith(EXITS))
            for x in items
        )
        or block.type in RETURNS
    )


def _guarded(function: Function | None, sink: Node, state_names: set[str]) -> bool:
    """An allow-list check on a tainted name that leaves the function before the sink."""
    if function is None or function.body is None:
        return False
    for node in nodes(function.body):
        if node.type not in IFS or node.start_byte >= sink.start_byte:
            continue
        condition = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence") or node.child_by_field_name("body")
        if condition is None or consequence is None:
            continue
        text = _text(condition)
        names = {_text(n) for n in _leaves(condition)}
        if not names & state_names or not re.search(r"""["'][^"']+["']""", text):
            continue
        if not _leaves_function(consequence):
            continue
        # a check that sits under a length test covers only some values
        outer = node.parent
        partial = False
        while outer is not None and outer != function.node:
            if outer.type in IFS:
                guard = outer.child_by_field_name("condition")
                if guard is not None and not re.search(r"""["'][^"']+["']""", _text(guard)):
                    partial = True
            outer = outer.parent
        if not partial:
            return True
    return False


def _builds_string(node: Node) -> bool:
    """Whether ``node`` joins text: an interpolation, a template, or a ``+`` and its relatives."""
    if node.type in CALLS or not STRING_BUILDERS.search(node.type):
        return False
    if "binary" in node.type:
        operators = {c.type for c in node.children if not c.is_named}
        return bool(operators & {"+", ".", "%", "&", "..", "<<"})
    return True


def _shape(call: Node, tainted_names: set[str], cwe: str) -> bool | None:
    """Whether the sink call takes the value in a neutral form; ``None`` when unknown."""
    _, args = _call_parts(call)
    if args is None:
        return None
    leaves = [n for n in _leaves(args) if _text(n).lstrip("$") in tainted_names]
    if not leaves:
        return None
    verdicts = []
    for leaf in leaves:
        wrapped = embedded = False
        replaced = 0
        current = leaf.parent
        while current is not None and current != args:
            if current.type in CALLS:
                inner = _callee_text(current)
                pattern = NEUTRAL_NAMES.get(cwe)
                if pattern is not None and pattern.search(inner):
                    wrapped = True
                if re.search(r"replace", inner, re.I):
                    replaced += 1
            if _builds_string(current):
                embedded = True
            if current.type in ("conditional_expression", "ternary_expression", "if_expression"):
                condition = current.child_by_field_name("condition") or (
                    current.children[0] if current.children else None
                )
                if condition is not None and _text(leaf) in {_text(n) for n in _leaves(condition)}:
                    wrapped = True  # the value is tested before it is used
            if current.type in ("list", "array", "array_creation_expression", "slice"):
                embedded = False
            current = current.parent
        if cwe == "CWE-90" and replaced >= 4:
            wrapped = True  # the five characters of RFC 4515, each replaced by hand
        verdicts.append((wrapped, embedded))
    if cwe in EITHER:
        return all(wrap or not emb for wrap, emb in verdicts)
    if cwe in WRAPPED:
        return all(wrap for wrap, _ in verdicts)
    return None


def _handler_parameter(reader: Reader, case: dict[str, Any], spot: dict[str, Any]) -> bool:
    """Whether the source line declares a parameter of a handler that a request calls."""
    handlers = {e["function"] for e in case["entrypoints"] if e["kind"] == "http-handler"}
    for name in handlers:
        for function in reader.functions.get(name, []):
            if function.path != spot["file"]:
                continue
            node = function.node
            parameters = node.child_by_field_name("parameters") or next(
                (c for c in node.children if c.type.endswith(("parameters", "parameter_list"))),
                None,
            )
            if parameters is not None and (
                parameters.start_point[0] + 1 <= spot["start_line"] <= parameters.end_point[0] + 1
            ):
                return True
    return False


def read(case: dict[str, Any]) -> tuple[Outcome, Reader | None]:
    """Everything the reader can tell about ``case``."""
    out = Outcome()
    features = case["features"]
    files = {f["path"]: f["content"] for f in case["files"]}
    reader = Reader(case["language"], files)
    spots = {loc["id"]: loc for loc in case["locations"]}
    sink_spot, source_spot = spots.get("sink"), spots.get("source")
    if sink_spot is None or sink_spot["file"] not in reader.trees:
        return out, reader
    source_lines = files[source_spot["file"]].split("\n") if source_spot else []
    if source_spot and 1 <= source_spot["start_line"] <= len(source_lines):
        line = source_lines[source_spot["start_line"] - 1]
        out.source_reads_input = bool(INPUT.search(line)) or _handler_parameter(
            reader, case, source_spot
        )
    if case["expected"]["status"] == "unknown":
        opaque = features.get("opaque_call") or features["source_api"]
        holders = [line for text in files.values() for line in text.split("\n") if opaque in line]
        out.provider_called = bool(holders)
        if features.get("unknown_reason", PROVIDER) == PROVIDER:
            # Look only at what is assigned: the name on the left is not a read.
            out.source_reads_input = any(
                INPUT.search(line.split("=", 1)[-1].replace(opaque, "")) for line in holders
            )
    root = reader.trees[sink_spot["file"]]
    callee = features["sink_callee"]
    candidates = [
        n
        for n in nodes(root)
        if n.type in CALLS
        and n.start_point[0] + 1 <= sink_spot["start_line"] <= n.end_point[0] + 1
        and n.start_point[0] + 1 == sink_spot["start_line"]
        and _call_parts(n)[0] == callee.split(".")[-1]
    ]
    sink = candidates[0] if candidates else None
    if sink is None:
        # the callee may be a constant or a string argument: `getInstance("MD5")`, `File::EXCL`
        line_calls = [
            n
            for n in nodes(root)
            if n.type in CALLS and n.start_point[0] + 1 == sink_spot["start_line"]
        ]
        sink = next((n for n in line_calls if callee in _text(n)), None)
    if sink is None:
        assigns = _line_nodes(root, sink_spot["start_line"], ASSIGNS)
        sink = assigns[0] if assigns and callee.split(".")[-1] in _text(assigns[0]) else None
    if sink is None:
        # a JSX attribute or a keyword: the smallest node on the line that holds the token
        holders = [
            n
            for n in nodes(root)
            if n.start_point[0] + 1 == sink_spot["start_line"] and callee in _text(n)
        ]
        sink = min(holders, key=lambda n: n.end_byte - n.start_byte, default=None)
        while sink is not None and sink.child_count == 0 and sink.parent is not None:
            sink = sink.parent  # a keyword or an attribute name: the construct that it starts
    out.sink_found = sink is not None
    if sink is None:
        return out, reader
    function = _named_function(sink)
    holder = next(
        (f for items in reader.functions.values() for f in items if f.node == function),
        None,
    )
    if source_spot:
        reader.source = (source_spot["file"], source_spot["start_line"])
    out.dead = dead_sink(sink, function)
    if features.get("opaque_call"):
        out.gated = _gated(sink, features["opaque_call"])
    if features["taint"] and source_spot and holder is not None:
        out.tainted = _reaches(reader, source_spot, sink, holder, files)
        names = _tainted_names(reader, source_spot, files, holder)
        out.guarded = _guarded(holder, sink, names)
        if sink.type in CALLS:
            out.neutral = _shape(sink, names, case["cwe"])
    return out, reader


def _gated(sink: Node, opaque: str) -> bool:
    """Whether an enclosing ``if`` names the opaque call in its header line."""
    node = sink.parent
    while node is not None:
        if node.type in IFS and opaque in _text(node).split("\n", 1)[0]:
            return True
        node = node.parent
    return False


def _seeds(
    reader: Reader, spot: dict[str, Any], files: dict[str, str]
) -> tuple[Function | None, set[str]]:
    """The function that holds the source line and the names that line makes tainted."""
    root = reader.trees.get(spot["file"])
    if root is None:
        return None, set()
    line = spot["start_line"]
    for items in reader.functions.values():
        for function in items:
            if function.path != spot["file"]:
                continue
            node = function.node
            if not node.start_point[0] + 1 <= line <= node.end_point[0] + 1:
                continue
            names: set[str] = set()
            parameters = node.child_by_field_name("parameters") or next(
                (
                    c
                    for c in node.children
                    if c.type.endswith(("parameters", "parameter_list", "value_parameters"))
                ),
                None,
            )
            if parameters is not None:
                for child in parameters.named_children:
                    covers = child.start_point[0] + 1 <= line <= child.end_point[0] + 1
                    if covers and (name := _parameter_name(child)):
                        names.add(name)
            for statement in nodes(node):
                if statement.type in ASSIGNS and statement.start_point[0] + 1 == line:
                    left = [n for n in _leaves(statement) if n.start_point[0] + 1 == line]
                    equals = next((c for c in statement.children if c.type in ("=", ":=")), None)
                    if equals is not None:
                        left = [n for n in left if n.end_byte <= equals.start_byte]
                    if left:
                        names.add(_text(left[-1]))
            if names:
                return function, names
    return None, set()


def _tainted_names(
    reader: Reader, source: dict[str, Any], files: dict[str, str], holder: Function
) -> set[str]:
    """Names tainted in ``holder`` at its end, with what its callers pass in."""
    function, seeds = _seeds(reader, source, files)
    names: set[str] = set()
    work = [(function, seeds)] if function is not None else []
    seen: set[tuple[str, int, frozenset[str]]] = set()
    while work:
        current, taint = work.pop()
        key = (current.path, current.node.start_byte, frozenset(taint))
        if key in seen:
            continue
        seen.add(key)
        flow = reader.run(current, taint)
        if current.node == holder.node:
            names |= flow.state
        for target, params in flow.passes.items():
            for items in reader.functions.values():
                for callee in items:
                    if (callee.path, callee.node.start_byte) == target:
                        work.append((callee, set(params)))
    return names


def _reaches(
    reader: Reader, source: dict[str, Any], sink: Node, holder: Function, files: dict[str, str]
) -> bool:
    function, seeds = _seeds(reader, source, files)
    if function is None:
        return False
    work = [(function, seeds)]
    seen: set[tuple[str, int, frozenset[str]]] = set()
    while work:
        current, taint = work.pop()
        key = (current.path, current.node.start_byte, frozenset(taint))
        if key in seen:
            continue
        seen.add(key)
        watching = current.node == holder.node
        flow = reader.run(current, taint, sink if watching else None)
        if watching and flow.watched:
            return True
        for target, params in flow.passes.items():
            for items in reader.functions.values():
                for callee in items:
                    if (callee.path, callee.node.start_byte) == target:
                        work.append((callee, set(params)))
    return False


# ------------------------------------------------------------------------------- the verdict

#: Techniques where a neutral form at the sink is the barrier.
NEUTRAL_TECHNIQUES = ("mitigation", "wrong-context", "decoy-sink")


def _judge_unknown(outcome: Outcome, features: dict[str, Any], bad) -> tuple[list[Issue], str]:
    """An unknown case has to show what it leaves out, and nothing that would decide the label."""
    reason = features.get("unknown_reason", PROVIDER)
    if outcome.provider_called is False:
        return bad("an unknown case has no call of its opaque provider")
    if reason == PROVIDER:
        if outcome.source_reads_input:
            return bad("an unknown case reads input in its source line")
        return [], "confirmed"
    if outcome.source_reads_input is False:
        return bad("the source line does not read input")
    if outcome.dead:
        return bad("the sink cannot run")
    if reason in GATES and not outcome.gated:
        return bad("the sink is not behind the call that the case leaves open")
    if features["taint"]:
        if outcome.tainted is False:
            return bad("the input does not reach the sink")
        if outcome.tainted is None:
            return [], "unconfirmed: the flow was not read"
    return [], "confirmed"


def judge(case: dict[str, Any]) -> tuple[list[Issue], str]:
    """Contradictions between the label and the reading, and how far the reading confirms it.

    The second item is ``confirmed`` when the reading shows what the label says, and
    ``unconfirmed: <why>`` when the case is outside what the reader can decide. That is not a
    finding. A contradiction is one the reader can show: it takes a may-analysis, so a flow that it
    does not find is a flow that is not there.
    """
    status = case["expected"]["status"]
    features = case["features"]
    try:
        outcome, _ = read(case)
    except (SyntaxError, KeyError, ValueError, IndexError, RecursionError):
        return [], "unconfirmed: the case is outside what the reader parses"

    def bad(message: str) -> tuple[list[Issue], str]:
        return [Issue("reading", message)], "contradicted"

    if not outcome.sink_found:
        return bad(f"no call of {features['sink_callee']!r} on the sink line")
    if status == "unknown":
        return _judge_unknown(outcome, features, bad)
    if outcome.source_reads_input is False:
        return bad("the source line does not read input")
    technique = features["technique"]
    if status == "vulnerable":
        if outcome.dead:
            return bad("the sink cannot run")
        if not features["taint"]:
            return [], "unconfirmed: the label depends on a check, not on the value"
        if outcome.tainted is False:
            return bad("the input does not reach the sink")
        if outcome.neutral is True:
            return bad("the sink takes the value in a neutral form")
        if outcome.guarded:
            return bad("an allow-list check leaves the function before the sink")
        if outcome.tainted is None:
            return [], "unconfirmed: the flow was not read"
        return [], "confirmed"
    if not features["taint"]:
        return [], "unconfirmed: the label depends on a check, not on the value"
    if technique in NEUTRAL_TECHNIQUES:
        if outcome.neutral is False:
            return bad("the sink takes the value in a dangerous form and nothing else stops it")
        if outcome.neutral is True:
            return [], "confirmed"
        return [], "unconfirmed: no rule for this weakness"
    if outcome.dead or outcome.tainted is False or outcome.guarded:
        return [], "confirmed"
    return [], "unconfirmed: the reader cannot show that the barrier holds"


def reading_issues(case: dict[str, Any]) -> list[Issue]:
    return judge(case)[0]


def reading_verdict(case: dict[str, Any]) -> str:
    """``confirmed``, ``unconfirmed``, ``contradicted`` or ``not_read`` for a case in a report."""
    if case.get("features", {}).get("hash_scheme") != "semantic-1":
        return "not_read"
    issues, verdict = judge(case)
    if issues:
        return "contradicted"
    return "confirmed" if verdict == "confirmed" else "unconfirmed"
