"""Structural rules that a parser does not enforce, read from the syntax tree only.

A parser accepts programs that a compiler or an interpreter refuses: ``await`` in a function that
is not asynchronous, a Go variable that nothing reads, ``.equals`` called on an ``int``. Each rule
here finds one such defect from the tree of one file. They check that a case is a coherent program.
They do not run it and they do not decide whether it is vulnerable.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

from tree_sitter import Node

from corpus.parsers import nodes
from corpus.validators import Issue

Rule = Callable[[Node], Iterator[str]]

SCRIPT_FUNCTIONS = frozenset(
    {
        "function_declaration",
        "function_expression",
        "function",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
    }
)


def _ancestor(node: Node, kinds: frozenset[str] | set[str] | tuple[str, ...]) -> Node | None:
    current = node.parent
    while current is not None:
        if current.type in kinds:
            return current
        current = current.parent
    return None


def _async(function: Node) -> bool:
    return any(child.type == "async" for child in function.children)


def await_outside_async(root: Node) -> Iterator[str]:
    """``await`` where the enclosing function is not asynchronous (a syntax error at run time)."""
    for node in nodes(root):
        if node.type not in ("await_expression", "await"):
            continue
        kinds = SCRIPT_FUNCTIONS | {"function_definition"}
        function = _ancestor(node, kinds)
        if function is not None and not _async(function):
            yield f"line {node.start_point[0] + 1}: await in a function that is not async"


# ------------------------------------------------------------------------------------- Go


def _identifiers(node: Node | None) -> list[Node]:
    return [n for n in nodes(node) if n.type == "identifier"] if node is not None else []


def _go_bound(node: Node) -> list[Node]:
    """The names a Go declaration or assignment writes: its left side."""
    if node.type == "var_spec":
        return [c for c in node.children if c.type == "identifier"]
    left = node.child_by_field_name("left")
    return _identifiers(left)


def go_unused_locals(root: Node) -> Iterator[str]:
    """A local that is declared and never read does not compile in Go.

    A function and the literals inside it are read together; a name is read when it appears
    anywhere except on the left of a declaration or an assignment.
    """
    for function in (
        n for n in nodes(root) if n.type in ("function_declaration", "method_declaration")
    ):
        body = function.child_by_field_name("body")
        if body is None:
            continue
        declared: dict[str, Node] = {}
        written: set[int] = set()
        for node in nodes(body):
            if node.type in ("short_var_declaration", "var_spec", "assignment_statement"):
                for name in _go_bound(node):
                    written.add(name.start_byte)
                    if node.type != "assignment_statement" and name.text != b"_":
                        declared.setdefault(name.text.decode(), name)
        read = {n.text.decode() for n in _identifiers(body) if n.start_byte not in written}
        for name, site in declared.items():
            if name not in read:
                yield f"line {site.start_point[0] + 1}: {name} is declared and not used"


# ----------------------------------------------------------------------------------- Java

JAVA_PRIMITIVES = frozenset({"integral_type", "floating_point_type", "boolean_type"})


def java_member_of_primitive(root: Node) -> Iterator[str]:
    """A method call on a variable that is declared with a primitive type."""
    for method in (n for n in nodes(root) if n.type == "method_declaration"):
        primitive: set[str] = set()
        for node in nodes(method):
            if node.type in ("formal_parameter", "local_variable_declaration"):
                kind = node.child_by_field_name("type")
                if kind is not None and kind.type in JAVA_PRIMITIVES:
                    primitive.update(
                        n.text.decode()
                        for n in nodes(node)
                        if n.type == "identifier"
                        and n.parent is not None
                        and n.parent.type in ("formal_parameter", "variable_declarator")
                    )
        for node in nodes(method):
            if node.type != "method_invocation":
                continue
            target = node.child_by_field_name("object")
            if target is not None and target.type == "identifier":
                name = target.text.decode()
                if name in primitive:
                    yield f"line {node.start_point[0] + 1}: {name} is primitive and has no methods"


def java_capture_of_reassigned(root: Node) -> Iterator[str]:
    """A lambda may only capture locals that are assigned once."""
    for method in (n for n in nodes(root) if n.type == "method_declaration"):
        writes: dict[str, int] = {}
        for node in nodes(method):
            if node.type == "variable_declarator" and node.child_by_field_name("value"):
                name = node.child_by_field_name("name")
                writes[name.text.decode()] = writes.get(name.text.decode(), 0) + 1
            elif node.type == "formal_parameter":
                name = node.child_by_field_name("name")
                if name is not None:
                    writes[name.text.decode()] = writes.get(name.text.decode(), 0) + 1
            elif node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    writes[left.text.decode()] = writes.get(left.text.decode(), 0) + 1
        for lambda_ in (n for n in nodes(method) if n.type == "lambda_expression"):
            own = {n.text.decode() for n in _identifiers(lambda_.child_by_field_name("parameters"))}
            for name in _identifiers(lambda_.child_by_field_name("body")):
                text = name.text.decode()
                if writes.get(text, 0) > 1 and text not in own:
                    yield (
                        f"line {name.start_point[0] + 1}: lambda captures {text}, "
                        "which is assigned more than once"
                    )


RULES: dict[str, tuple[Rule, ...]] = {
    "python": (await_outside_async,),
    "javascript": (await_outside_async,),
    "typescript": (await_outside_async,),
    "tsx": (await_outside_async,),
    "go": (go_unused_locals,),
    "java": (java_member_of_primitive, java_capture_of_reassigned),
}


def static_issues(language: str, path: str, root: Node) -> list[Issue]:
    return [
        Issue("scope", f"{path}: {message}")
        for rule in RULES.get(language, ())
        for message in rule(root)
    ]
