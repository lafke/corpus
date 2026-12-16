"""A structure hash that keeps library names and the literals that can decide a weakness.

Only names the case itself declares are numbered away. Called functions, members and imported
names stay, so two cases that differ in the API they use are different cases. Free text in a
literal is reduced to its punctuation (which keeps placeholders, quoting and regular expression
operators); algorithm names and similar settings are kept.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from tree_sitter import Node

from corpus.parsers import nodes

DECLARATION_SUFFIXES = ("_definition", "_declaration", "declarator", "_spec", "_parameter")
DECLARATION_TYPES = frozenset({"parameter", "method", "class", "module"})
PARAMETER_LISTS = frozenset(
    {"parameters", "formal_parameters", "method_parameters", "block_parameters"}
)
ASSIGNMENTS = frozenset({"assignment", "short_var_declaration", "assignment_expression"})
TARGET_LISTS = frozenset({"expression_list", "pattern_list", "tuple_pattern", "list_pattern"})
NAME_TYPES = ("identifier", "constant", "name")
SECURITY_LITERALS = frozenset(
    [
        "md5",
        "sha1",
        "sha-1",
        "sha256",
        "sha-256",
        "sha512",
        "sha-512",
        "des",
        "3des",
        "rc4",
        "aes",
        "ecb",
        "cbc",
        "gcm",
        "hs256",
        "rs256",
        "none",
        "strict",
        "lax",
        "true",
        "false",
        "http",
        "https",
        "file",
        "get",
        "post",
        "put",
        "delete",
        "r",
        "w",
        "a",
        "x",
        "wx",
    ]
)
SECURITY_PATTERN = re.compile(r"(?i)\b(?:md5|sha-?1|des|rc4|ecb|gcm|aes)\b")


def _leaf_name(node: Node) -> bool:
    return not node.child_count and node.type.endswith(NAME_TYPES)


def _targets(node: Node | None) -> list[Node]:
    if node is None:
        return []
    if _leaf_name(node) or node.type == "variable_name":
        return [node]
    if node.type in TARGET_LISTS:
        return [leaf for child in node.named_children for leaf in _targets(child)]
    return []


def declared_names(roots: Sequence[Node]) -> set[str]:
    """The names the files declare: functions, types, parameters and variables."""
    found: set[str] = set()
    for root in roots:
        for node in nodes(root):
            kind = node.type
            if kind == "variable_name" and not node.text.startswith(b"$_"):
                found.add(node.text.decode())
                found.add(node.text.decode().lstrip("$"))
            targets: list[Node] = []
            if kind in PARAMETER_LISTS:
                targets = [c for c in node.named_children if _leaf_name(c)]
            # ``new Options { Secure = true }`` sets a library property and declares nothing.
            member = node.parent is not None and node.parent.type == "initializer_expression"
            if kind in ASSIGNMENTS and not member:
                targets += _targets(node.child_by_field_name("left"))
            if kind in DECLARATION_TYPES or kind.endswith(DECLARATION_SUFFIXES):
                named = node.child_by_field_name("name") or node.child_by_field_name("pattern")
                # Grammars without fields, such as Kotlin, name the declaration by its first leaf.
                # With a nested declaration, such as ``val x = y``, that one holds the name and
                # a leaf of this node is the value.
                nested = any(c.type.endswith("_declaration") for c in node.named_children)
                if named is None and not nested:
                    named = next((c for c in node.named_children if _leaf_name(c)), None)
                targets += _targets(named)
            found.update(leaf.text.decode() for leaf in targets)
    return found


def _literal(text: str) -> str:
    if text.lower() in SECURITY_LITERALS or SECURITY_PATTERN.search(text):
        return text.lower()
    return re.sub(r"[A-Za-z_]+(?: +[A-Za-z_]+)*", "a", text)


def semantic_shape(roots: Sequence[Node]) -> list[str]:
    """One token per grammar node, with declared names numbered in order of appearance."""
    declared = declared_names(roots)
    numbers: dict[str, str] = {}
    result: list[str] = []
    for root in roots:
        stack: list[Node | None] = [root]
        while stack:
            node = stack.pop()
            if node is None:
                result.append(")")
                continue
            if node.is_extra or node.type == ";":
                continue
            result.append(node.type)
            if node.child_count:
                result.append("(")
                stack.append(None)
                stack.extend(reversed(node.children))
            elif _leaf_name(node):
                text = node.text.decode()
                if text in declared:
                    result.append(numbers.setdefault(text.lstrip("$"), f"@{len(numbers)}"))
                else:
                    result.append(text)
            elif node.is_named:
                text = node.text.decode()
                result.append(
                    _literal(text) if "content" in node.type or "fragment" in node.type else text
                )
        result.append("|")
    return result
