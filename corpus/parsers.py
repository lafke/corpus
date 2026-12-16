"""Local grammars shared by syntax, structural hashing and hint checks."""

from collections.abc import Iterator
from functools import cache

import tree_sitter_go
import tree_sitter_javascript
import tree_sitter_php
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

GRAMMARS = {
    "typescript": (".ts", tree_sitter_typescript.language_typescript),
    "javascript": (".js", tree_sitter_javascript.language),
    "go": (".go", tree_sitter_go.language),
    "php": (".php", tree_sitter_php.language_php),
}


@cache
def grammar(language: str) -> Language:
    return Language(GRAMMARS[language][1]())


def parse(language: str, source: str) -> Node:
    root = Parser(grammar(language)).parse(source.encode()).root_node
    if root.has_error or (language == "php" and not source.lstrip().startswith("<?php")):
        raise SyntaxError(f"invalid {language} source")
    if language == "go" and not any(n.type == "package_clause" for n in root.children):
        raise SyntaxError("missing package clause")
    return root


def nodes(root: Node) -> Iterator[Node]:
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def shape(root: Node) -> list[str]:
    """Keep grammar productions and operators, discarding spelling and trivia."""
    result = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node is None:
            result.append(")")
        elif not node.is_extra and node.type != ";":
            result.append(node.type)
            if node.type in {"property_identifier", "field_identifier"}:
                result.append(node.text.decode())
            if node.child_count and node.type not in {
                "string",
                "interpreted_string_literal",
                "raw_string_literal",
            }:
                result.append("(")
                stack.append(None)
                stack.extend(reversed(node.children))
    return result
