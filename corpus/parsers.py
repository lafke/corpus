"""Local grammars shared by syntax, structural hashing and hint checks."""

from collections.abc import Iterator
from functools import cache

import tree_sitter_c_sharp
import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_kotlin
import tree_sitter_php
import tree_sitter_python
import tree_sitter_ruby
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

GRAMMARS = {
    "typescript": (".ts", tree_sitter_typescript.language_typescript),
    "javascript": (".js", tree_sitter_javascript.language),
    "go": (".go", tree_sitter_go.language),
    "php": (".php", tree_sitter_php.language_php),
    "tsx": (".tsx", tree_sitter_typescript.language_tsx),
    "java": (".java", tree_sitter_java.language),
    "csharp": (".cs", tree_sitter_c_sharp.language),
    "kotlin": (".kt", tree_sitter_kotlin.language),
    "ruby": (".rb", tree_sitter_ruby.language),
}
#: Python is checked with ``ast``. Its grammar serves only the semantic structure hash.
SEMANTIC_GRAMMARS = {**GRAMMARS, "python": (".py", tree_sitter_python.language)}


@cache
def grammar(language: str) -> Language:
    return Language(SEMANTIC_GRAMMARS[language][1]())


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
