"""Detect names that reveal the expected label.

The label must not be easy to read from ids, file names, comments, the description, or the names
a case chose for its own functions and variables. Names of library functions are vocabulary and
are not checked.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from collections.abc import Iterable, Mapping
from typing import Any

from corpus.hashing import BUILTIN_NAMES, defined_names
from corpus.languages import manifest_language
from corpus.parsers import GRAMMARS, nodes, parse
from corpus.semantics import declared_names
from corpus.validators import Issue

#: Whole words that give the label away.
WORDS = frozenset({"good", "bad", "safe", "unsafe", "cwe", "fixed", "clean", "dirty"})
#: Stems that give the label away, matched at the start of a word.
STEMS = (
    "vuln",
    "secur",
    "insecur",
    "sanitiz",
    "sanitis",
    "benign",
    "malicious",
    "exploit",
    "attack",
    "payload",
    "inject",
    "taint",
)


def _words(text: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return [w.lower() for w in re.split(r"[^A-Za-z]+", spaced) if w]


def _hit(text: str) -> str | None:
    for word in _words(text):
        if word in WORDS or word.startswith(STEMS):
            return word
    return None


def _declared_hints(files: list[Mapping[str, Any]], language: str) -> list[Issue]:
    """Paths, comments and declared names. Library names, such as ``secure``, are vocabulary."""
    issues: list[Issue] = []
    roots = []
    for file in files:
        path = file["path"]
        if word := _hit(path):
            issues.append(Issue("hint", f"path {path} contains the label-revealing word {word!r}"))
        if manifest_language(path) is not None:
            continue
        try:
            root = parse(language, file["content"])
        except SyntaxError:
            continue
        roots.append(root)
        for node in nodes(root):
            if "comment" in node.type and (word := _hit(node.text.decode())):
                issues.append(Issue("hint", f"a comment in {path} contains {word!r}"))
    for name in sorted(declared_names(roots)):
        if word := _hit(name):
            issues.append(Issue("hint", f"identifier {name!r} contains {word!r}"))
    return issues


def hint_issues(
    files: Iterable[Mapping[str, Any]],
    description: str,
    language: str = "python",
    *,
    declared_only: bool = False,
) -> list[Issue]:
    issues: list[Issue] = []

    def check(where: str, text: str) -> None:
        word = _hit(text)
        if word:
            issues.append(Issue("hint", f"{where} contains the label-revealing word {word!r}"))

    check("description", description)
    if declared_only:
        return issues + _declared_hints(list(files), language)
    trees = []
    for file in files:
        path, content = file["path"], file["content"]
        check(f"path {path}", path)
        try:
            if language in GRAMMARS:
                for node in nodes(parse(language, content)):
                    if node.type.endswith(("identifier", "comment", "name")):
                        check(f"{node.type} in {path}", node.text.decode())
                continue
            for token in tokenize.generate_tokens(io.StringIO(content).readline):
                if token.type == tokenize.COMMENT:
                    check(f"comment in {path}:{token.start[0]}", token.string)
            trees.append(ast.parse(content))
        except (SyntaxError, tokenize.TokenError, ValueError):
            continue  # syntax errors are reported by the syntax validator
    modules = {f["path"].rsplit("/", 1)[-1].removesuffix(".py") for f in files}
    for name in sorted(defined_names(trees, modules) - BUILTIN_NAMES):
        check(f"identifier {name!r}", name)
    return issues
