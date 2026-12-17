"""Canonical serialization and the hashes that identify a case.

``content_hash`` identifies the exact files. ``structure_hash`` identifies the shape of the code:
it ignores comments, layout, literal values and every name the code defines itself, so a copy
that only renames identifiers has the same structure hash.
"""

from __future__ import annotations

import ast
import builtins
import copy
import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from corpus.parsers import GRAMMARS, SEMANTIC_GRAMMARS, parse, shape
from corpus.semantics import semantic_shape

BUILTIN_NAMES = frozenset(dir(builtins))


def canonical_json(value: Any) -> str:
    """JSON with sorted keys and no insignificant whitespace, stable across runs."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def content_hash(files: Iterable[Mapping[str, Any]]) -> str:
    """Hash of the paths and contents of a case, independent of the order of the files."""
    pairs = sorted((f["path"], f["content"]) for f in files)
    return sha256_hex(canonical_json(pairs))


FUNCTIONS = ast.FunctionDef | ast.AsyncFunctionDef


def _scope_names(node: ast.AST) -> set[str]:
    """Names bound directly in the scope of ``node``: nested function bodies are not entered."""
    bound: set[str] = set()
    declared: set[str] = set()
    if isinstance(node, FUNCTIONS):
        args = node.args
        bound |= {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]}
        bound |= {a.arg for a in (args.vararg, args.kwarg) if a is not None}
    stack = list(ast.iter_child_nodes(node)) if not isinstance(node, FUNCTIONS) else list(node.body)
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Name) and isinstance(current.ctx, ast.Store | ast.Del):
            bound.add(current.id)
        elif isinstance(current, ast.Global | ast.Nonlocal):
            declared.update(current.names)
        elif isinstance(current, ast.ExceptHandler) and current.name:
            bound.add(current.name)
        if isinstance(current, FUNCTIONS | ast.ClassDef):
            bound.add(current.name)
        if isinstance(current, FUNCTIONS | ast.Lambda):
            continue
        stack.extend(ast.iter_child_nodes(current))
    return bound - declared


class _Normalizer(ast.NodeTransformer):
    """Rename self-defined names to numbers, numbering locals separately in every function.

    Scoping matters: two functions that both use a local called ``found`` must hash the same
    whether or not one of them is renamed.
    """

    def __init__(self, defined: set[str]) -> None:
        self.defined = defined
        self.mapping: dict[str, str] = {}
        self.scopes: list[tuple[set[str], dict[str, str]]] = []

    def rename(self, name: str) -> str:
        for bound, mapping in reversed(self.scopes):
            if name in bound:
                return mapping.setdefault(name, f"l{len(self.scopes)}_{len(mapping)}")
        if name not in self.defined:
            return name
        return self.mapping.setdefault(name, f"n{len(self.mapping)}")

    def visit_Name(self, node: ast.Name) -> ast.AST:
        node.id = self.rename(node.id)
        return node

    def visit_arg(self, node: ast.arg) -> ast.AST:
        node.arg = self.rename(node.arg)
        self.generic_visit(node)
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        node.name = self.rename(node.name)
        self.scopes.append((_scope_names(node), {}))
        self.generic_visit(node)
        self.scopes.pop()
        return node

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        node.name = self.rename(node.name)
        self.generic_visit(node)
        return node

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.AST:
        if node.name:
            node.name = self.rename(node.name)
        self.generic_visit(node)
        return node

    def visit_alias(self, node: ast.alias) -> ast.AST:
        node.name = self.rename(node.name)
        return node

    def visit_ImportFrom(self, node: ast.ImportFrom) -> ast.AST:
        if node.module and node.module in self.defined:
            node.module = self.rename(node.module)
        self.generic_visit(node)
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        value = node.value
        if isinstance(value, bool) or value is None or value is Ellipsis:
            return node
        if isinstance(value, str):
            node.value = "<str>"
        elif isinstance(value, bytes):
            node.value = b"<bytes>"
        else:
            node.value = 0
        node.kind = None
        return node


def defined_names(trees: Sequence[ast.AST], local_modules: set[str]) -> set[str]:
    defined: set[str] = set(local_modules)
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store | ast.Del):
                defined.add(node.id)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                defined.add(node.name)
            elif isinstance(node, ast.arg):
                defined.add(node.arg)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                defined.add(node.name)
    return defined - BUILTIN_NAMES


def _semantic_hash(by_path: Mapping[str, str], ordered: Sequence[str], fallback: str) -> str:
    """The semantic hash of the source files; other files, such as manifests, are left out."""
    roots = []
    for path in ordered:
        for language, (extension, _) in SEMANTIC_GRAMMARS.items():
            if path.endswith(extension):
                try:
                    roots.append(parse(language, by_path[path]))
                except SyntaxError:
                    return fallback
    return sha256_hex(canonical_json(["semantic-1", semantic_shape(roots)]))


def structure_hash(
    files: Sequence[Mapping[str, Any]], entry_files: Sequence[str], scheme: str | None = None
) -> str:
    """Hash of the code structure with self-chosen names and literal values removed.

    Entry files come first so that renaming a helper module cannot reorder the traversal. Imported
    names and attributes (``request.args``) are library vocabulary and are kept.
    """
    by_path = {f["path"]: f["content"] for f in files}
    ordered = [p for p in entry_files if p in by_path]
    ordered += sorted(p for p in by_path if p not in ordered)
    if scheme == "semantic-1":
        return _semantic_hash(by_path, ordered, sha256_hex("unparseable\0" + content_hash(files)))
    for language, (extension, _) in GRAMMARS.items():
        if ordered and ordered[0].endswith(extension):
            try:
                shapes = [shape(parse(language, by_path[path])) for path in ordered]
            except SyntaxError:
                return sha256_hex("unparseable\0" + content_hash(files))
            return sha256_hex(canonical_json([language, shapes]))
    local_modules = {p.rsplit("/", 1)[-1].removesuffix(".py") for p in by_path}
    try:
        trees = [ast.parse(by_path[p]) for p in ordered]
    except (SyntaxError, ValueError):
        # Unparseable code has no structure; the syntax validator rejects it separately.
        return sha256_hex("unparseable\0" + content_hash(files))
    normalizer = _Normalizer(defined_names(trees, local_modules))
    dumps = []
    for tree in trees:
        clone = copy.deepcopy(tree)
        normalizer.visit(clone)
        dumps.append(ast.dump(clone, annotate_fields=False, include_attributes=False))
    return sha256_hex(canonical_json(dumps))


def scoped_hash(case: Mapping[str, Any], name: str) -> str:
    """``case[name]`` as the key that decides whether two cases repeat each other.

    A scenario case is judged for one weakness, and a program such as a fully hardened cookie is
    a case of each weakness it is judged for, so its hashes are scoped to the weakness. A classic
    case keeps its hash, which makes one identity for every weakness.
    """
    if case.get("features", {}).get("hash_scheme") == "semantic-1":
        return sha256_hex(f"{case[name]}\0{case['cwe']}")
    return case[name]
