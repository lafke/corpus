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


class _Normalizer(ast.NodeTransformer):
    def __init__(self, defined: set[str]) -> None:
        self.defined = defined
        self.mapping: dict[str, str] = {}

    def rename(self, name: str) -> str:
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
        self.generic_visit(node)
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


def structure_hash(files: Sequence[Mapping[str, Any]], entry_files: Sequence[str]) -> str:
    """Hash of the code structure with self-chosen names and literal values removed.

    Entry files come first so that renaming a helper module cannot reorder the traversal. Imported
    names and attributes (``request.args``) are library vocabulary and are kept.
    """
    by_path = {f["path"]: f["content"] for f in files}
    ordered = [p for p in entry_files if p in by_path]
    ordered += sorted(p for p in by_path if p not in ordered)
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
