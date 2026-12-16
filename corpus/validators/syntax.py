"""Syntax validation. Code is parsed, never compiled, imported or run."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from corpus.languages import LANGUAGES, manifest_language
from corpus.validators import Issue


def syntax_issues(language: str, version: str, files: Iterable[Mapping[str, Any]]) -> list[Issue]:
    spec = LANGUAGES.get(language)
    if spec is None:
        return [Issue("language", f"unsupported language {language!r}")]
    issues = []
    for file in files:
        path, content = file["path"], file["content"]
        if "\x00" in content:
            issues.append(Issue("syntax", f"{path}: contains a null byte"))
            continue
        other = manifest_language(path)
        try:
            if other is None:
                spec.parse(content, version)
            elif other:
                LANGUAGES[other].parse(content, "")
        except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
            issues.append(Issue("syntax", f"{path}: {type(error).__name__}: {error}"))
    return issues
