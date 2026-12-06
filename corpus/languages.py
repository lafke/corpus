"""Language descriptors.

Only Python is implemented. A language is added by describing its file extensions and a parser
that checks syntax without executing anything. Other languages named in the roadmap (JavaScript,
TypeScript, Go, Java, Kotlin, C#, PHP, Ruby) would register here.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class Language:
    name: str
    extensions: tuple[str, ...]
    #: Raises ``SyntaxError`` or ``ValueError`` when ``source`` is not valid for ``version``.
    parse: Callable[[str, str], None]


def _parse_python(source: str, version: str) -> None:
    major, _, minor = version.partition(".")
    ast.parse(source, feature_version=(int(major), int(minor or 0)))


LANGUAGES: dict[str, Language] = {
    "python": Language("python", (".py",), _parse_python),
}
