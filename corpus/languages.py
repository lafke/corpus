"""Language descriptors.

Each parser checks syntax without executing the source.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass

from corpus.parsers import GRAMMARS, parse


@dataclass(frozen=True)
class Language:
    name: str
    extensions: tuple[str, ...]
    #: Raises ``SyntaxError`` or ``ValueError`` when ``source`` is not valid for ``version``.
    parse: Callable[[str, str], None]


def _parse_python(source: str, version: str) -> None:
    major, _, minor = version.partition(".")
    ast.parse(source, feature_version=(int(major), int(minor or 0)))


def _parser(name: str):
    def check(source: str, version: str) -> None:
        parse(name, source)

    return check


LANGUAGES: dict[str, Language] = {
    **{name: Language(name, (ext,), _parser(name)) for name, (ext, _) in GRAMMARS.items()},
    "python": Language("python", (".py",), _parse_python),
}
