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


#: Dependency manifests of a project case, by file name, and the language that parses each.
#: An empty name marks a data format, which the structure check reads.
MANIFESTS = {
    "requirements.txt": "",
    "package.json": "",
    "go.mod": "",
    "composer.json": "",
    "pom.xml": "",
    "App.csproj": "",
    "Gemfile": "ruby",
    "build.gradle.kts": "kotlin",
}


def manifest_language(path: str) -> str | None:
    """``None`` for a source file; otherwise what parses the manifest at ``path``."""
    return MANIFESTS.get(path.rsplit("/", 1)[-1])


LANGUAGES: dict[str, Language] = {
    **{name: Language(name, (ext,), _parser(name)) for name, (ext, _) in GRAMMARS.items()},
    "python": Language("python", (".py",), _parse_python),
}
