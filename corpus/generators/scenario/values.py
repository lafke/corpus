"""Values that fit a sink: what a safe constant and an allow-list hold for each weakness.

The text values of a dialect (``"reports"``, ``"daily"``) are fine for a file name or a query
term. A sink that takes a number, a document, a URL or a serialized object needs a value of
its own, or the safe member would only ever raise an error and show no barrier.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from corpus.generators.scenario.model import Sink

#: No one lists the tokens or serialized objects that a service accepts.
NO_ALLOW_LIST = ("validated-input", "partial-validation", "validated-return")

_NUMBER = {"constant": "64", "allowed": ("64", "128")}
_URL = {
    "constant": "https://example.invalid/items",
    "allowed": ("https://example.invalid/a", "https://example.invalid/b"),
}
_DOCUMENT = {"constant": "<items/>", "allowed": ("<a/>", "<b/>")}
_PATH = {"constant": "/items", "allowed": ("/home", "/items")}
_TOKEN = {"constant": "eyJhbGciOiJIUzI1NiJ9.e30.c2ln", "skip": NO_ALLOW_LIST}
_EMPTY_OBJECT = {"constant": "rO0ABXQAAA==", "skip": NO_ALLOW_LIST}

#: ``{weakness: {language or "*": values}}``
VALUES: dict[str, dict[str, dict[str, Any]]] = {
    "CWE-400": {"*": _NUMBER},
    "CWE-611": {"*": _DOCUMENT},
    "CWE-918": {"*": _URL},
    "CWE-601": {"*": _PATH},
    "CWE-95": {
        "*": {"constant": "1", "allowed": ("1", "2")},
        "php": {"constant": "1;", "allowed": ("1;", "2;")},
    },
    "CWE-347": {"*": _TOKEN},
    "CWE-502": {
        "python": {"constant": "N.", "skip": NO_ALLOW_LIST},
        "php": {"constant": "N;", "skip": NO_ALLOW_LIST},
        "java": _EMPTY_OBJECT,
        "kotlin": _EMPTY_OBJECT,
        "csharp": {"constant": "{}", "skip": NO_ALLOW_LIST},
        "javascript": {"constant": "{}", "skip": NO_ALLOW_LIST},
        "typescript": {"constant": "{}", "skip": NO_ALLOW_LIST},
        "ruby": {"constant": "\\x04\\b0", "skip": NO_ALLOW_LIST},
    },
}


def with_values(language: str, cwe: str, sink: Sink) -> Sink:
    """``sink`` with the values that fit its weakness in ``language``."""
    by_language = VALUES.get(cwe)
    values = by_language and (by_language.get(language) or by_language.get("*"))
    return replace(sink, **values) if values else sink
