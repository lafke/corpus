"""Nothing that a tool reads may carry the label.

A tree export gives a tool the code of a case and ``index.jsonl``. Both are checked here against
what the case knows about itself: its weakness, its technique, its identifiers and its status.
The checks are independent of the generator, so a template that wrote a label into a file is
found where the file is exported.
"""

from __future__ import annotations

import re
from typing import Any

from corpus.validators import Issue

#: Keys of an expectation. None of them belongs in what a tool is told.
LABEL_KEYS = frozenset(
    {
        "cwe",
        "category",
        "status",
        "expected",
        "expected_locations",
        "locations",
        "label_basis",
        "pair_id",
        "parent_id",
        "split",
        "split_group",
        "review_status",
        "verification",
        "features",
        "transformations",
    }
)
#: The label word that no code has a reason to contain. ``unknown`` and ``safe`` are not matched:
#: they are ordinary words (``unknown action``, ``safe_load``). Names and comments that give the
#: label away are the job of ``hints.py``.
STATUS_WORDS = re.compile(r"(?<![A-Za-z0-9_])vulnerable(?![A-Za-z0-9_])", re.IGNORECASE)
CWE_ID = re.compile(r"CWE[-_ ]?\d+", re.IGNORECASE)


def index_leaks(record: dict[str, Any]) -> list[Issue]:
    """Keys of an index record that belong to the expectation."""
    return [
        Issue("leakage", f"index.jsonl carries {key!r}") for key in sorted(LABEL_KEYS & set(record))
    ]


def source_leaks(case: dict[str, Any]) -> list[Issue]:
    """Text in the files or paths of a case that repeats a part of its label or metadata."""
    features = case["features"]
    terms = {
        case["cwe"],
        case["id"],
        case["split_group"],
        *(t for t in (case["pair_id"], case["parent_id"]) if t),
        *(
            str(features[k])
            for k in ("unknown_reason", "technique", "mitigation")
            if features.get(k) and features[k] != "mitigation"
        ),
    }
    issues = []
    for file in case["files"]:
        for where, text in (("path", file["path"]), ("content", file["content"])):
            for term in sorted(terms):
                if term in text:
                    issues.append(Issue("leakage", f"{file['path']}: {where} contains {term!r}"))
            if found := STATUS_WORDS.search(text) or CWE_ID.search(text):
                issues.append(
                    Issue("leakage", f"{file['path']}: {where} contains {found.group()!r}")
                )
    return issues
