"""Builders for valid case records used across the tests."""

from __future__ import annotations

import copy
from typing import Any

from corpus.schema.case import DEFAULT_LICENSE, SCHEMA_VERSION, finalize_case

ENTRY_SOURCE = (
    "import sqlite3\n"
    "from flask import Flask, request\n"
    "\n"
    "app = Flask(__name__)\n"
    "\n"
    "\n"
    '@app.route("/search")\n'
    "def search():\n"
    '    term = request.args.get("q", "")\n'
    '    conn = sqlite3.connect("app.db")\n'
    '    rows = conn.execute("SELECT * FROM items WHERE name = \'" + term + "\'").fetchall()\n'
    "    return str(rows)\n"
)


def draft_case(**overrides: Any) -> dict[str, Any]:
    """A valid draft (no id, hashes or file digests yet) for a vulnerable single-file case."""
    draft: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "language": "python",
        "language_version": "3.10",
        "framework": "flask",
        "cwe": "CWE-89",
        "category": "sql-injection",
        "expected": {"status": "vulnerable", "locations": ["sink"]},
        "description": "A flask handler reads a query argument and runs a database query.",
        "files": [{"path": "app.py", "content": ENTRY_SOURCE}],
        "entrypoints": [{"file": "app.py", "function": "search", "kind": "http-handler"}],
        "locations": [
            {"id": "source", "role": "source", "file": "app.py", "start_line": 9, "end_line": 9},
            {"id": "sink", "role": "sink", "file": "app.py", "start_line": 11, "end_line": 11},
        ],
        "generation_method": "template",
        "generator_version": "0.1.0",
        "seed": 42,
        "parent_id": None,
        "pair_id": "p-0123456789abcdef",
        "split_group": "g-0123456789abcdef",
        "transformations": [],
        "provenance": {
            "origin": "synthetic-template",
            "generator": "lafke-corpus",
            "template": "sql-injection",
            "unit": "unit-0",
            "sources": [],
        },
        "license": DEFAULT_LICENSE,
        "verification": {
            "label_basis": {"method": "construction", "detail": "built from a template"},
            "syntax": "not_run",
            "structure": "not_run",
            "human_review": None,
        },
        "review_status": "unreviewed",
        "split": "development",
        "features": {
            "input_channel": "query-arg",
            "data_flow": "direct",
            "control_flow": "straight",
            "prelude": "none",
            "variant": "where-concat",
            "sink_callee": "execute",
            "mitigation": None,
        },
    }
    draft.update(copy.deepcopy(overrides))
    return draft


def make_case(**overrides: Any) -> dict[str, Any]:
    return finalize_case(draft_case(**overrides))
