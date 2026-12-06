"""File path rules for case files, and a join that cannot leave its root."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from pathlib import Path

from corpus.validators import Issue

SEGMENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
RESERVED = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)
MAX_PATH = 200
MAX_SEGMENT = 64


def path_issues(path: str, extensions: Sequence[str] = ()) -> list[Issue]:
    """Reasons ``path`` is not an acceptable relative POSIX path for a case file."""

    def bad(why: str) -> list[Issue]:
        return [Issue("path", f"{path[:60]!r}: {why}")]

    if not path:
        return bad("empty")
    if len(path) > MAX_PATH:
        return bad("too long")
    if "\\" in path:
        return bad("backslash")
    if path.startswith("/"):
        return bad("absolute")
    if re.match(r"^[A-Za-z]:", path):
        return bad("drive letter")
    if unicodedata.normalize("NFC", path) != path or not path.isascii():
        return bad("not plain ASCII")
    for segment in path.split("/"):
        if segment in ("", ".", ".."):
            return bad("empty, '.' or '..' segment")
        if len(segment) > MAX_SEGMENT:
            return bad("segment too long")
        if not SEGMENT.match(segment):
            return bad("segment has characters outside [A-Za-z0-9._-] or starts with a dot")
        if segment.endswith("."):
            return bad("segment ends with a dot")
        if segment.split(".")[0].lower() in RESERVED:
            return bad("reserved name")
    if extensions and not path.endswith(tuple(extensions)):
        return bad(f"extension is not one of {', '.join(extensions)}")
    return []


def safe_join(root: Path, relative: str) -> Path:
    """``root / relative`` after checking that the result stays inside ``root``.

    Raises ``ValueError`` for an unacceptable path, and for a path that reaches outside the root
    through a symbolic link.
    """
    issues = path_issues(relative)
    if issues:
        raise ValueError(str(issues[0]))
    base = root.resolve()
    target = (base / relative).resolve()
    if not target.is_relative_to(base):
        raise ValueError(f"{relative!r} resolves outside {root}")
    return target


def tree_issues(root: Path) -> list[Issue]:
    """Symbolic links and special files under ``root``. Links are never followed."""
    issues: list[Issue] = []
    stack = [root]
    while stack:
        directory = stack.pop()
        for entry in sorted(directory.iterdir()):
            rel = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                issues.append(Issue("symlink", f"{rel} is a symbolic link"))
            elif entry.is_dir():
                stack.append(entry)
            elif not entry.is_file():
                issues.append(Issue("special-file", f"{rel} is not a regular file"))
    return issues
