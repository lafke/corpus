"""Pattern-based detection of credentials and personal data in case text.

This lowers the risk and proves nothing. Messages name the kind and the line, never the match.
"""

from __future__ import annotations

import math
import re

from corpus.validators import Issue

PATTERNS: dict[str, re.Pattern[str]] = {
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "private-key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "google-api-key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "stripe-key": re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
}
ASSIGNMENT = re.compile(
    r"""(?i)\b(?:password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*["']([^"'\s]{8,})["']"""
)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
RESERVED_DOMAINS = ("example.com", "example.org", "example.net", "localhost")


def _entropy(text: str) -> float:
    counts = {c: text.count(c) for c in set(text)}
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _mixed(text: str) -> bool:
    return any(c.isdigit() for c in text) and any(c.isalpha() for c in text)


def secret_issues(text: str) -> list[Issue]:
    issues = []
    for number, line in enumerate(text.splitlines(), start=1):
        for kind, pattern in PATTERNS.items():
            if pattern.search(line):
                issues.append(Issue("secret", f"line {number}: looks like a {kind}"))
        for match in ASSIGNMENT.finditer(line):
            value = match.group(1)
            if _entropy(value) >= 3.0 and _mixed(value):
                issues.append(Issue("secret", f"line {number}: credential-like assignment"))
        for match in EMAIL.finditer(line):
            domain = match.group(1).lower()
            if not domain.endswith(RESERVED_DOMAINS) and not domain.endswith((".test", ".invalid")):
                issues.append(
                    Issue("secret", f"line {number}: email address outside reserved domains")
                )
    return issues
