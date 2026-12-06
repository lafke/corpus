"""Weakness categories. Each module provides ``CATEGORY``."""

from __future__ import annotations

from corpus.generators.templates import (
    command,
    deserialization,
    evaluation,
    path,
    redirect,
    sql,
    ssrf,
    xss,
)
from corpus.generators.templates.base import Category

CATEGORIES: dict[str, Category] = {
    module.CATEGORY.cwe: module.CATEGORY
    for module in (sql, command, path, xss, redirect, ssrf, evaluation, deserialization)
}
TEMPLATE_VERSION = 1
