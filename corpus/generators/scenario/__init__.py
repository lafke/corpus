"""Composable scenarios: flows, controls, contrast techniques and layouts over language dialects.

This generator is opt-in (``generator = "scenario"``) and independent of the classic ones, whose
output does not depend on anything here. A language is a module under ``languages``; a module
under ``weaknesses`` adds sinks for further weaknesses.
"""

from __future__ import annotations

import importlib
import pkgutil
from dataclasses import replace

from corpus.generators.scenario import languages, weaknesses
from corpus.generators.scenario.model import Dialect, Framework, Sink
from corpus.generators.scenario.values import with_values

SCENARIO_VERSION = 2


def _modules(package):
    for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda i: i.name):
        yield importlib.import_module(f"{package.__name__}.{info.name}")


def _load() -> dict[str, Dialect]:
    found = {m.DIALECT.language: m.DIALECT for m in _modules(languages)}
    for module in _modules(weaknesses):
        for language, sinks in getattr(module, "SINKS", {}).items():
            if language in found:
                found[language].sinks = {**found[language].sinks, **sinks}
        for language, by_framework in getattr(module, "FRAMEWORK_SINKS", {}).items():
            if language not in found:
                continue
            dialect = found[language]
            dialect.frameworks = {
                name: replace(fw, sinks={**fw.sinks, **by_framework.get(name, {})})
                for name, fw in dialect.frameworks.items()
            }
    for language, dialect in found.items():
        dialect.sinks = {c: with_values(language, c, s) for c, s in dialect.sinks.items()}
        dialect.frameworks = {
            name: replace(fw, sinks={c: with_values(language, c, s) for c, s in fw.sinks.items()})
            for name, fw in dialect.frameworks.items()
        }
    return found


DIALECTS = _load()
#: Weaknesses that need an HTTP request and response.
WEB_ONLY = frozenset(
    [
        "CWE-79",
        "CWE-601",
        "CWE-614",
        "CWE-1004",
        "CWE-352",
        "CWE-862",
        "CWE-863",
        "CWE-306",
        "CWE-501",
    ]
)


def sink_for(d: Dialect, framework: Framework, cwe: str) -> Sink | None:
    """The sink of ``cwe`` in ``framework``, or nothing when the pair makes no sense."""
    if cwe in WEB_ONLY and framework.kind != "http-handler":
        return None
    if cwe == "CWE-79" and framework.html:
        statement, api = framework.html
        escape = d.sinks.get(cwe)
        return escape and replace(
            escape,
            api=api,
            bad=statement.replace("{v}", escape.bad),
            good=statement.replace("{v}", escape.good),
            good_api="",
            responds=True,
        )
    if cwe == "CWE-601" and framework.redirect:
        statement, api = framework.redirect
        target = d.sinks.get(cwe)
        return target and replace(
            target,
            api=api,
            bad=statement.replace("{v}", target.bad),
            good=statement.replace("{v}", target.good),
            good_api="",
            responds=True,
        )
    if cwe in ("CWE-79", "CWE-601"):
        return None
    return framework.sinks.get(cwe) or d.sinks.get(cwe)


def weaknesses_of(d: Dialect) -> tuple[str, ...]:
    every = set(d.sinks).union(*(fw.sinks for fw in d.frameworks.values()))
    present = {c for c in every if any(sink_for(d, fw, c) for fw in d.frameworks.values())}
    return tuple(sorted(present, key=lambda c: int(c.split("-")[1])))
