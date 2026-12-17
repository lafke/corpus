"""Checks that compare cases: duplicates, pairs, lineage, splits and holdout.

The check streams: the cases are read twice and only small records are kept. The first pass
collects identifiers and the parents that derived cases name; the second checks each case. A
parent is kept in memory only until its last derived case has been replayed.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from corpus.generators.assemble import Program
from corpus.generators.native import PROFILES
from corpus.generators.scenario.transforms import apply as apply_scenario
from corpus.generators.transforms.base import NotApplicable
from corpus.generators.transforms.chain import replay
from corpus.hashing import scoped_hash
from corpus.schema.case import DEFAULT_LICENSE
from corpus.validators import Issue
from corpus.validators.reading import reading_verdict
from corpus.validators.realization import structure_issues
from corpus.validators.record import case_issues

MAX_PROBLEMS = 200


@dataclass
class Problem:
    case_id: str
    issue: Issue


#: The independent checks of a case and the issue codes of each. Other codes are integrity.
CHECKS = {
    "syntax": ("syntax",),
    "structure": ("structure", "module", "manifest", "entrypoint", "location", "scope"),
    "label_realization": ("label-realization", "label-feature", "expected-location", "reading"),
    "replay": ("replay",),
    "provenance": ("provenance",),
    "integrity": (),
}
_CHECK_OF = {code: name for name, codes in CHECKS.items() for code in codes}
REVIEW_STATUSES = ("unreviewed", "human-reviewed", "human-rejected")
#: What the independent reader says of a case; ``not_read`` is a case it does not apply to.
READING_VERDICTS = ("confirmed", "unconfirmed", "contradicted", "not_read")


@dataclass
class Report:
    """The outcome of validating a corpus. ``problems`` lists at most ``MAX_PROBLEMS`` findings."""

    total: int = 0
    rejected: int = 0
    by_code: Counter[str] = field(default_factory=Counter)
    problems: list[Problem] = field(default_factory=list)
    #: Cases with at least one finding, by check.
    cases_by_check: Counter[str] = field(default_factory=Counter)
    #: How far the independent reading of scenario cases confirmed their labels.
    reading: Counter[str] = field(default_factory=Counter)
    #: What people recorded. No check sets or changes it.
    human_review: Counter[str] = field(default_factory=Counter)

    def checks(self) -> dict[str, dict[str, int]]:
        findings: Counter[str] = Counter()
        for code, count in self.by_code.items():
            findings[_CHECK_OF.get(code, "integrity")] += count
        return {n: {"findings": findings[n], "cases": self.cases_by_check[n]} for n in CHECKS}

    def count_checks(self, issues: list[Issue]) -> None:
        self.cases_by_check.update({_CHECK_OF.get(i.code, "integrity") for i in issues})

    @property
    def valid(self) -> int:
        return self.total - self.rejected

    @property
    def ok(self) -> bool:
        return self.rejected == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "valid": self.valid,
            "rejected": self.rejected,
            "by_code": dict(sorted(self.by_code.items())),
            "checks": self.checks(),
            "human_review": {s: self.human_review[s] for s in REVIEW_STATUSES},
            "reading": {k: self.reading[k] for k in READING_VERDICTS},
            "problems": [
                {"case": p.case_id, "code": p.issue.code, "message": p.issue.message}
                for p in self.problems
            ],
            "problems_truncated": sum(self.by_code.values()) > len(self.problems),
        }


@dataclass
class _Meta:
    """What the corpus checks keep about a case after it has been read."""

    status: str
    cwe: str
    framework: str
    language: str
    split: str
    group: str
    pair: str | None
    parent: str | None
    method: str


class Checker:
    """Corpus-level state. Feed every case to ``scan``, then every case again to ``check``."""

    def __init__(
        self,
        *,
        expected_license: str = DEFAULT_LICENSE,
        allow_holdout: bool = False,
        require_verified: bool = True,
        replay_derived: bool = True,
    ) -> None:
        self.expected_license = expected_license
        self.allow_holdout = allow_holdout
        self.require_verified = require_verified
        self.replay_derived = replay_derived
        self.meta: dict[str, _Meta] = {}
        self.children: Counter[str] = Counter()
        self.by_pair: dict[str, list[tuple[str, _Meta]]] = {}
        self.repeated_ids: set[str] = set()
        # second pass
        self.seen_ids: set[str] = set()
        self.seen_content: dict[str, str] = {}
        self.seen_structure: dict[str, tuple[str, str]] = {}
        self.program_split: dict[str, tuple[str, str]] = {}
        self.parents: dict[str, Program] = {}
        self.waiting: dict[str, list[dict[str, Any]]] = {}
        self.group_split: dict[str, str] = {}
        self.pair_group: dict[str, str] = {}
        self.unit_group: dict[str, str] = {}

    # ------------------------------------------------------------------------- first pass

    def scan(self, case: dict[str, Any]) -> None:
        try:
            case_id = case["id"]
            meta = _Meta(
                status=case["expected"]["status"],
                cwe=case["cwe"],
                framework=case["framework"],
                language=case["language"],
                split=case["split"],
                group=case["split_group"],
                pair=case["pair_id"],
                parent=case["parent_id"],
                method=case["generation_method"],
            )
        except (KeyError, TypeError):
            return  # the record check reports it in the second pass
        if case_id in self.meta:
            self.repeated_ids.add(case_id)
            return
        self.meta[case_id] = meta
        if meta.pair is not None:
            self.by_pair.setdefault(meta.pair, []).append((case_id, meta))
        if meta.parent is not None:
            self.children[meta.parent] += 1

    # ------------------------------------------------------------------------ second pass

    def check(self, case: dict[str, Any]) -> list[Issue]:
        """Every problem of ``case``: its own record, then its relation to the other cases."""
        issues = case_issues(
            case, expected_license=self.expected_license, require_verified=self.require_verified
        )
        if any(issue.code == "schema" for issue in issues):
            return issues
        issues += structure_issues(case)
        issues += self._relations(case)
        return issues

    def _relations(self, case: dict[str, Any]) -> list[Issue]:
        issues: list[Issue] = []
        case_id = case["id"]
        if case_id in self.seen_ids:
            return [Issue("duplicate-id", f"{case_id} appears more than once")]
        self.seen_ids.add(case_id)

        first = self.seen_content.setdefault(scoped_hash(case, "content_hash"), case_id)
        if first != case_id:
            issues.append(Issue("duplicate-content", f"same files as {first}"))
        # the same files in two splits leak, whatever weakness each is judged for
        home = self.program_split.setdefault(case["content_hash"], (case["split"], case_id))
        if home[0] != case["split"]:
            issues.append(Issue("split", f"same files as {home[1]} in the {home[0]} split"))
        key = scoped_hash(case, "structure_hash")
        seen = self.seen_structure.setdefault(key, (case_id, case["expected"]["status"]))
        if seen[0] != case_id:
            issues.append(Issue("duplicate-structure", f"same structure as {seen[0]}"))
            if seen[1] != case["expected"]["status"]:
                issues.append(
                    Issue("label-conflict", f"same structure as {seen[0]} with another label")
                )

        if case["split"] == "holdout" and not self.allow_holdout:
            issues.append(Issue("holdout", "holdout cases must not be part of a public corpus"))
        issues += self._split_issues(case)
        issues += self._pair_issues(case)
        issues += self._lineage_issues(case)
        return issues

    def _split_issues(self, case: dict[str, Any]) -> list[Issue]:
        issues = []
        group, split = case["split_group"], case["split"]
        if self.group_split.setdefault(group, split) != split:
            issues.append(Issue("split", f"group {group} is spread over several splits"))
        unit = case["provenance"]["unit"]
        if self.unit_group.setdefault(unit, group) != group:
            issues.append(Issue("split", f"unit {unit} is spread over several groups"))
        pair = case["pair_id"]
        if pair is not None and self.pair_group.setdefault(pair, group) != group:
            issues.append(Issue("split", f"pair {pair} is spread over several groups"))
        return issues

    def _pair_issues(self, case: dict[str, Any]) -> list[Issue]:
        pair = case["pair_id"]
        if pair is None or case["generation_method"] != "template":
            return []
        issues = []
        mates = [
            (other, m)
            for other, m in self.by_pair.get(pair, [])
            if other != case["id"] and m.method == "template"
        ]
        for other, member in mates:
            if member.status == case["expected"]["status"]:
                issues.append(Issue("pair", f"{other} has the same label in pair {pair}"))
            if (member.cwe, member.framework, member.language) != (
                case["cwe"],
                case["framework"],
                case["language"],
            ):
                issues.append(Issue("pair", f"{other} differs in weakness or framework"))
        if len(mates) > 1:
            issues.append(Issue("pair", f"pair {pair} has more than two base cases"))
        return issues

    def _lineage_issues(self, case: dict[str, Any]) -> list[Issue]:
        case_id = case["id"]
        issues: list[Issue] = []
        if case["generation_method"] == "template" and self.children[case_id]:
            self.parents[case_id] = Program.from_case(case)
            for child in self.waiting.pop(case_id, []):
                issues += [
                    Issue(i.code, f"{child['id']}: {i.message}")
                    for i in self._replay(child, self.parents[case_id])
                ]
                self._release(case_id)
        parent_id = case["parent_id"]
        if parent_id is None:
            return issues
        parent = self.meta.get(parent_id)
        if parent is None:
            return [*issues, Issue("lineage", f"parent {parent_id} is not in the corpus")]
        if parent.method != "template":
            issues.append(Issue("lineage", "a derived case must descend from a template case"))
        mismatched = [
            name
            for name, mine, theirs in (
                ("label", case["expected"]["status"], parent.status),
                ("pair", case["pair_id"], parent.pair),
                ("split", case["split"], parent.split),
                ("split group", case["split_group"], parent.group),
                ("weakness", case["cwe"], parent.cwe),
                ("framework", case["framework"], parent.framework),
            )
            if mine != theirs
        ]
        if mismatched:
            issues.append(Issue("lineage", f"differs from the parent in {', '.join(mismatched)}"))
        if self.replay_derived:
            if parent_id in self.parents:
                issues += self._replay(case, self.parents[parent_id])
                self._release(parent_id)
            else:
                self.waiting.setdefault(parent_id, []).append(case)
        return issues

    def _release(self, parent_id: str) -> None:
        self.children[parent_id] -= 1
        if self.children[parent_id] <= 0:
            self.parents.pop(parent_id, None)

    def _replay(self, case: dict[str, Any], parent: Program) -> list[Issue]:
        try:
            if case["features"].get("hash_scheme"):
                result = parent
                for step in case["transformations"]:
                    result = apply_scenario(result, step, case["language"])
            elif profile := PROFILES.get(case["language"]):
                (step,) = case["transformations"]
                result = profile.transform(parent, step)
            else:
                result = replay(parent, case["transformations"])
        except (NotApplicable, KeyError, ValueError, IndexError, StopIteration) as error:
            return [Issue("replay", f"the recorded transformations do not apply: {error}")]
        mine = Program.from_case(case)
        if result.files != mine.files:
            return [Issue("replay", "the files differ from replaying the transformations")]
        if result.locations != mine.locations or result.entrypoints != mine.entrypoints:
            return [Issue("replay", "locations or entrypoints differ from the replay")]
        return []

    def unresolved(self) -> list[Problem]:
        """Derived cases whose parent never appeared in the second pass."""
        return [
            Problem(child["id"], Issue("lineage", f"parent {parent_id} was never read"))
            for parent_id, children in self.waiting.items()
            for child in children
        ]


def validate_corpus(
    open_cases: Callable[[], Iterable[dict[str, Any]]],
    *,
    max_problems: int = MAX_PROBLEMS,
    **options: Any,
) -> Report:
    """Validate every case of a corpus. ``open_cases`` returns a fresh iterator each time."""
    checker = Checker(**options)
    for case in open_cases():
        checker.scan(case)
    report = Report()

    def record(case_id: str, issues: list[Issue]) -> None:
        report.rejected += 1
        report.count_checks(issues)
        for issue in issues:
            report.by_code[issue.code] += 1
            if len(report.problems) < max_problems:
                report.problems.append(Problem(case_id, issue))

    for case in open_cases():
        report.total += 1
        report.human_review[case.get("review_status")] += 1
        report.reading[reading_verdict(case)] += 1
        issues = checker.check(case)
        if issues:
            record(str(case.get("id", "?")), issues)
    for problem in checker.unresolved():
        report.count_checks([problem.issue])
        report.by_code[problem.issue.code] += 1
        if len(report.problems) < max_problems:
            report.problems.append(problem)
        report.rejected += 1
    return report
