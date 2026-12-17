"""The ``corpus`` command.

Results go to standard output; progress, notes and errors go to standard error, so ``--json``
output can be piped without filtering.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from corpus import __version__
from corpus.adapters.metadata import export_metadata
from corpus.adapters.tree import export_tree
from corpus.exporters.base import ExportError
from corpus.exporters.jsonl import export_jsonl
from corpus.exporters.manifest import MANIFEST_FILE, build_manifest, write_manifest
from corpus.generators.frameworks import FRAMEWORKS
from corpus.generators.native import PROFILES
from corpus.generators.scenario import DIALECTS
from corpus.generators.scenario import space as scenario_space
from corpus.generators.scenario.catalog import CATALOG
from corpus.generators.scenario.transforms import RULES as SCENARIO_RULES
from corpus.generators.space import NothingToGenerate
from corpus.generators.templates import CATEGORIES
from corpus.generators.transforms.rules import RULES
from corpus.iac.export import export_issues
from corpus.iac.export import export_tree as export_iac_tree
from corpus.iac.generate import SuiteExists, write_suite
from corpus.iac.validate import suite_issues
from corpus.pipelines.config import (
    AXIS_FILTERS,
    GENERATORS,
    SUITES,
    ConfigError,
    RunConfig,
    load_suite,
)
from corpus.pipelines.files import UnsafePath
from corpus.pipelines.generate import OutputError, RunResult, generate, load_holdout_key
from corpus.pipelines.layout import Layout, NotACorpus
from corpus.pipelines.progress import Progress
from corpus.pipelines.source import UnsupportedSource, open_source
from corpus.pipelines.stats import compute_stats, render
from corpus.schema.case import SPLITS
from corpus.validators.corpus import validate_corpus

EXIT_OK, EXIT_CHECK, EXIT_ERROR = 0, 1, 2
DEFAULT_OUT = "data/corpus"
EVERY_LANGUAGE = "all"


class CliError(Exception):
    """A problem to report to the user without a traceback."""


def out(text: str) -> None:
    print(text, flush=True)


def note(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def emit_json(value: Any) -> None:
    out(json.dumps(value, indent=2, sort_keys=True))


LANGUAGE_CHOICES = tuple(dict.fromkeys(("python", *PROFILES, *DIALECTS)))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="corpus",
        description="Generate, validate and export reproducible security test cases.",
    )
    parser.add_argument("--version", action="version", version=f"corpus {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="command")

    def common(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--json", action="store_true", help="print the result as JSON on stdout")
        sub.add_argument("-v", "--verbose", action="store_true", help="print details on stderr")

    listing = commands.add_parser("list", help="list weaknesses, frameworks, rules or suites")
    listing.add_argument(
        "what",
        nargs="?",
        default="all",
        choices=["all", "cwes", "frameworks", "rules", "suites", "splits"],
    )
    listing.add_argument("--language", choices=list(LANGUAGE_CHOICES), default="python")
    listing.add_argument("--generator", choices=GENERATORS, default="classic")
    common(listing)

    gen = commands.add_parser("generate", help="generate a corpus into a directory")
    gen.add_argument("--out", default=DEFAULT_OUT, help=f"output directory (default {DEFAULT_OUT})")
    gen.add_argument("--suite", default="default", help="built-in suite name or a TOML file")
    gen.add_argument(
        "--language",
        choices=[*LANGUAGE_CHOICES, EVERY_LANGUAGE],
        help="language to generate; all writes one corpus per language under --out",
    )
    gen.add_argument("--generator", choices=GENERATORS, help="generator (default: classic)")
    for axis in AXIS_FILTERS:
        name = axis.removesuffix("s")
        gen.add_argument(
            f"--{name}", action="append", dest=axis, help=f"limit a scenario {name}; repeatable"
        )
    gen.add_argument("--framework", action="append", help="limit to a framework; repeatable")
    gen.add_argument("--cwe", action="append", help="limit to a weakness, e.g. CWE-89; repeatable")
    gen.add_argument("--seed", type=int, help="seed of the generation")
    gen.add_argument("--limit", type=int, help="number of units (pairs with their derived cases)")
    gen.add_argument("--derive", type=int, help="derived cases per base case")
    gen.add_argument("--shard-units", type=int, help="units per shard and checkpoint")
    gen.add_argument("--workers", type=int, default=1, help="worker processes (default 1)")
    gen.add_argument("--resume", action="store_true", help="continue an interrupted run")
    gen.add_argument("--force", action="store_true", help="replace an existing corpus directory")
    gen.add_argument("--dry-run", action="store_true", help="generate and count, write nothing")
    gen.add_argument("--holdout-ratio", type=float, help="share of groups held out (needs a key)")
    gen.add_argument("--holdout-key-file", type=Path, help="file with the secret holdout key")
    gen.add_argument("-q", "--quiet", action="store_true", help="no progress on stderr")
    common(gen)

    val = commands.add_parser("validate", help="check a corpus, an export or a .jsonl file")
    val.add_argument("path", type=Path)
    val.add_argument("--include-holdout", action="store_true", help="read holdout shards too")
    common(val)

    stats = commands.add_parser("stats", help="counts and coverage of a corpus")
    stats.add_argument("path", type=Path)
    stats.add_argument("--include-holdout", action="store_true")
    common(stats)

    exp = commands.add_parser("export", help="export a corpus")
    exp.add_argument("path", type=Path, help="corpus directory")
    exp.add_argument("--out", type=Path, required=True)
    exp.add_argument(
        "--format",
        choices=["jsonl", "tree", "metadata"],
        default="jsonl",
        help="export layout; metadata is the evaluation metadata, never given to a tool",
    )
    exp.add_argument("--split", action="append", choices=SPLITS, help="only this split")
    exp.add_argument("--include-holdout", action="store_true")
    exp.add_argument("--force", action="store_true", help="replace an earlier export")
    common(exp)

    man = commands.add_parser("manifest", help="write manifest.json into a corpus directory")
    man.add_argument("path", type=Path)
    common(man)

    iac = commands.add_parser("iac", help="fixtures of infrastructure and configuration files")
    actions = iac.add_subparsers(dest="action", required=True, metavar="action")
    write = actions.add_parser("generate", help="write the suite into a new directory")
    write.add_argument("--out", type=Path, required=True)
    common(write)
    tree = actions.add_parser("export", help="write the suite as a tree with expectations apart")
    tree.add_argument("--out", type=Path, required=True)
    common(tree)
    check = actions.add_parser("validate", help="check a written suite or tree export")
    check.add_argument("path", type=Path)
    common(check)
    return parser


# ----------------------------------------------------------------------------- commands


def cmd_iac(args: argparse.Namespace) -> int:
    if args.action == "generate":
        try:
            manifest = write_suite(args.out)
        except SuiteExists as error:
            raise CliError(str(error)) from error
        if args.json:
            emit_json(manifest)
        else:
            out(f"cases {manifest['cases']}, written to {args.out}")
        return EXIT_OK
    if args.action == "export":
        try:
            manifest = export_iac_tree(args.out)
        except FileExistsError as error:
            raise CliError(str(error)) from error
        if args.json:
            emit_json(manifest)
        else:
            counts = manifest["counts"]
            out(
                f"cases {counts['cases']}, digest {manifest['files_digest']}, written to {args.out}"
            )
        return EXIT_OK
    is_export = (args.path / "index.jsonl").exists()
    issues = export_issues(args.path) if is_export else suite_issues(args.path)
    if args.json:
        emit_json({"problems": [{"code": i.code, "message": i.message} for i in issues]})
    else:
        for issue in issues:
            out(str(issue))
        out(f"problems {len(issues)}")
    return EXIT_CHECK if issues else EXIT_OK


def cmd_list(args: argparse.Namespace) -> int:
    data = {
        "cwes": {cwe: category.name for cwe, category in CATEGORIES.items()},
        "frameworks": {name: sorted(fw.channels) for name, fw in FRAMEWORKS.items()},
        "rules": {name: rule.summary for name, rule in RULES.items()},
        "suites": sorted(p.stem for p in SUITES.glob("*.toml")),
        "splits": list(SPLITS),
    }
    if profile := PROFILES.get(args.language):
        data["cwes"] = {cwe: CATEGORIES[cwe].name for cwe in profile.sinks}
        data["frameworks"] = {fw: ["argv" if fw == "none" else "query"] for fw in profile.frames}
        data["rules"] = profile.transforms
    classic = args.language in ("python", *PROFILES)
    if args.generator == "scenario" or not classic:
        axes = scenario_space.known(args.language)
        data["cwes"] = {c: CATALOG[c].category for c in scenario_space.cwes_of(args.language)}
        data["frameworks"] = {
            name: sorted(fw.channels) for name, fw in DIALECTS[args.language].frameworks.items()
        }
        data["rules"] = SCENARIO_RULES
        if args.what == "all":
            data.update({k: list(axes[k]) for k in ("flows", "controls", "techniques", "layouts")})
    if args.what != "all":
        data = {args.what: data[args.what]}
    if args.json:
        emit_json(data)
        return EXIT_OK
    for name, value in data.items():
        out(f"{name}:")
        if isinstance(value, dict):
            for key, item in value.items():
                out(f"  {key}: {', '.join(item) if isinstance(item, list) else item}")
        else:
            out("  " + ", ".join(value))
    return EXIT_OK


def build_config(args: argparse.Namespace) -> RunConfig:
    config = load_suite(args.suite)
    overrides: dict[str, Any] = {
        "language": args.language,
        "seed": args.seed,
        "limit": args.limit,
        "derive": args.derive,
        "shard_units": args.shard_units,
        "holdout_ratio": args.holdout_ratio,
        "generator": args.generator,
    }
    for axis in AXIS_FILTERS:
        if getattr(args, axis):
            overrides[axis] = getattr(args, axis)
    if args.framework:
        overrides["frameworks"] = args.framework
    if args.cwe:
        overrides["cwes"] = args.cwe
    return config.with_overrides(**overrides)


def result_dict(result: RunResult, out_dir: str) -> dict[str, Any]:
    duplicates = sum(n for k, n in result.rejected.items() if k.startswith("duplicate-"))
    return {
        "out": out_dir,
        "dry_run": result.dry_run,
        "config_hash": result.config_hash,
        "units_attempted": result.units,
        "units_accepted": result.units_accepted,
        "cases_generated": result.cases_generated,
        "cases_written": result.cases_written,
        "holdout_cases": result.holdout_cases,
        "duplicates": duplicates,
        "rejected": dict(sorted(result.rejected.items())),
        "shards": result.shards,
        "shards_reused": result.shards_reused,
        "seconds": round(result.seconds, 3),
    }


def cmd_generate(args: argparse.Namespace) -> int:
    if args.language != EVERY_LANGUAGE:
        return generate_one(args, None)
    # One corpus per language, side by side. Every configuration is checked before any run.
    runs, skipped = {}, []
    for language in sorted(DIALECTS):
        one = argparse.Namespace(**vars(args))
        one.language, one.out = language, str(Path(args.out) / language)
        try:
            build_config(one)
        except ConfigError as error:
            if not isinstance(error.__cause__, NothingToGenerate):
                raise
            skipped.append(language)
            continue
        runs[language] = one
    if not runs:
        raise ConfigError("no language has a case for this selection")
    summaries: dict[str, Any] = {}
    for language, one in runs.items():
        if not args.json:
            out(f"# {language}")
        generate_one(one, summaries if args.json else None)
    if args.json:
        emit_json({"languages": summaries, "skipped": skipped})
    elif skipped:
        out(f"nothing to generate for: {', '.join(skipped)}")
    return EXIT_OK


def generate_one(args: argparse.Namespace, collect: dict[str, Any] | None) -> int:
    config = build_config(args)
    key = None
    if args.holdout_key_file:
        key = load_holdout_key(args.holdout_key_file)
    progress = Progress(config.limit, enabled=not args.quiet)
    if args.verbose:
        note(f"configuration {json.dumps(config.to_dict(), sort_keys=True)}")
    result = generate(
        config,
        Path(args.out),
        workers=args.workers,
        resume=args.resume,
        force=args.force,
        dry_run=args.dry_run,
        holdout_key=key,
        progress=progress,
    )
    summary = result_dict(result, args.out)
    if collect is not None:
        collect[args.language] = summary
        return EXIT_OK
    if args.json:
        emit_json(summary)
        return EXIT_OK
    where = "nothing written (dry run)" if args.dry_run else f"written to {args.out}"
    out(f"units attempted {summary['units_attempted']}, accepted {summary['units_accepted']}")
    out(f"cases generated {summary['cases_generated']}, kept {summary['cases_written']}")
    out(f"duplicates {summary['duplicates']}, rejected {sum(result.rejected.values())}")
    for reason, count in sorted(result.rejected.items()):
        out(f"  {reason}: {count}")
    out(f"time {summary['seconds']}s, shards {result.shards} (reused {result.shards_reused})")
    out(where)
    return EXIT_OK


def cmd_validate(args: argparse.Namespace) -> int:
    source = open_source(args.path, include_holdout=args.include_holdout)
    report = validate_corpus(source.open_cases, allow_holdout=args.include_holdout)
    summary = report.to_dict()
    summary["incomplete"] = source.problems
    summary["source"] = source.kind
    ok = report.ok and not source.problems
    if args.json:
        emit_json(summary)
        return EXIT_OK if ok else EXIT_CHECK
    for problem in source.problems:
        out(f"incomplete: {problem}")
    for item in report.problems:
        out(f"{item.case_id}: {item.issue}")
    if summary["problems_truncated"]:
        out(f"... more problems; counts by code: {dict(sorted(report.by_code.items()))}")
    out(f"cases {report.total}, valid {report.valid}, rejected {report.rejected}")
    out(
        "checks: "
        + ", ".join(f"{name} {entry['cases']}" for name, entry in report.checks().items())
        + " (cases with findings)"
    )
    out("reading: " + ", ".join(f"{name} {count}" for name, count in report.reading.items()))
    return EXIT_OK if ok else EXIT_CHECK


def cmd_stats(args: argparse.Namespace) -> int:
    source = open_source(args.path, include_holdout=args.include_holdout)
    for problem in source.problems:
        note(f"warning: {problem}")
    stats = compute_stats(source.open_cases())
    if args.json:
        emit_json(stats)
    else:
        out(render(stats))
    return EXIT_OK


def cmd_export(args: argparse.Namespace) -> int:
    layout = Layout(args.path)
    if not layout.is_corpus():
        raise NotACorpus(f"{args.path} has no run.json; export reads a corpus directory")
    export = {"tree": export_tree, "metadata": export_metadata}.get(args.format, export_jsonl)
    manifest = export(
        layout,
        args.out,
        splits=tuple(args.split) if args.split else None,
        include_holdout=args.include_holdout,
        force=args.force,
    )
    if args.json:
        emit_json(manifest)
    else:
        counts = manifest["counts"]
        out(f"exported {counts['cases']} cases ({args.format}) to {args.out}")
        out(f"splits {manifest['splits']}, files {len(manifest['files'])}")
    return EXIT_OK


def cmd_manifest(args: argparse.Namespace) -> int:
    layout = Layout(args.path)
    problems = layout.problems()
    if problems:
        raise CliError(f"{args.path} is not a complete corpus: {problems[0]}")
    files = [
        {
            "path": f"shards/shard-{shard.index:05d}.jsonl",
            "sha256": shard.sha256,
            "bytes": shard.bytes,
            "cases": shard.cases,
        }
        for shard in layout.shard_files()
    ]
    manifest = build_manifest(
        layout,
        kind="corpus",
        format="shards",
        stats=compute_stats(layout.iter_cases()),
        files=files,
    )
    write_manifest(args.path / MANIFEST_FILE, manifest)
    if args.json:
        emit_json(manifest)
    else:
        out(f"wrote {args.path / MANIFEST_FILE} ({manifest['counts']['cases']} cases)")
    return EXIT_OK


COMMANDS = {
    "iac": cmd_iac,
    "list": cmd_list,
    "generate": cmd_generate,
    "validate": cmd_validate,
    "stats": cmd_stats,
    "export": cmd_export,
    "manifest": cmd_manifest,
}
ERRORS = (
    CliError,
    ConfigError,
    OutputError,
    ExportError,
    NotACorpus,
    UnsupportedSource,
    UnsafePath,
    OSError,
)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if args.command is None:
        parser.print_help()
        return EXIT_OK
    try:
        return COMMANDS[args.command](args)
    except ERRORS as error:
        note(f"error: {error}")
        return EXIT_ERROR
    except KeyboardInterrupt:
        note("interrupted; a generation run can be continued with --resume")
        return 130
