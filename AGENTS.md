# AGENTS.md

Instructions for AI coding agents working in this repository. Humans: read
[CONTRIBUTING.md](CONTRIBUTING.md), which this file builds on. If the two disagree,
CONTRIBUTING.md wins; if a user's request disagrees with this file, the user wins.

## Project

Lafke corpus generates, validates, manages and exports reproducible security test cases for
static analysis and vulnerability detection tools. It is a Python CLI (`corpus`) and library.
Pre-0.1, Python 3.13, no GPU, no network, no LLM.

It is not tied to one tool. Lafke engine is one consumer; any SAST tool can read the exports.

| Repository | Responsibility |
| --- | --- |
| lafke/corpus (this one) | Generate, validate, manage and distribute evaluation test cases. |
| lafke/benchmarks | Run tools on corpora, measure, score and compare. |
| lafke/engine | Static analysis, dataflow analysis, vulnerability detection. |
| lafke/lafke | The user-facing CLI. |

Do not implement scoring here, and do not implement analysis here. Training datasets, and
deterministic reasoning and symbolic execution, are outside this repository. Evaluation data
and training data must never mix.

Brand rules come from the Lafke brand guidelines, which are the source of truth. Do not
redefine them here. This file applies them: see [Rules](#rules).

## Layout

- `corpus/`: the Python package.
  - `parsers.py`: local Tree-sitter grammars. `semantics.py`: declared names and the
    `semantic-1` structure hash.
  - `generators/native/`: single-file language profiles, paired sinks and transformations.
    `validators/native.py` reconstructs these cases. Use `corpus list --language typescript`.
  - `generators/scenario/`: the composable generator. A language is a module in `languages/`,
    extra sinks are a module in `weaknesses/`, and `catalog.py` states each weakness.
    `validators/scenario.py` checks its cases.
  - `iac/`: configuration fixtures, a corpus of their own (`corpus iac`).
  - `schema/`: JSON Schemas (`case.schema.json`, `manifest.schema.json`) and helpers.
  - `generators/`: seeded random streams (`rng.py`), the case space (`space.py`, `spec.py`),
    split assignment (`splits.py`), one unit of generation (`unit.py`), `templates/` (one module
    per weakness), and `transforms/` (`base.py` framework, `rules.py`, `chain.py`).
    `frameworks.py` holds the Flask, Django, FastAPI and command line scaffolds.
  - `validators/`: per-case checks (`record.py`, `paths.py`, `syntax.py`, `secrets.py`,
    `hints.py`, `realization.py`), the scenario checks (`scenario.py`, `static.py`, and
    `reading.py`, an independent reader that does not use the generator's tables), the check that
    a label is not in what a tool reads (`leakage.py`) and the whole-corpus check (`corpus.py`).
  - `pipelines/`: configuration (`config.py`), generation with shards, checkpoints and resume
    (`generate.py`, `layout.py`, `dedupe.py`, `files.py`), progress, statistics, and reading a
    corpus or export back (`source.py`).
  - `exporters/`: JSONL export and manifests. `adapters/`: layouts for other tools (`tree.py`)
    and the evaluation metadata (`metadata.py`), which is never part of a tree export.
  - `suites/`: suite definitions (TOML).
  - `cli.py`: the `corpus` command.
- `tests/`: unit, integration and property-based tests. `tests/benchmarks/` holds performance
  measurements of the product, run by hand; pytest does not collect them.
- `samples/`: a few generated cases and the suite that makes them, committed for documentation
  and regression. Nothing else generated is committed.
- `scripts/`: development tools, in Go (`corpus.go`). `docs/`: design and data
  documentation.
- `data/`: generated corpora. Ignored by Git.

## Commands

Run these from the repository root. CI runs the same checks.

```bash
uv sync --locked
uv run ruff format --check
uv run ruff check
uv run pytest
uv run python -m tests.benchmarks.bench_dedupe   # when the duplicate index changed
go run scripts/corpus.go smoke   # when generation, export or the CLI changed
go run scripts/corpus.go samples   # when an intended generator change moves samples/cases.jsonl
```

Tests marked `integration` use the real `lafke` CLI and engine and are skipped when they are not
installed. Say so in your report when you could not run them.

`tests/test_compatibility.py` pins the output of the existing suites. Lafke benchmarks pins
`default`: change a pin only for an intended change, and say so.

## Rules

- Write the name `Lafke corpus` in prose: capital L, the rest lowercase. Never `Lafke Corpus`.
  Technical identifiers are lowercase: `lafke/corpus`, `lafke-corpus`, `corpus`.
- The first heading of `README.md` is `# Lafke corpus`. Never use the slug as a title.
- Write plain, factual English. No hype and no unsupported security claims.
- Code, comments, documentation, commit messages and everything published to GitHub are in
  English.
- Write the test of a behavior before implementing it.
- Use one commit per logical change, with the tests it needs. Every commit must work on its own.
- Every commit message follows Conventional Commits, is all lowercase, and is 30 to 55 characters
  long, counting the whole subject line (e.g. `feat(schema): define versioned corpus records`).
  Subject only, no body. Check the length before committing.
- Run formatting, lint and tests before committing. Never report a check as passing if you did
  not run it.
- Do not push, tag, release or force push without an explicit instruction.
- Never derive a label from the output of a static analysis tool. Tool results are
  observations, stored apart from expectations.
- A case whose label is unknown is `unknown`, never `safe`. `safe` means the targeted weakness
  is absent at the evaluated locations, not that the program has no vulnerability.
- Record `human-reviewed` only when a person reviewed the case. Never set it from code.
- Keep provenance, transformation rules, license and generation parameters traceable in every
  case. The same configuration and seed must produce the same output.
- Do not add a transformation only to raise the case count. A transformation needs stated
  preconditions, preserved properties, and a reason that it keeps the label.
- Never edit a holdout expectation to match an analysis result. Never commit holdout data or
  its key.
- Never commit generated corpora. They go under `data/`, which Git ignores.
- Never store secrets, credentials or real customer data.
- Never copy private Lafke repository code, rules, internal documents or undisclosed
  vulnerability details. Everything here is public.
- Never execute, import, build or install the code of a case. Parse it only.
- Do not claim compatibility with a tool or benchmark runner that has not been run on the data.
- The license is Apache-2.0 (`LICENSE`, `DEFAULT_LICENSE` in `corpus/schema/case.py`). Do not
  change it, and do not add restrictions to it, such as limits on AI training or other use.
- Third-party material keeps its original license and must be listed in `provenance.sources`.
  The Apache-2.0 license does not grant Lafke trademarks.

## Data quality

- A label has a basis (`construction`, `preserved-by-transformation` or `undetermined`),
  recorded apart from syntax checks, structure checks and review status. They are independent.
- Syntax validity does not show that a case has the intended security property.
- Names, paths, ids and comments must not reveal the label.
- Contrast pairs differ only in what decides the weakness.
- Splits (`development`, `regression`, `evaluation`, `holdout`) are assigned per group. A pair
  and its derived cases never straddle splits. A published corpus is not a held-out
  evaluation.
- Duplicates are rejected by content hash and by normalized AST hash. Identifier-only changes
  are not new cases.
- Scores on `development` or `regression` are not independent results.

## Before you commit

1. Run the commands under [Commands](#commands) that apply. Fix everything they report.
2. Check the subject length: `printf '%s' "<subject>" | wc -c` must print 30 to 55.
3. Check `git status`: no generated data, no secrets, no unrelated change.
4. If a check cannot run (no network, missing tool), say so in your final message.
5. Update this file, `README.md` and `docs/` when the layout, a command or a rule changed.

## Development scripts

Use Go and prefer its standard library for new development, build, test, evaluation,
audit and release tools. Keep complex logic in Go. Run gofmt, go vet and go test.
Use POSIX sh for public installers and bootstrap steps before Go is available.
Limit Bash to host-specific operations or features POSIX sh cannot provide.
Keep shell launchers thin. Do not add Python scripts, or Python inside shell scripts and workflows.
Avoid other languages for development tools.
Reserve Rust for the engine, reasoning and Rust-specific verification. Product code,
its tests and runtime-specific probes keep their native language. Document the
reason and scope of any exception. Keep existing release and security checks intact.

`scripts/` holds no Python. Use Go 1.26 or newer for scripts/corpus.go. Product tests and
measurements, such as `tests/benchmarks/`, are Python.
