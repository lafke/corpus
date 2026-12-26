# Lafke corpus

Lafke corpus generates, validates, manages and exports reproducible security test cases for
static analysis (SAST) and vulnerability detection tools. It is a Python command line tool
(`corpus`) and library. It needs no GPU, no network and no language model.

It is not tied to one tool. The Lafke engine is one consumer; any SAST tool can read the exports.
Scoring a tool and analyzing code are done elsewhere: see [Scope](#scope).

Status: version 0.1.0. Python is the default language. Licensed under Apache-2.0; see
[License](#license).

## What a case is

A case is a small source example (one or more files) with an expectation:

- `vulnerable`: the targeted weakness is present at the recorded location.
- `safe`: the targeted weakness is absent at the evaluated locations. It does not mean the
  program has no vulnerability.
- `unknown`: the label is not decided by the case. It is never counted as `safe`.

Cases come in contrast pairs that differ only in what decides the weakness, plus cases derived
from them by label-preserving transformations. Every case records its generator, seed, parent,
transformations, provenance and license. Expectations are labels fixed by construction; they are
never read from the output of an analysis tool.

## Quick start

Requires [uv](https://docs.astral.sh/uv/).

```bash
uv sync --locked
uv run corpus generate --out data/corpus      # the default suite
uv run corpus validate data/corpus
uv run corpus stats data/corpus
uv run corpus export data/corpus --out data/export
```

The default suite takes a few seconds and writes 1,008 cases from 160 units: 480 `vulnerable`,
480 `safe` and 48 `unknown`, of which 336 are written directly by templates and 672 are derived
by transformations. No case is marked human-reviewed. Generated data stays under `data/`, which
Git ignores.

Use `--language typescript` or `--language javascript` to select a Node family.
Use `--language go` for net/http, Gin, Echo and command line cases.
Use `--language php` for Laravel, Symfony and command line cases.
See [language coverage](docs/languages.md) for suites, counts and limitations.

`--generator scenario` composes input channels, data flows, control flows, hard negatives and
multi-file layouts. It is the only generator for Java, C#, Kotlin, Ruby and TSX.
See [the scenario generator and the purpose suites](docs/generation.md#scenario-generator).

## Commands

| Command | What it does |
| --- | --- |
| `corpus generate` | Generate a corpus into a directory, in shards with checkpoints. |
| `corpus validate PATH` | Check a corpus directory, a JSONL export or a `.jsonl` file. Exit code 1 on problems. |
| `corpus stats PATH` | Counts by label, category, split and state, and coverage of each axis. |
| `corpus export PATH --out DIR` | Write JSONL by split (`--format jsonl`) or a source tree with expectations apart (`--format tree`). |
| `corpus manifest PATH` | Write `manifest.json` for a corpus directory. |
| `corpus list` | List weaknesses, frameworks, transformation rules and suites. |
| `corpus iac generate\|validate` | Write and check the [configuration fixtures](docs/iac.md). |

Useful options of `generate`: `--language`, `--cwe`, `--framework`, `--seed`, `--limit` (units), `--workers`,
`--out`, `--resume`, `--force`, `--dry-run`, `--suite`, `--verbose`. Add `--json` to any command
to get machine-readable output on standard output; progress and errors go to standard error.

## Layout

```
corpus/
  schema/         JSON Schemas for cases and manifests
  generators/     seeded streams, the case space, templates/, transforms/
  validators/     per-case and whole-corpus checks
  pipelines/      generation, shards, resume, statistics
  exporters/      JSONL export and manifests
  adapters/       layouts for other tools
  suites/         suite definitions (TOML)
  iac/            configuration fixtures, apart from the source cases
  cli.py          the corpus command
tests/            unit, integration and property-based tests; benchmarks/ run by hand
samples/          a few generated cases, committed for documentation and regression
scripts/          smoke test and helpers, in Go
docs/             design and data documentation
```

## Scope

| Repository | Responsibility |
| --- | --- |
| Lafke corpus (this one) | Generate, validate, manage and distribute evaluation test cases. |
| Lafke benchmarks | Run tools on corpora, measure, score and compare. |
| Lafke engine | Static analysis, dataflow analysis, vulnerability detection. |
| Lafke | The user-facing CLI. |

This repository does not score tools and does not analyze code. Training data and symbolic
reasoning are out of scope, and evaluation data and training data must never mix. Nothing here
executes, imports or builds the code of a case: cases are only parsed.

## Documentation

[Architecture](docs/architecture.md), [generation](docs/generation.md),
[transformations](docs/transformations.md), [validation](docs/validation.md),
[schema](docs/schema.md), [reproducibility](docs/reproducibility.md),
[benchmarking](docs/benchmarking.md), [data governance](docs/data-governance.md),
[limitations](docs/limitations.md), [roadmap](docs/roadmap.md), and the
[data card](DATA_CARD.md).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). Report security issues as
described in [SECURITY.md](SECURITY.md).

## License

Lafke corpus is licensed under the [Apache License 2.0](LICENSE) (SPDX `Apache-2.0`). The license
covers the generator, the validators, the CLI, the documentation and the synthetic test cases this
project writes and publishes. Each case records `"license": "Apache-2.0"`, and manifests list the
licenses present.

- Third-party material keeps its original license. The templates here contain none. A source that
  is ever used must be listed in the `provenance.sources` of the cases it touches, with its own
  license.
- Apache-2.0 does not grant any right to Lafke trademarks (section 6 of the license). The Lafke
  name and logo are not licensed for use beyond describing the origin of the work.
- Private holdout data and its key are managed separately. They are not part of this repository
  or of any public export.
- The license adds no restriction on use, and none is intended. Keeping evaluation data out of
  training data is a data-governance rule of this project, described in
  [docs/data-governance.md](docs/data-governance.md), not a term of the license.

TypeScript, JavaScript, Go and PHP syntax checks use bundled grammar bindings. See [validation](docs/validation.md).
