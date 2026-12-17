# Generation

The generator is deterministic and uses no language model, no network and no system random
source. The same configuration and seed give the same bytes.

## The Python case space

A contrast pair is a point in a product of axes:

| Axis | Values |
| --- | --- |
| weakness | CWE-89 SQL injection, CWE-78 command injection, CWE-22 path traversal, CWE-79 cross-site scripting, CWE-601 open redirect, CWE-918 server-side request forgery, CWE-95 eval injection, CWE-502 insecure deserialization |
| framework | Flask, Django, FastAPI, command line program (`none`); a weakness supports a subset |
| input channel | 6 or 7 per framework (query argument, form field, header, cookie, JSON body, argv, environment, standard input, ...) |
| data flow | direct, local chain, container, class field, value helper, value helper in another module, sink helper, sink in another module |
| control flow | straight, truthy branch, length branch, loop, try/except |
| prelude | none, non-empty check, length limit, strip. None of them decides the weakness. |
| variant and safe kind | how the sink is written, and how the safe member removes the weakness |

At 0.1.0 the space has 328,960 pairs. `corpus list` shows the weaknesses, frameworks and rules.

## A unit

One spec produces a **unit**:

- a `vulnerable` case and a `safe` case that differ only in what decides the weakness. The safe
  member either mitigates the flow (parameter binding, escaping, an allow-list, a guard, ...) or
  replaces the input by a constant (the `constant-source` kind), so the sink is never reached by
  untrusted data;
- for roughly one unit in `unknown_every`, an `unknown` case that leaves out one part of the
  vulnerable program and names it in `features.unknown_reason` (see
  [Unknown cases](#unknown-cases));
- up to `derive` derived cases for each of those, made by [transformations](transformations.md).

Names, paths, ids and comments are drawn from neutral pools and checked so that they do not
reveal the label (`validators/hints.py`). Cases contain no payload and nothing that runs.

## Determinism

- Randomness comes from `DetRandom`, a BLAKE2b-based stream keyed by seed and labels, not from
  `random`. Streams for names, unknown cases and derivations are separate.
- The walk over the space is a keyed permutation with cycle walking, so any position is computed
  directly. Weaknesses are interleaved so a small `--limit` still covers all of them.
- Ids, hashes, file order and JSON key order are stable.

## Scaling

`--limit` counts units. Units are grouped in shards (`--shard-units`), each written atomically
and then checkpointed. The memory in use is a few shards plus the duplicate index (16 bytes per
hash). `--workers N` runs shards in parallel without changing the output; `--resume` continues
an interrupted run. See [reproducibility](reproducibility.md).

## Configuration

A suite is a TOML file; `corpus generate --suite default` uses `corpus/suites/default.toml`, and
`--suite path.toml` reads a file. Command line options override it.

| Key | Meaning |
| --- | --- |
| `language` | Defaults to `python`. See [language profiles](languages.md). |
| `cwes`, `frameworks` | Limit the space. Empty means all. |
| `seed` | Seed of the walk and of every random stream. |
| `limit` | Number of units. |
| `derive` | Derived cases per base case. |
| `unknown_every` | One unit in this many also has an `unknown` case. |
| `group_by` | `unit`, `family`, `framework`, `flow`, `layout` or `technique`; see [data governance](data-governance.md). |
| `ratios` | Shares of `development`, `regression` and `evaluation`. |
| `holdout_ratio` | Share of groups held out. Needs a key file. |
| `shard_units` | Units per shard. |
| `generator` | `classic` (default) or `scenario`. Languages that only the latter writes imply it. |
| `channels`, `flows`, `controls`, `techniques`, `layouts` | Limit an axis of the scenario generator. |

## Scenario generator

`--generator scenario` writes cases from independent parts. It does not change what the classic
generators write.

| Axis | Values |
| --- | --- |
| `channels` | `query`, `path`, `json`, `form`, `header`, `cookie`, `upload`, `env`, `argv`, `stdin`, `websocket` |
| `flows` | `direct`, local chains, reassignment, return values, several calls, recursion, collections, maps, object properties, class fields, dependency injection, closures, callbacks, asynchronous calls, promises, references, hooks, `sink-function`, and for TSX `child-component` (the sink is in a child component that gets the value as a prop) |
| `controls` | `straight`, `branch`, `nested-branch`, `switch`, `loop`, `early-return`, `exception`, `short-circuit` |
| `techniques` | `mitigation` and the hard negatives below |
| `layouts` | `single` file, `service` (two files), `layered` (handler, service, repository, settings and a dependency manifest), `pipeline` (`layered` with a middleware file that the value passes before the service), `reexport` (`layered` where the handler imports the service from a module that only re-exports it; Python, JavaScript and TypeScript) |

Not every value exists everywhere. A dialect defines a channel only where the framework reads
it, a flow only where the language has the construct, and a weakness only where a fixture can
state its condition. `corpus list --generator scenario --language go` shows what a language has. A requested channel that a language lacks is left out when the
language has another requested one.

A hard negative is a `safe` member that keeps the dangerous call in sight: the value is
overwritten, the call is unreachable, the data is trusted or validated, a sanitized value is
returned, an inner name shadows the input, another element of a list (`independent-element`) or
another field of an object (`independent-field`) is used, the branch is not taken, or the call
receives a constant. `decoy-sink` makes the same dangerous call twice, once with
a constant, so that only one of the two lines is a correct finding. `partial-validation` and `wrong-context` are `vulnerable`
and `safe` pairs in which a defence is present in both members and only one is enough.

## Purpose suites

| Suite | Selects | Units |
| --- | --- | --- |
| `smoke` | A few units over every axis. | 24 |
| `comprehensive` | All axes. | 4,000 |
| `hard-negative` | The hard negative techniques. | 600 |
| `interprocedural` | Flows through more than one function. | 600 |
| `cross-file` | `service`, `layered`, `pipeline` and `reexport` layouts. | 600 |
| `framework` | Query, JSON and header input of web frameworks. | 600 |
| `regression` | A fixed selection; the tests pin its Python output. | 120 |
| `stress` | A large run for measurements. | 10,000 |
| `evaluation` | Whole generation families per split (`group_by = "family"`). | 2,000 |

They name `python`; `--language` selects another language, and `--language all` writes one
corpus per language under `--out`. `cross-file` has nothing for `tsx`, whose cases are one
component; `--language all` leaves it out and says so. `csharp`, `java`, `kotlin`, `ruby` and `tsx` are also the names of their default
suites.

```bash
uv run corpus generate --suite hard-negative --language java --out data/java-hard
uv run corpus generate --suite smoke --language all --out data/smoke
```

A scenario family is one language, weakness and technique. With `group_by = "family"`, the
frameworks, flows and layouts of a family, and every case derived from them, share one split.

## What is not generated

Real attacks, exploit payloads, proof-of-concept code, network access, and code that has to be
run to be understood. A case is a fixture to be read by an analyzer.

## Unknown cases

An `unknown` case is the vulnerable member with one part missing, so that the files alone do not
decide the label. `features.unknown_reason` names the part, `features.opaque_call` is the call
that stands for it, and `verification.label_basis.detail` says it in words. A reason is picked per
unit from those the operation can have. No reason is a claim that a tool should find or miss
the case.

| Reason | What the case leaves out | Applies to |
| --- | --- | --- |
| `unresolved-provider` | The value comes from a provider in a module that the case does not contain. No input is read. | Operations that an input value decides. |
| `unresolved-helper` | Real input passes a function that the case does not contain, which may or may not neutralize it. | The same. |
| `missing-configuration` | Real input reaches the operation, but a setting outside the case decides whether it runs. | The same. |
| `runtime-authorization` | The operation sits behind a decision outside the case. | Access checks (CWE-306, 639, 862, 863, 352). |

Not covered: a call through a dispatch table (no sink call would remain to point at) and a
middleware that the framework registers outside the case. The `validators/reading.py` reader
checks that each case shows what its reason says: the opaque call is present, the source reads
input except for `unresolved-provider`, and the sink is behind the call for the two gates.
