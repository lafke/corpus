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
- for roughly one unit in `unknown_every`, an `unknown` case whose value comes from an
  unresolved import, so the case does not show where it comes from;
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
| `group_by` | `unit` or `family`; see [data governance](data-governance.md). |
| `ratios` | Shares of `development`, `regression` and `evaluation`. |
| `holdout_ratio` | Share of groups held out. Needs a key file. |
| `shard_units` | Units per shard. |

## What is not generated

Real attacks, exploit payloads, proof-of-concept code, network access, and code that has to be
run to be understood. A case is a fixture to be read by an analyzer.
