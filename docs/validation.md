# Validation

`corpus validate PATH` checks every case on its own and then the cases against each other. It
never executes, imports or builds case code: cases are parsed with `ast.parse` and nothing else.

## Independent states

A case records four things that do not imply one another:

| State | Field | Meaning |
| --- | --- | --- |
| label basis | `verification.label_basis` | Why the label holds: `construction`, `preserved-by-transformation` or `undetermined`. |
| syntax | `verification.syntax` | The files parse for the declared language version. |
| structure | `verification.structure` | The code realizes its label (see below). |
| review | `review_status`, `verification.human_review` | Whether a person reviewed it. Never set from code. |

Syntax validity does not show that a case has the intended security property. A case that
passes every automatic check is still `unreviewed`.

## Checks in a report

A report counts findings under six checks, so that one kind of failure does not hide another.
`corpus validate --json` gives `findings` and failing `cases` for each, and `human_review` counts
the recorded review statuses. A review status never changes a check.

| Check | Codes |
| --- | --- |
| `syntax` | `syntax` |
| `structure` | `structure`, `module`, `manifest`, `entrypoint`, `location` |
| `label_realization` | `label-realization`, `label-feature`, `expected-location` |
| `replay` | `replay` |
| `provenance` | `provenance` |
| `integrity` | every other code |

## Per-case checks

| Code | Check |
| --- | --- |
| `schema` | The record matches `case.schema.json`. A schema error stops the other checks. |
| `path`, `path-duplicate` | Relative POSIX paths of plain ASCII segments, no `..`, no absolute or drive paths, no reserved names, extension matches the language, no two paths equal ignoring case. |
| `file-digest`, `content-hash`, `id`, `structure-hash` | Digests, hashes and the id match the files. |
| `location`, `expected-location`, `entrypoint` | Locations lie inside their files, ranges are not reversed, expected locations and entrypoints exist. |
| `syntax` | The files parse. |
| `secret` | No credential-shaped value (cloud keys, tokens, private keys, credential assignments with entropy, real-looking e-mail addresses). Messages never repeat the match. |
| `hint` | No label-revealing word in paths, comments, description or self-defined identifiers. |
| `label-basis`, `label-feature`, `pair`, `lineage` | The label basis fits the status and generation method; `features.mitigation` is set exactly for `safe`; a pair id is present exactly for `vulnerable` and `safe`; a parent is present exactly for derived cases. |
| `review` | `review_status` and the recorded reviewer agree. |
| `license` | The license equals the configured one. |
| `unverified` | Syntax and structure states are `passed` (unless validation is run without that requirement). |
| `structure` | Label realization, below. |

### Label realization

`validators/realization.py` parses the files and runs a name-level dependence analysis. For
`vulnerable` and `unknown` cases the source must reach the dangerous sink arguments; for `safe`
cases it must not, or the recorded mitigation evidence must be present (parameter binding, an
allow-list lookup, an argument list without a shell, a guard, an escaping call). An `unknown`
case of the classic generator must have no source location and a value of unresolved origin. The check is independent of
the generator code that wrote the case.

### Scenario cases

A case of the [scenario generator](generation.md#scenario-generator) records a witness: the
lines and names that the value passes, from the source to the sink. `validators/scenario.py`
checks it in three separate ways.

| Code | Check |
| --- | --- |
| `label-realization` | Each witness name is on its line, consecutive steps share a line or a name (or a `return` leads to the function that is called), the sink line calls the recorded operation, and a `safe` case has its barrier. It reads only the case. |
| `module`, `manifest`, `entrypoint` | Local imports name files of the case, the dependency manifest parses, and entrypoints are declared. |
| `structure` | The case equals a rebuild from its specification. |
| `provenance` | The recorded template, family and variant identifiers follow from the specification. |

The witness is a textual chain of names. It is not a data-flow analysis: it does not evaluate
conditions, aliases or library behavior.

### Independent reading of scenario cases

The witness is what the generator recorded, so agreement with it proves little. `validators/reading.py`
reads the files again without the witness, the technique tables or the sink tables, using only the
Tree-sitter parse and a fixed vocabulary of input and neutralizer names. It is a may-analysis: it
follows assignments, calls into functions of the case, returns, loops and containers, and it
never evaluates a condition except to see that a branch is a constant.

| Verdict | Meaning |
| --- | --- |
| `contradicted` | The reader can show that the label cannot hold. The case is rejected with code `reading`. |
| `confirmed` | The reader shows what the label says: for `vulnerable`, input reaches the sink in a dangerous form; for `safe`, the sink uses a form the weakness does not allow; for `unknown`, the case shows what `features.unknown_reason` says it leaves out. |
| `unconfirmed` | The case is outside what the reader decides. This is not a finding. |

A contradiction is one of: the recorded sink call is missing; the source line does not read input,
or an `unknown` case reads input or does not call its opaque provider; a `vulnerable` case whose
sink is in dead code, whose value does not reach the sink, whose sink argument has a neutral
form, or whose allow-list guard exits before the sink; a `safe` case that uses a mitigation,
wrong-context or decoy-sink technique but whose sink uses a dangerous form.

What the reader does not decide, and reports as `unconfirmed`: a weakness without a reading rule;
a `safe` case whose barrier the reader cannot show; a case whose label depends on a runtime check
and not on the value (for example an unauthenticated route). Those labels rest on the weakness
definition in `catalog.py` and on the construction of the case, not on this reader.

`corpus validate --json` counts the verdicts under `reading`: `confirmed`, `unconfirmed`,
`contradicted` and `not_read` (a case of the classic generator). `validators/static.py` adds
checks that a compiler would make for generated code, without compiling it: `await` outside an
async function, unused locals in Go, member access on a primitive in Java, and a captured local
that is reassigned in Java.

## Corpus checks

| Code | Check |
| --- | --- |
| `duplicate-id`, `duplicate-content`, `duplicate-structure` | A repeated id, repeated files, or the same normalized-AST hash as an earlier case. |
| `label-conflict` | Two cases share a structure hash but not a label. |
| `pair` | Base cases of a pair have different labels and the same weakness and framework, and a pair has at most two base cases. |
| `lineage` | The parent exists, is a base case, and shares label, pair, split, group, weakness and framework. |
| `replay` | Replaying the recorded transformations on the parent gives exactly the derived files, locations and entrypoints. |
| `split` | One group is in one split, one unit in one group, one pair in one group. |
| `holdout` | A public validation finds no holdout case. |

The check reads the cases twice and keeps small records, not cases: a parent stays in memory only
until its last derived case has been replayed.

## Directory checks

Validating a corpus directory also reports: an incomplete run, a missing or damaged shard (the
checkpoint's sha256 and size must match), a leftover temporary file, and a symbolic link or special
file. A JSONL export is checked against its manifest hashes.

## Output

Text by default; `--json` prints a report with counts per code and at most 200 problems, and the
exit code is 1 when anything is wrong.

## Additional grammars

The locked Tree-sitter bindings parse TypeScript, JavaScript, Go and PHP locally.
A parse with recovery errors fails. Go needs a package clause and PHP needs an opening
tag. These checks do not enforce a specific compiler version, resolve imports or type-check.
Structural hashes retain grammar nodes and operators and ignore identifier spelling,
comments and literal text. This can merge different API calls with the same shape.
