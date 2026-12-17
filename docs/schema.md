# Schema

A case is a JSON object described by `corpus/schema/case.schema.json` (schema version 1). The
schema checks fields and types; rules that span fields are in [validation](validation.md).
Manifests are described by `manifest.schema.json`.

## Fields

| Field | Meaning |
| --- | --- |
| `schema_version` | `1`. |
| `id` | Opaque id `c-` plus 20 hex digits, derived from language, weakness and content hash. It does not reveal the label. |
| `language`, `language_version` | `python`, and the version the syntax is checked against (3.10). |
| `framework` | `flask`, `django`, `fastapi` or `none`. |
| `cwe`, `category` | The targeted weakness, e.g. `CWE-89` and `sql-injection`. |
| `expected` | `status` (`vulnerable`, `safe` or `unknown`) and `locations`, ids of entries in `locations`. |
| `description` | A neutral sentence about what the code does. |
| `files` | `path`, `content`, `sha256` for each file. One or more files per case. |
| `entrypoints` | `file`, `function`, `kind` of each entry point. |
| `locations` | `id`, `role` (`source` or `sink`), `file`, `start_line`, `end_line`. |
| `generation_method` | `template` or `transformation`. |
| `generator_version`, `seed` | The version of this package and the seed of the run. |
| `parent_id` | The base case a derived case was made from; `null` for base cases. |
| `pair_id` | Shared by the two base cases of a pair and by the cases derived from them; `null` for `unknown`. |
| `split_group`, `split` | The group that is never divided across splits, and its split. |
| `transformations` | Ordered `rule`, `version`, `params` entries that replay the derivation. |
| `provenance` | `origin`, `generator`, `template`, `unit`, and `sources` (name and license of any outside source). |
| `license` | An SPDX id; `Apache-2.0` for every generated case. See [LICENSE](../LICENSE). |
| `verification` | `label_basis` (`method`, `detail`), `syntax`, `structure`, `human_review`. |
| `review_status` | `unreviewed`, `human-reviewed` or `human-rejected`. |
| `content_hash` | sha256 over the sorted path and content pairs. |
| `structure_hash` | sha256 over the normalized AST. Classic cases remove self-defined names and literal values. Cases with `features.hash_scheme` `semantic-1` number only the names that the case declares, and keep library names, numbers, booleans and security-relevant strings. |
| `features.unknown_reason`, `features.opaque_call` | Scenario `unknown` cases only: what the case leaves out, and the call that stands for it. |
| `features.witness`, `features.barrier`, `features.spec` | Scenario cases only: the lines and names that the value passes, what removes the weakness in a `safe` member, and the specification. |
| `features` | The structural axes of the case (`input_channel`, `data_flow`, `control_flow`, `prelude`, `variant`, `sink_callee`, `mitigation`) and the description used by the structure check. |

## Label semantics

- `vulnerable`: the targeted weakness is present at the expected locations.
- `safe`: the targeted weakness is absent at the evaluated locations. It does not assert that the
  program has no other vulnerability.
- `unknown`: not determined. It is never `safe`.

Expectations hold only labels and locations. Results of any analysis tool are observations and
live elsewhere (see [benchmarking](benchmarking.md)).

## Records on disk

Shards and exports are JSONL: one canonical JSON object per line (sorted keys, no extra
whitespace, UTF-8), in generation order.

`run.json` (in a corpus directory) holds the configuration, its hash, the versions, the counts
and the status. `manifest.json` holds versions, source revision, configuration, seed, counts by
label and verification state, licenses, and the sha256 and size of each file.

## Versioning

The schema version is part of every record. A change that an older reader cannot handle bumps
`schema_version` and is recorded in the manifest. A new optional field does not.
