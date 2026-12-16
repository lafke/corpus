# Benchmarking

Lafke corpus produces cases and expectations. Running a tool on them, scoring and comparing are
the job of Lafke benchmarks. This page describes how the two meet, and what has and has not been
checked.

## Design

- Expectations are kept apart from what a tool is given. The `tree` layout puts the code of each
  case under `cases/<id>/` and the labels in `expectations.jsonl`, outside that tree.
- `index.jsonl` tells a runner what it may need to start a tool (language, framework,
  entrypoints, file list) and nothing about the label, weakness, pair or split.
- Tool results are observations. They are never written into a case, never used to derive a
  label, and never edit a holdout expectation.
- Case ids are opaque. Paths and comments contain no label-revealing words.

## Layouts

`corpus export --format jsonl` writes `cases-<split>.jsonl` with complete records and a
manifest. `corpus export --format tree` writes:

```
cases/<id>/<file paths>     the code of each case
index.jsonl                 id, language, language_version, framework, entrypoints, files
expectations.jsonl          id, cwe, category, status, expected_locations, locations,
                            label_basis, pair_id, parent_id, split, review_status
manifest.json               versions, configuration, counts, sha256 of every file
```

No adapter has been checked against a benchmark runner. Compatibility with Lafke benchmarks or
with any other runner is not claimed; an adapter for a specific runner would be a module under
`adapters/` that changes the layout only.

## Data for the measures

Scoring is not done here. The export carries what each measure needs.

| Measure | From |
| --- | --- |
| Precision, recall, F1, false positive rate | `status`, `expected_locations` |
| Contrast pair accuracy | `pair_id` |
| Transformation consistency | `parent_id` |
| Completion | the case ids of `index.jsonl` |
| Coverage by weakness and framework | `cwe`, `category`, `framework` |
| Coverage by language | `language` in `index.jsonl` |

The loader of Lafke benchmarks (`loadExport`, run from a copy of the repository) accepted tree
exports of the `comprehensive` suite for all ten languages. Only loading was run, not a tool or
the scoring. Its pinned corpus still matches the `default` suite byte for byte.

## What was run against a real tool

`tests/test_integration_lafke.py` and `scripts/observe_lafke.py` hand cases from a tree export to
the public `lafke sast` command (offline, one case directory at a time), and write what it reports
to a separate observations file. The tests are marked `integration` and are skipped when the
`lafke` CLI or its analysis engine is not installed. They show that the hand-off works and that
running a tool changes neither cases nor expectations. They do not score the tool, and an
observation says nothing about whether a case is labeled correctly.

## Reading results fairly

- `unknown` cases have no expected label. A runner should leave them out of recall and
  false-positive rates rather than count them as `safe`.
- `safe` means the targeted weakness is absent at the evaluated locations, not that the program
  has no vulnerability. A finding elsewhere in a `safe` case is not necessarily a false positive.
- A pair differs only in what decides the weakness, so tools can be compared on pairs.
- Derived cases are not independent samples of their parent. Group by `parent_id`, `pair_id` or
  `split_group` when estimating uncertainty.
- Scores on `development` or `regression` are not independent results, and a published corpus is
  not a held-out evaluation. See [data governance](data-governance.md).
