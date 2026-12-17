# Data governance

## Splits

Cases are assigned to `development`, `regression`, `evaluation` or `holdout` per group, never per
case. A group is a unit (a pair with everything derived from it) or, with `group_by = "family"`,
a whole weakness-and-framework family. A pair and its derived cases never straddle splits, and
validation checks it (`split`, `lineage`).

`group_by = "family"` makes evaluation measure template families that development never saw. The
default `unit` grouping separates cases but not templates, so a tool tuned on `development` may
still have seen the same family; use `family` when that matters.

| `group_by` | One group is | Use it to measure |
| --- | --- | --- |
| `unit` | A contrast pair and what is derived from it. | Nothing about generalization: templates are shared between splits. |
| `family` | A weakness and its framework (classic), or a weakness and technique (scenario). | Unseen template families. |
| `framework` | Every case of one language and framework. | Unseen frameworks. |
| `flow` | Every case of one data flow in one language. | Unseen ways that a value travels. |
| `layout` | Every case of one project layout in one language. | Unseen project structures. |
| `technique` | Every case of one contrast technique in one language. | Unseen hard-negative patterns. |

The axis modes have few groups (a language has a handful of layouts), so the split ratios are
coarse. Weaknesses that can share a program (CWE-614 and CWE-1004) are one group in every mode.
A derived case always stays with its parent, so a transformation lineage never straddles splits.

`corpus stats` reports `independence`: for each axis, how many values appear in more than one
split and how many cases they hold. A value that is in two splits is a pattern that development
may have shown. The report is a measurement; it does not change a split.

## Holdout

Holdout membership is decided with an HMAC keyed by a secret key file (`--holdout-key-file`) and
a `--holdout-ratio`. The key is never written: only a short key id appears in `run.json` and in
manifests. Holdout cases go to `holdout/`, not to `shards/`, and are read, exported or validated
only with `--include-holdout`.

- Never commit holdout data, holdout expectations or the key. `.gitignore` covers `data/`,
  `holdout/`, `*.holdout.*` and `*.key`.
- Never edit a holdout expectation to match an analysis result.
- Validation of a public corpus fails if it finds a holdout case.
- A published corpus is not a held-out evaluation. Once cases are public, tools and models can be
  tuned on them. Keep a private holdout for results that must be independent.

## Evaluation data and training data

Evaluation data and training data must never mix. This repository holds no training data and
provides no training pipeline. This is a governance rule of the project, not a license term: the
[Apache-2.0 license](../LICENSE) places no restriction on use, and none is added to it.

## Labels and review

- Every label has a basis (`construction`, `preserved-by-transformation`, `undetermined`).
- A tool's output never sets a label. Tool results are observations kept apart from expectations.
- `human-reviewed` is recorded only when a person reviewed the case and the reviewer and date are
  in the record. No code path sets it, and the 0.1.0 corpus has no reviewed case.

## Provenance and license

Each case records its generator, template and version, unit, seed, parent and transformations.
Cases are written from templates in this repository; no outside code, advisory text or private
Lafke material is copied. The cases, the generator and the documentation are licensed under
[Apache-2.0](../LICENSE), and validation rejects a case whose `license` differs from the
configured one. Third-party material keeps its original license and must be listed, with that
license, in `provenance.sources`. Apache-2.0 does not grant rights to Lafke trademarks. Private
holdout data and its key are managed separately and are never part of a public release.

## Secrets and personal data

Cases contain no credentials, no real customer data and no real addresses. A scan rejects
credential-shaped values and e-mail addresses outside reserved domains. Logs never print the
holdout key or a matched secret.

## Where data lives

Generated corpora and exports belong under `data/`, which Git ignores. Only `samples/` is
committed, and a test keeps it equal to what the generator writes. CI does not commit data.
