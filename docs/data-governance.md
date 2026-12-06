# Data governance

## Splits

Cases are assigned to `development`, `regression`, `evaluation` or `holdout` per group, never per
case. A group is a unit (a pair with everything derived from it) or, with `group_by = "family"`,
a whole weakness-and-framework family. A pair and its derived cases never straddle splits, and
validation checks it (`split`, `lineage`).

`group_by = "family"` makes evaluation measure template families that development never saw. The
default `unit` grouping separates cases but not templates, so a tool tuned on `development` may
still have seen the same family; use `family` when that matters.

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
provides no training pipeline. The license question of training use is open; see
[LICENSING.md](../LICENSING.md).

## Labels and review

- Every label has a basis (`construction`, `preserved-by-transformation`, `undetermined`).
- A tool's output never sets a label. Tool results are observations kept apart from expectations.
- `human-reviewed` is recorded only when a person reviewed the case and the reviewer and date are
  in the record. No code path sets it, and the 0.1.0 corpus has no reviewed case.

## Provenance and license

Each case records its generator, template and version, unit, seed, parent and transformations.
Cases are written from templates in this repository; no outside code, advisory text or private
Lafke material is copied. A source with its own license must be listed in `provenance.sources`.
The license of the cases is not decided; the placeholder is validated, not assumed.

## Secrets and personal data

Cases contain no credentials, no real customer data and no real addresses. A scan rejects
credential-shaped values and e-mail addresses outside reserved domains. Logs never print the
holdout key or a matched secret.

## Where data lives

Generated corpora and exports belong under `data/`, which Git ignores. Only `samples/` is
committed, and a test keeps it equal to what the generator writes. CI does not commit data.
