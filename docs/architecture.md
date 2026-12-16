# Architecture

Lafke corpus is a pipeline from a configuration to files on disk, with independent checks at
the end. Each stage is a pure function of its input where it can be.

```
RunConfig ──> CaseSpace ──> unit ──> verify ──> dedupe ──> shards ──> validate / stats / export
 (TOML)       (specs)     (cases)   (one case)  (run-wide)  (JSONL)
```

## Stages

1. **Configuration** (`pipelines/config.py`). A frozen `RunConfig`: language, weaknesses,
   frameworks, seed, number of units, derivation count, split policy. Its hash, together with
   the versions of the schema, templates and rules, decides whether a resume may continue a run.
2. **Case space** (`generators/space.py`). Position `k` of a seeded walk over the space of
   contrast pairs gives one `Spec` in constant time and memory.
3. **Unit** (`generators/unit.py`). One spec yields a contrast pair, sometimes an
   undetermined case, and cases derived from each of them (`generators/transforms/`).
4. **Verify** (`pipelines/generate.py`). Each case passes the record checks and the label
   realization check before it is written. Verification states are set only here.
5. **Dedupe** (`pipelines/dedupe.py`). Duplicates by content hash or normalized-AST hash are
   rejected in generation order. A duplicate base case drops its whole unit.
6. **Shards** (`pipelines/layout.py`). Accepted cases go to `shards/shard-NNNNN.jsonl`. A
   checkpoint file with the sha256 is written last and marks the shard complete.
7. **Checks and exports** (`validators/`, `pipelines/stats.py`, `exporters/`, `adapters/`).
   They read the shards and never write to them.

## Separation of concerns

- Generation never reads a validator's verdict to choose a label. Labels come from the template
  that wrote the code (`construction`) or from a rule that preserves it
  (`preserved-by-transformation`).
- The syntax check, the structure check, the label basis and the review status are four
  independent fields. None implies another.
- Expectations and tool observations are stored apart. A case holds only the expectation.

## Parallelism

Workers compute the candidate cases of a shard and return them. One process admits the shards
in index order: it verifies results, removes duplicates and writes files. Output therefore does
not depend on the number of workers. See [reproducibility](reproducibility.md).

## Extension points

- A **language** is described in `languages.py` (extensions and a syntax checker) and needs
  templates and a structure checker of its own. See [language profiles](languages.md) for the single-file generators.
- A **weakness** is a module under `generators/templates/`.
- A **transformation** is a `Rule` in `generators/transforms/rules.py`.
- An **adapter** is a module under `adapters/` that rewrites the layout of an export.
