# Roadmap

Nothing here is promised. It is the order in which the next work makes sense.

## Next

- Human review workflow: a way to record a reviewer's decision on a sample of cases, with the
  reviewer and date, and to report the reviewed share per category.
- More weaknesses and frameworks for Python, with the same contrast-pair discipline.
- `group_by = "family"` as an option in a published suite, and a suite built for evaluation.
- Validation with several workers.
- A decision on the license (maintainers), then updating `LICENSING.md` and the data card.

## Later

- A second language. The language registry, templates, structure check and transformation rules
  are the parts that must be written for it. Candidates named so far: JavaScript, TypeScript and
  TSX, Go, Java, Kotlin, C#, PHP and Ruby.
- Parquet export next to JSONL.
- An adapter verified against a specific benchmark runner, written with Lafke benchmarks.
- Publishing a public corpus to Hugging Face, once the license and the holdout policy are
  settled. Nothing is uploaded today.
- Cases with real project structure (several modules, a dependency manifest) once the structure
  check can follow them.

## Not planned here

Scoring and comparing tools (Lafke benchmarks), static or dataflow analysis (Lafke engine),
training datasets, and deterministic reasoning or symbolic execution.
