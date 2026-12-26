# Contributing

Thanks for helping improve Lafke corpus. The organization defaults in
[lafke/.github](https://github.com/lafke/.github) also apply. This page adds what is specific to
this repository.

## Development

Requires [uv](https://docs.astral.sh/uv/). It installs the Python version in `.python-version`.

```bash
uv sync --locked
uv run ruff format --check
uv run ruff check
uv run pytest
go run scripts/corpus.go smoke
```

Run these before every commit. CI runs the same checks, so a failure here is a failure there.

When the duplicate index changed, also measure it on both sides of the change. CI does not run
this: compare results from one machine and one Python version.

```bash
uv run python -m tests.benchmarks.bench_dedupe
```

## Commits and pull requests

- Keep changes small and focused: one logical change per commit, with its tests.
- Every commit must pass the checks on its own.
- Use Conventional Commits (`feat`, `fix`, `docs`, `test`, `chore`, `ci`, `refactor`, `perf`).
  Scopes are optional.
- Write a subject line only, in the imperative, all lowercase, 30 to 55 characters long, with no
  trailing period: `fix(validation): reject a repeated file path`. Put the reasoning in the pull
  request description.
- Write code, comments, documentation and commit messages in English.
- Write the test first. Describe what the behavior is, not how it is built.

## Data rules

- Do not commit generated corpora. They belong under `data/`.
- Do not commit holdout data, holdout expectations or holdout keys.
- Never take a label from the output of an analysis tool.
- Do not mark a case `human-reviewed` unless a person reviewed it.
- Add a transformation rule only with stated preconditions, preserved properties and tests that
  show it keeps the expected label.

## License

Lafke corpus is licensed under [Apache-2.0](LICENSE). Unless you state otherwise, a contribution
you submit is licensed under the same terms (section 5 of the license). Do not submit code, data
or generated cases you are not allowed to license this way. Material from another project keeps
its own license and must be recorded in `provenance.sources`; ask first. The license does not
grant Lafke trademarks.

## AI-assisted contributions

Using AI tools is fine. You remain responsible for the result: you can explain every line you
submit, you have read the whole diff, and you ran the checks yourself. Do not put secrets,
tokens or private data into AI tools.

## Conduct

By taking part you agree to follow the [Code of Conduct](https://github.com/lafke/.github/blob/main/CODE_OF_CONDUCT.md).

Run helper commands from the repository root with Go 1.26 or later. For repeated
runs build once with `go build -o /path/to/helper scripts/corpus.go`. The helper
accepts `smoke`, `samples`, or `observe EXPORT --out FILE [--limit N]`. The
observer writes JSONL outside the export and never reads expectations.
