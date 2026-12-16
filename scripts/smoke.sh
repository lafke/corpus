#!/usr/bin/env bash
# End to end check of generation, validation, statistics, export and reproducibility.
# It writes only to a temporary directory and needs no network.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
corpus() { uv run --locked corpus "$@"; }
args=(--limit 24 --shard-units 8 --seed 1 --quiet)

corpus generate --out "$work/a" "${args[@]}" > /dev/null
corpus generate --out "$work/b" "${args[@]}" --workers 2 > /dev/null
corpus validate "$work/a"
corpus stats "$work/a" > /dev/null
corpus manifest "$work/a" > /dev/null
corpus export "$work/a" --out "$work/export-jsonl" > /dev/null
corpus export "$work/a" --out "$work/export-tree" --format tree > /dev/null
corpus validate "$work/export-jsonl"

# the same configuration must give the same bytes, whatever the number of workers
diff -r -x timing.json -x manifest.json "$work/a" "$work/b"
corpus export "$work/b" --out "$work/export-jsonl-b" > /dev/null
diff -r "$work/export-jsonl" "$work/export-jsonl-b"

# a second run must not overwrite, and a dry run must not write
if corpus generate --out "$work/a" "${args[@]}" 2> /dev/null; then
  echo "generate overwrote an existing corpus" >&2
  exit 1
fi
corpus generate --out "$work/never" "${args[@]}" --dry-run > /dev/null
test ! -e "$work/never"

# the scenario generator, in every language, and the configuration fixtures
corpus generate --suite smoke --language all --limit 4 --out "$work/all" --quiet > /dev/null
for language in "$work"/all/*; do corpus validate "$language" > /dev/null; done
corpus iac generate --out "$work/iac" > /dev/null
corpus iac validate "$work/iac"
echo "smoke test passed"
