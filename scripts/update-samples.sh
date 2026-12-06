#!/usr/bin/env bash
# Regenerate samples/cases.jsonl from samples/suite.toml. Run it after a change to the generator
# that is meant to change the output, and commit the result with that change.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
uv run corpus generate --suite samples/suite.toml --out "$work/corpus" --quiet > /dev/null
cat "$work"/corpus/shards/shard-*.jsonl > samples/cases.jsonl
echo "wrote samples/cases.jsonl ($(wc -l < samples/cases.jsonl | tr -d ' ') cases)"
