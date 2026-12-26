# Reproducibility

The same configuration, seed, package version and template and rule versions produce the same
bytes, whatever the machine, the output directory, the number of workers or the shard size.

## How it is achieved

- **Own random streams.** `DetRandom` derives numbers from BLAKE2b over the seed and labels. It
  does not use `random`, system entropy, the clock or hash randomization.
- **Positions, not state.** Case `k` of a run is computed directly from `k` and the seed. Workers
  share no generator state.
- **Stable order.** Units run in position order; shards are admitted in index order; files,
  JSON keys and sets that reach the output are sorted.
- **No ambient input.** The output depends on nothing outside the configuration: no paths, user
  names, timestamps or environment.
- **Versions are inputs.** The configuration hash includes the schema, template and rule
  versions and the holdout key id (never the key). A resume refuses a different hash.

## What differs between equal runs

Only `timing.json` (measured seconds and workers). The `manifest.json` of an export also records
the git revision of the source tree, which changes with the code and not with the run.

## Checkpoints, resume and incomplete output

- Every file is written to a temporary name, flushed to disk and renamed, so a path holds either
  its old content or all of the new.
- A shard's checkpoint (`shard-NNNNN.json`, with sha256 and size) is written after its data.
  A shard without a valid checkpoint is incomplete.
- `--resume` reuses the leading run of complete shards, restores the duplicate index from them
  and regenerates the rest. Because each shard depends only on earlier shards, the result equals
  an unbroken run. A shard after a missing one is regenerated, not trusted.
- `run.json` says `running` until the last shard is written. `validate` and `export` refuse a
  directory that is not `complete`, has a damaged shard, or holds a leftover temporary file.
- A directory lock (`.lock`) stops two runs from writing the same directory; a lock of a dead
  process is taken over.

## No accidental overwrite

`generate` refuses an existing corpus unless `--resume` (same configuration) or `--force` is
given. It never writes into a non-empty directory that lacks `run.json`, with or without
`--force`, and `--force` removes only the files and directories a run creates. `export` follows
the same rule for export directories.

## Memory

The memory in use does not grow with the size of a corpus apart from the duplicate index, which
holds 16 bytes for each of two hashes per case. Validation reads the cases twice and keeps small
records. A test compares peak memory for 10 and 50 units.

## How it is tested

`tests/test_pipeline.py` covers equal output from two directories, from 1 and 3 workers and from
different shard sizes, resume after an interruption, damaged and missing shards, leftover
temporary files, locks, overwrite and out-of-directory writes, and memory.
`tests/test_export.py` covers export reproducibility, and `tests/test_samples.py` compares the
committed samples with a fresh generation. `go run scripts/corpus.go smoke` and the CI workflow generate twice
(one and two workers) and compare the directories.
