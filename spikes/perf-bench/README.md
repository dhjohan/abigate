# Performance harness — Phase 10 workstream H

A std-only harness that measures in-process `analyze` + `evaluate` over the
committed fixture corpus (the bytes every phase suite already uses), so a
performance regression shows up as a median-time change instead of a slow CI
job.

```sh
cargo run --release --manifest-path spikes/perf-bench/Cargo.toml             # compare against the baseline
cargo run --release --manifest-path spikes/perf-bench/Cargo.toml -- --write-baseline  # record a new baseline
```

## Why a hand-rolled harness and not `cargo bench`

The rejected alternative is `criterion` as a dev-dependency: a transitive
dev-dependency chain (and its own lock resolution) for what this harness needs
— a fixed corpus, a median, and a tolerance — is a bad trade in a repository
whose selling point is a minimal, pure, locked dependency graph. The baseline
is a plain TSV (`median_us<TAB>case`), and the runtime cost of the hand-rolled
version is about 150 lines of std.

## Why it is not in `scripts/check.py`

Wall-clock assertions on shared CI runners are flaky, and a flaky PR gate
trains people to ignore gates. Deterministic behavior is gated deterministically
(unit and compiled-CLI suites); performance is monitored by this harness:
nightly or manually, on a known machine, comparing against `baseline.tsv` at a
1.5x tolerance per case. A regression beyond the tolerance exits 1 with the
offending cases named.

## Recorded numbers (2026-12-05)

Host: Windows 10, Intel i5-8500, rustc 1.100.1, release profile, 20 repetitions
per case, median. Corpus: every committed `fixtures/phase*` artifact classified
as ELF / tar / tar.gz / tar.zst / wheel (104 cases), analyzed and evaluated
against `rhel8`.

| Metric | Value |
|---|---|
| Corpus total, median per case | ~517 ms |
| Slowest case: `phase8/docker_gz_bomb_layer.tar` | ~508 ms |
| Second slowest: `phase7/node_oversized_metadata.tar.gz` | ~2.3 ms |
| Every other case | under 0.3 ms |
| Deadline checkpoint overhead (median per-case ratio, enabled vs disabled) | 0.00% over 104 cases |

## What the numbers mean

- **The corpus is dominated by one deliberate bomb.** The gzip-bomb fixture is
  ~99% of the total analysis time; a realistic release artifact is in the
  sub-millisecond to low-millisecond range. Any future "the tool got slower"
  report should first check whether it is this case moving.
- **The Phase 10 deadline is free at the median.** Its checkpoints are one
  monotonic-clock read per object/function/member/layer; the median per-case
  ratio is 1.00, i.e. the cost is below measurement noise at that scale. The
  bomb case is bounded by the deterministic caps it already hit, so the
  deadline neither changes its result nor adds measurable time.
- **The 60 s deadline default has enormous headroom.** The entire committed
  corpus, including the bomb, completes in ~0.5 s; a full-cap 1 GiB input adds
  about 1.8 s of ruzstd decode (`spikes/ruzstd-bench/BENCHMARKS.md`). The
  deadline exists for pathological inputs *outside* the corpus, not for these.
- **Host-dependence is real.** Absolute numbers move between machines and
  rustc versions; the baseline is a reference for the machine class that
  recorded it. When the host or a dependency version changes materially,
  re-record with `--write-baseline` and say so in the commit message.