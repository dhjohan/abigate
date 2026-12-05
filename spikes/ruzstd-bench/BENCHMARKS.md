# ruzstd benchmark — Phase 10 workstream F

Release gate (d) from `WORKFLOW_STATE.md`: "`ruzstd` is pure Rust but slower
than C zstd; benchmark before performance claims." This spike records the
numbers for the exact decode call shape production uses —
`ruzstd::decoding::StreamingDecoder` behind a hard byte budget
(`abigate::input::MAX_ARCHIVE_TOTAL_BYTES`, 256 MiB) — plus the error paths and
the decompression-bomb case.

Run it with:

```sh
cargo run --release --manifest-path spikes/ruzstd-bench/Cargo.toml
```

Numbers are host-dependent; re-run and update this table together with the
machine, rustc version, and date when the environment or the dependency
version changes. The correctness tests (`cargo test --manifest-path
spikes/ruzstd-bench/Cargo.toml`) run anywhere and need no recording.

## Environment

- Host: Windows 10 22H2, Intel Core i5-8500 (6 cores), 7.8 GB RAM, debug and
  release profiles
- rustc 1.100.1 / cargo 1.100.1 (2026-12-05), ruzstd 0.9.1 (the locked
  production dependency)
- Production profile: release (`cargo run --release`); the numbers below are
  from that run

## Results

| Case | Payload | Decode time | Throughput |
|---|---:|---:|---:|
| Committed `fixtures/phase6/bundle_minimal.tar.zst` | 10 240 B | 128.9 µs | 75.8 MiB/s (fixed-overhead dominated at this size) |
| Realistic tar, recompressed @ Fastest (10 240 → 984 B) | 10 240 B | 201.6 µs | 48.4 MiB/s (small frame) |
| Synthetic 64 MiB repeating pattern @ Fastest (→ 62 477 B) | 67 108 864 B | 107.9 ms | 592.9 MiB/s |
| Decompression bomb: 512 MiB of zeros (→ 16 397 B), decoded under the 256 MiB budget | 268 435 456 B (capped) | 335.5 ms | 763.0 MiB/s |

Error paths:

| Case | Outcome |
|---|---|
| Truncated frame (first half) | `Failed to parse/decode block body: ... reading the block header` after 48.4 ms — a controlled error, exit-2 path in production |
| Corrupted frame (one flipped byte mid-frame) | **Silently decodes 32 MiB of garbage** — see the finding below |

## Findings that matter for the release

1. **The 256 MiB budget bounds a bomb.** A 512 MiB-zero bomb compresses to
   16 KiB and decodes to exactly the 256 MiB budget in 0.34 s; the bounded
   reader (`take(budget)`) cannot produce more. The spike asserts the same
   semantics at unit scale (`the_budget_bounds_a_decompression_bomb`).
2. **ruzstd's encoder panics on `CompressionLevel::Best`** (`not implemented`
   at `frame_compressor.rs`). Production never compresses, and the Phase 6
   fixture packer (`fixtures/phase6/zstdpack`) uses `Fastest`, so nothing in
   the shipped path is affected; the benchmark exercises `Fastest` only.
3. **Corruption without a content checksum is not detected.** ruzstd decodes a
   frame with one flipped mid-frame byte into 32 MiB of *plausible* garbage
   rather than erroring. zstd frames produced without checksums carry no
   integrity protection, and nothing abigate does can add one. The backstop is
   structural: the decoded bytes then face the tar reader's member checksums,
   the zip CRC-32 check, and the ELF/JSON/policy magic and structure checks,
   so garbage stays detectable end to end — see
   `docs/phase-10/trust-boundaries.md`. The spike's test
   (`corrupted_frame_is_never_invisible`) pins the weaker-but-honest contract:
   corruption must never reproduce the original payload.

## Decision record

- **Throughput**: 593-763 MiB/s for compressible payloads; small frames are
  overhead-bound at roughly 50-100 MiB/s. Worst case inside the 1 GiB input
  cap (`MAX_RAW_INPUT_BYTES`): about 1.8 s of decode.
- **The deadline's default is justified by these numbers.** The Phase 10
  wall-clock deadline (60 s default) sits roughly 30x above the worst-case
  decode time for a full-cap input, with the deterministic caps still
  authoritative for output content.
- **The C backend stays banned.** `zstd-sys` is on the purity audit's
  forbidden list (`docs/phase-0/dependency-decisions.md`), so a faster C
  decoder is not an option; the honest release position is the documented
  throughput plus the budget and deadline bounds, which is what this table
  records.
- **Not wired into `scripts/check.py`.** The numbers are host-dependent, and
  the production decode path is already covered by the Phase 6 archive tests
  and the malformed-input gate. This spike exists to produce and record the
  numbers and to pin the budget semantics in tests.