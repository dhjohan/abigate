# Phase 10 fuzz log

This file records the coverage-guided libFuzzer campaigns for the campaign's
lifetime: what runs, how to reproduce it, and what a finding means. It is the
companion to `docs/phase-10/trust-boundaries.md`, which owns the malformed-input
gate, the golden-verdict rule, and the triage protocol.

## What exists

The `fuzz/` crate (deliberately outside the root workspace and the MSRV/purity
gates; libFuzzer needs a nightly toolchain and a C toolchain via `cc`) holds
five libFuzzer targets over public `abigate` APIs:

| Target | Entry point | Exercises |
|---|---|---|
| `elf_parse` | `abigate::elf::parse` | ELF header/section/program-header parsing |
| `analyze_classified` | `input::classify` + `analyze::analyze` | the end-to-end classify-and-analyze path (`Deadline::disabled()`, so libFuzzer's own `-timeout`, not the analysis deadline, bounds per-input work) |
| `archive_extract` | `input::classify` + `archive::extract` | tar / tar.gz / tar.zst / zip extraction (classification gate before dispatch) |
| `ehframe_fde` | `ehframe::fde_ranges` | `.eh_frame` FDE recovery (gimli) |
| `package_meta` | `package::parse_wheel_tags_file`, `parse_variant_json`, `parse_node_package_json` | wheel tag files, PEP 825 `variant.json`, Node `package.json` declarations |

Campaigns run in the `fuzz` job in `.github/workflows/nightly.yml` (25-minute
budget, `ubuntu-latest`, nightly toolchain, `cargo-fuzz` pinned with
`--locked --version 0.13.1`): each target gets 120 s and a 4096-byte input cap
(`-max_total_time=120 -max_len=4096`). A failing target fails the job; the
existing `report` job (`needs: [verify, fuzz]`) then opens or updates the
`nightly-regression` issue, and crash artifacts are uploaded as
`fuzz-crash-artifacts` (14-day retention) by the job itself. Nothing else is
notified and no second issue mechanism exists. The malformed-input gate,
golden file, and property tests are unchanged and remain authoritative for
verdict correctness.

Crash artifacts land in `fuzz/artifacts/<target>/` (cargo-fuzz's default
artifact directory; `fuzz/.gitignore` keeps them out of git). The workflow
uploads `fuzz/artifacts/` on failure.

## Running locally

Requires a nightly toolchain and a C toolchain (libFuzzer is built from
source); the Windows development host cannot run these campaigns, which is why
CI is the verification path.

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked --version 0.13.1
cd /path/to/abigate
cargo +nightly fuzz run elf_parse -- -max_total_time=120 -max_len=4096
```

A local `cargo fuzz run` writes new units into `fuzz/corpus/<target>/`; do not commit corpus growth from local runs — the committed corpus is a minimal seed set.

Useful follow-ups once a crash reproduces:

```sh
cargo +nightly fuzz tmin <target> fuzz/artifacts/<target>/<crash-file>
cargo +nightly fuzz run <target> fuzz/corpus/<target>/   # replay the committed corpus
```

## Triage protocol

A libFuzzer finding is a parser defect until proven otherwise. Follow the
same protocol as the malformed-input gate (see "Triage protocol" in
`docs/phase-10/trust-boundaries.md`):

1. Reproduce locally with the pinned nightly and the crash artifact.
2. Minimize: `cargo +nightly fuzz tmin <target> <artifact>`.
3. Classify: panic / hang (`-timeout` fired) / OOM / wrong behavior.
4. Fix the root cause in the owning module — never a catch-all, never a
   suppression, never a weakened lint.
5. Commit the minimized bytes as `fixtures/phase10/regressions/<name>.bin` and
   assert the fixed behavior in `tests/phase10.rs`.
6. If and only if a verdict changes, update the golden file in the same PR
   and justify the change in the commit message.
7. Record the finding and the fix in this log.

## Honesty statement

"No crashes found" is not proof of safety. A clean campaign means only that
these targets, on these seeds, for 120 s each, under this sanitizer build,
found no panic/timeout/OOM. The malformed-input gate (deterministic corpus +
golden verdicts), the property tests, and these campaigns are complementary
layers: the gate checks verdicts on known-adversarial inputs, the property
tests explore structured-corruption space with a fixed seed, and libFuzzer
does coverage-guided search in CI. None of them is a substitute for the
others, and none of them is a proof of absence of defects. The fuzz targets
also say nothing about verdict correctness — only about panics, hangs, and
out-of-memory conditions.

## Campaign log

- **2026-12-06:** infrastructure added; the first campaign is the next
  scheduled nightly (or a manual `workflow_dispatch`). No campaign results
  are recorded yet, and no crash-free claim is made until one has run.
