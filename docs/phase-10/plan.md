# Phase 10 plan — hardening and release qualification

Status: **planned (accepted 2026-12-05)**. This document is the phase's
acceptance record: it is written before any implementation so the decisions
are versioned, and it is superseded only by the phase README at close-out.
Working status lives in `WORKFLOW_STATE.md`; durable agent rules in
`AGENTS.md`; the branch/PR process in `docs/git-workflow.md`.

## What this phase must achieve

1. Close the five release-blocking gates recorded in `WORKFLOW_STATE.md` and
   `docs/ci.md`:
   - (a) a tool-internal wall-clock analysis deadline;
   - (b) distro-dataset provenance verification;
   - (c) real compiler-produced qualification binaries;
   - (d) `ruzstd` benchmarking before performance claims;
   - (e) GitHub Action SHA pinning.
2. Harden every untrusted-input path ("fuzz/malformed inputs"): the lint set
   (`panic`/`unwrap`/`indexing_slicing` denied) proves a class of safety
   statically, but does not prove parsers survive adversarial bytes.

## Constraints that shape every decision

- **Frozen contracts.** `docs/phase-0/analysis-contract.md` lists "timeout" as
  an `INCOMPLETE` cause and forbids wall-clock timestamps in deterministic
  output. A deadline is therefore contract-compatible only if it degrades to
  `INCOMPLETE` with evidence — never to partial results, never to a silent
  `PASS`, and never leaking durations into the report.
- **Existing checkpoint architecture.** `src/input.rs` declares ~20 resource
  caps, and `src/analyze.rs` already checks them at natural boundaries: per
  ELF object (`inspect_elf`), per function batch
  (`scan::scan_executable_regions`), per archive member (`analyze_package`),
  per image layer (`analyze_image`). The deadline plugs into those
  checkpoints as one `elapsed()` call — no new control flow, no threads, no
  `catch_unwind`.
- **Repo law.** One logical change per PR; `python scripts/check.py` before
  every PR; merge only after `build`/`msrv`/`release-smoke` green; root-cause
  fixes only, no suppressions.

## Environment constraints (measured 2026-12-05)

No Docker; no WSL distro installed; no `gcc`/`clang` on the Windows PATH.
Nightly (1.102.0) and `cargo-fuzz` are installable; Python 3.13. Consequence:
qualification builds and libFuzzer campaigns run **CI-first** on the ubuntu
runner; the local Windows path uses the deterministic, toolchain-free mutation
harness. Every script stays WSL-portable so a later local distro install works
without rewriting anything.

## Workstreams and dependency graph

```
A (malformed harness + invariant checker)  --> B (coverage-guided fuzzing; B reuses A's oracle)
C (wall-clock deadline)
D (qualification fixtures + release-blocking CI job)
E (dataset provenance verifier)
F (ruzstd benchmark)  --> justifies C's default budget
G (GitHub Action SHA pinning + checker)
H (std-only performance harness; consumes D's corpus)
I (docs, feature-map, and workflow-state close-out)  <-- all
```

PR order is by risk-adjusted value, not by the graph.

### A — Deterministic malformed-input harness (backbone)

Trust-boundary inventory (`docs/phase-10/trust-boundaries.md`): one row per
consumer of untrusted bytes — `input::classify`, `elf::parse` (via
`object 0.41`), `ehframe::fde_ranges` (gimli), `scan::scan_executable_regions`
(iced-x86), the `archive.rs` tar/gzip/zstd/zip readers, `package.rs`
(serde_json on wheel/Node metadata), `image.rs` (manifest/index JSON and layer
walk), the `policy.rs` TOML subset, and the renderers over report fields —
each with entry function, bounds enforced, failure contract, and
panic-freedom argument.

`scripts/mutate_fixtures.py` generates a seeded adversarial corpus from the
committed fixtures plus synthesized minimal magic headers: boundary
truncations, header-field bit flips, magic corruption, size/count-field
inflation (ELF `e_phnum`/`shnum`, tar `size`, zip entry counts, zstd frame
header — the classic parser-abuse class), path-dangerous member names, nested
compression, mid-member truncation, polyglots. Generation is pure byte math,
identical on every host.

`scripts/check_malformed.py` runs the compiled CLI over the corpus and asserts
per case:

- exit code in {0,1,2}, never a signal or abort code;
- on error: empty stdout, a controlled stderr diagnostic, no `panicked`;
- on report: stdout parses as JSON, `verdict` is consistent with findings,
  the process exit equals `exit_code()`;
- **no-silent-unknown regression rule**: per-case verdicts are compared
  against a committed golden file; an `INCOMPLETE` may not become `PASS` after
  a parser change without a documented justification;
- per-case wall-clock guard (fail above 20 s) and peak-RSS guard on Linux
  (`getrusage` of children; wall-clock only on Windows).

Triage protocol (`scripts/minimize_case.py`, delta-debugging): violation ->
minimize -> classify (panic / hang / OOM / wrong verdict / non-deterministic)
-> root-cause fix in the owning module (expected findings are logic-level
because the lints already ban `unwrap`/`panic`/indexing: debug-build
arithmetic overflow, unbounded loops from cap composition, recursion depth,
off-by-one bounds) -> commit minimized bytes as
`fixtures/phase10/regressions/<name>.bin` plus a compiled-CLI test in
`tests/phase10.rs` asserting the fixed behavior, and update the golden file.

The checker wires into `scripts/check.py` as an additive
`malformed_input_gate()` after `policy_parity_gate()`; the full random
campaign stays nightly.

### C — Tool-internal wall-clock deadline (release gate a)

Outer net, not a control: deterministic caps stay authoritative for output
content; the deadline only decides whether the run completes. Fire path
reuses existing wiring: one reason pushed into
`AnalyzedArtifact.resource_limits` already becomes a `RESOURCE_LIMIT` finding
(`src/evaluate.rs`), so the verdict is `INCOMPLETE` and the exit code is 2;
the Phase 9 tables make `RESOURCE_LIMIT` non-waivable and non-acknowledgeable.
Evidence names the budget value and the checkpoint that fired; no durations or
timestamps enter the report. Scope is analysis only; one deadline per
invocation covers all artifacts, so a slow artifact fails closed rather than
emitting unaudited output.

Implementation: `src/deadline.rs` (std `Instant`/`Duration`, `Deadline::none()`
library default, pure `remaining()` for unit tests); `--deadline-seconds <n>`
in `src/cli.rs`; plumbing through `analyze::analyze` and the existing cap
checkpoints in `inspect_elf`, `scan`, `analyze_package`, `analyze_image`.

### D — Real-toolchain qualification (release gate c)

Anti-self-confirmation: expectations come from toolchain facts (a
`-march=x86-64-v3` build is expected to require v3 because the flag says so; a
binary linked against glibc 2.35 headers is expected to fail a 2.28 ceiling),
never from abigate output. A mismatch indicts the product or the dataset.

`fixtures/phase10/qualification/`: committed sources, `build.sh` with pinned
toolchain setup, hand-authored `expectations.json`, and `provenance.json` per
fixture (toolchain versions, flags, source hash, fixture sha256). Matrix:
`-O0`/`-O2`; `-march=x86-64-v2/v3/v4`; `__builtin_cpu_supports` guarded
dispatch (expected `UNKNOWN_DISPATCH` — never over-claim SAFE); AVX2 in entry
plus constructor (the STARTUP vs UNGUARDED split); static vs dynamic;
stripped; IFUNC; libstdc++ GLIBCXX/CXXABI versions; Rust `target-cpu`; a musl
cross-build; a high-function-count stress binary; adversarial ELFs. A new
release-blocking `qualification` CI job builds, runs, and diffs; the `build`
job id is protected and is never renamed. The build half runs on CI; the
comparison half runs anywhere.

### E — Dataset provenance verification (release gate b)

Extend `data/targets/build_dataset.py` with explicit provenance (`source_url`,
`method`, `verified`) and set `provisional: true` in the generator for every
still-unverified profile. New `scripts/verify_dataset_provenance.py`
(stdlib-only) fails the gate on any unmarked value and is wired into
`check.py`. The reproducibility gate already regenerates the dataset, so
content drift forces a conscious `dataset_version` bump. Tests confirm the
existing wiring: provisional targets force `INCOMPLETE` unless `FAIL` and
cannot be suppressed.

### F — ruzstd benchmark (release gate d)

`spikes/ruzstd-bench/` (independent workspace, spike precedent): decode
throughput and peak RSS over the committed tar.zst fixtures and synthetic
frames (max window, many small blocks, checksum on/off, truncated/corrupt,
and a decompression bomb sized to trip `MAX_ARCHIVE_TOTAL_BYTES`, proving the
cap holds while measuring worst-case time). Commit `BENCHMARKS.md`. Because
`zstd-sys` is banned by the purity audit, the release position is: ruzstd
decode throughput X MB/s, the 1 GiB input cap bounds worst case at
approximately Y seconds, and the Workstream C deadline bounds residual
variance — which converts the blocker into closed and justifies C's default.

### G — GitHub Action SHA pinning (release gate e)

Resolve the eight action references to 40-hex commit SHAs with version
comments, and add `scripts/check_action_pins.py` (stdlib regex parse of both
workflows) enforcing `owner/repo@<sha>` against a committed allowlist, wired
into `check.py`. Moving tags (`@stable`, `@master`) are exactly why pinning
matters; the rotation procedure is documented in `docs/ci.md`.

### H — Performance harness

A std-only timing harness in `spikes/perf-bench/` — not criterion: a
transitive dev-dependency chain for ~50 lines of timing code is a bad trade
in a repository whose selling point is a minimal, pure, locked graph. It
measures end-to-end throughput over the fixed corpus, diffs against a
committed baseline at a 1.5x regression tolerance, and proves the deadline's
checkpoint overhead is under 1%. Deliberately not part of the per-PR gate:
shared-runner wall-clock assertions are flaky, and a flaky gate trains people
to ignore gates. It runs nightly and manually.

### B — Coverage-guided fuzzing

`fuzz/` crate with its own empty `[workspace]`, deliberately outside the
audited purity graph (libfuzzer-sys pulls a C toolchain via `cc`) and outside
the MSRV gate (nightly by nature). Targets: `elf_parse`,
`ehframe_fde_ranges`, `tar_member`, `zip_entry`, `zstd_stream`,
`image_manifest_json`, `package_json`, `policy_toml`, `scan_disassemble`, and
`render_reports` (hostile report fields against the SARIF/HTML escapers).
Each target body calls a plain harness function so the Workstream A invariant
checker is the shared oracle. Corpus seeded from fixtures, A's regression
artifacts, and magic dictionaries. Nightly CI job rotates targets at 15
minutes each. Findings go through the A triage protocol; campaigns are logged
in `docs/phase-10/fuzz-log.md`.

Status (2026-12-06): the coverage-guided libFuzzer nightly landed via the
Phase 10 libFuzzer PR — a `fuzz/` crate with five targets over the public
API (`elf_parse`, `analyze_classified`, `archive_extract`, `ehframe_fde`,
`package_meta`) and a bounded nightly `fuzz` job (120 s per target, artifacts
on failure, same `nightly-regression` issue path). The scope and rotation
below remain the aspirational end state; no campaign has run yet and no
crash-free claim is made until the first nightly completes.

### I — Close-out

`docs/phase-10/README.md` (trust-boundary table, mutation-coverage summary,
fuzz log, benchmark tables, qualification matrix with expectations,
provenance table, pinned SHAs, rotation procedure), feature-map capability
rows and ownership for the new modules and scripts, and `WORKFLOW_STATE.md`
(Phase 10 done, verification counts, release-gate list emptied of closed
items, next action Phase 11 distribution).

## PR sequence

| PR | Workstream | New gate additions | Merged when |
|---|---|---|---|
| plan | — | none (docs only) | check.py green |
| 1 | A | `malformed_input_gate`; regressions with tests | check.py green + smoke |
| 2 | C | deadline tests; ci.md gap paragraph removed | check.py green; timeout smoke |
| 3 | D | `qualification` release-blocking CI job | build/msrv/release-smoke/qualification green |
| 4 | E | `provenance_verification` gate | check.py green |
| 5 | F | BENCHMARKS.md numbers | spike green; numbers cited in docs |
| 6 | G | `action_pins` checker | check.py green |
| 7 | B | fuzz targets; one recorded clean campaign | nightly fuzz job green |
| 8 | H | perf baseline; overhead proof | nightly perf job green |
| 9 | I | docs and state close-out | full gate + smokes |

## Risk register

| Risk | Handling |
|---|---|
| Wall-clock assertions flake on loaded CI runners | Disjunctive integration assertions (PR 2); perf gates nightly-only (PR 8) |
| libFuzzer needs clang; none locally | CI-first campaigns; the mutation harness is the local net |
| Fuzz crate pollutes purity/MSRV gates | Separate workspace, documented exemption |
| Toolchain drift breaks qualification | Pinned setup; cited-fact expectation updates |
| "Fixing" a crash by suppressing an unknown | Golden-verdict rule: INCOMPLETE to PASS needs documented justification |
| Deadline default wrong for real workloads | 10-60x headroom over fixtures; configurable 1-3600 s; benchmark numbers justify it |
| Dataset schema churn breaking the alpha API | Additive fields only; `dataset_version` bump on content change |
| Scope creep into Phase 11 (distribution) | Explicitly out of scope; only pinning is in |

## Accepted decisions (2026-12-05)

All five recommendations were accepted without modification:

1. **Deadline defaults**: 60 s per invocation; `--deadline-seconds` accepts
   1-3600; out of range is a controlled exit-2 configuration error.
2. **Environment**: CI-first — qualification builds and libFuzzer campaigns
   run on GitHub ubuntu runners; local Windows uses the deterministic
   mutation harness; all scripts stay WSL-portable for later local use.
3. **Benchmarks**: std-only spike crate; the rejected `criterion`
   alternative is recorded with rationale.
4. **Fuzzing**: 15 minutes per target, rotating nightly across the ten
   targets; one recorded triaged campaign gates PR 7.
5. **Qualification**: a new release-blocking `qualification` CI job from day
   one; the `build` job id is never renamed (branch protection).

"Proceeding to implement" after these terms were presented constitutes
acceptance of this plan and of these decisions.