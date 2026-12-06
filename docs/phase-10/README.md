# Phase 10 — Hardening and release qualification

Phase 10 makes abigate releasable. Phases 1-9 built the analysis; this phase
proves the analysis holds up under adversarial bytes, bounded wall-clock
budgets, verified data, real toolchains, and a pinned supply chain — and it
converts five release-blocking follow-ups into closed gates.

Nothing about the analysis semantics changes here. The frozen contracts
(`docs/phase-0/`) still define the verdicts, the output shape, and the
invariants; Phase 10 adds the machinery that keeps those contracts honest under
conditions the earlier phases assumed away.

## What shipped

| Workstream | Deliverable | Gate closed |
|---|---|---|
| A | Seeded malformed-input gate (`scripts/mutate_fixtures.py`, `scripts/check_malformed.py`, `scripts/minimize_case.py`) with a golden-verdict rule | — |
| B | (deferred by the plan; see below) | — |
| C | Tool-internal wall-clock deadline (`src/deadline.rs`, `--deadline-seconds`) | (a) analysis deadline |
| D | Real-toolchain qualification (`fixtures/phase10/qualification/`, release-blocking CI job) | (c) real compiler output |
| E | Dataset provenance verifier (`scripts/verify_dataset_provenance.py`) | (b) dataset provenance |
| F | ruzstd benchmark spike (`spikes/ruzstd-bench/BENCHMARKS.md`) | (d) decode performance claims |
| G | GitHub Action SHA pinning + `scripts/check_action_pins.py` | (e) CI supply chain |
| H | Std-only perf harness (`spikes/perf-bench/`) | — |
| I | This close-out | — |

Workstream B (coverage-guided libFuzzer targets in a `fuzz/` crate) was scoped
in the plan but deliberately deferred: the seeded mutation gate from A already
provides the local, clang-free invariant checker, and the Windows dev machine
cannot run libFuzzer campaigns. The invariant checker A introduced is the
oracle a future fuzz crate reuses; the deferral is recorded in
`WORKFLOW_STATE.md` rather than dropped silently.

## Release gate (a): the wall-clock deadline

Analysis is bounded *deterministically* by byte/entry/instruction/function/
call-edge/overlay-operation caps (`src/input.rs`). Those caps bound the *work*,
not the *time*: a pathological input inside the caps can still stall. The
deadline (`src/deadline.rs`, `--deadline-seconds`, default 60 s, range
0-3600) is the outer net.

Design decisions that matter:

- **Outer net, not a control.** Deterministic caps stay authoritative for
  output content; the deadline only decides whether the run completes. A
  budget of 0 is a degenerate deterministic stop that tests use.
- **Checkpoint reuse.** Checks run exactly where the caps already are — per ELF
  object, per recovered function in the instruction sweep, per archive member,
  per image layer — so no new control flow, threads, or `catch_unwind` was
  introduced.
- **Fail closed into existing wiring.** One reason pushed into
  `AnalyzedArtifact::resource_limits` already becomes a non-waivable,
  non-acknowledgeable `RESOURCE_LIMIT` finding, so the verdict is `INCOMPLETE`
  and the exit code is 2. Evidence names the budget and the checkpoint; no
  durations or timestamps enter the report, so determinism is unchanged for
  every in-budget run.
- **One deadline per invocation.** A slow artifact stops the run; a later
  artifact is not analyzed without budget.
- **Measured free.** `spikes/perf-bench` shows a 0.00% median per-case ratio
  with the deadline enabled.

## Release gate (c): real-toolchain qualification

`fixtures/phase10/qualification/` builds 13 artifacts from 11 committed sources
with real gcc 15, g++, rustc, and musl-gcc on the CI runner, and
`scripts/verify_qualification.py` checks 32 expectation entries (273 checks)
against them. The job is release-blocking.

The governing rule is **anti-self-confirmation**: every expectation derives
from a toolchain or dataset fact — a `-march` flag, a linked libstdc++, a GNU
property, a dataset ceiling — never from abigate output. A mismatch indicts
the product or the dataset; that is the entire value of the gate.

Three design decisions carry most of the weight:

1. **ISA-exact fixtures are freestanding** (`-nostdlib -static`, own `_start`
   in inline asm, exit via syscall). The artifact then contains only the
   fixture translation unit, so the ISA it requires is exactly what the flags
   asked for. The first full CI run proved why: the runner image
   (ubuntu-26.04, glibc 2.43) carries CET/IBT (`endbr64` maps to the unmapped
   `cet_ibt` feature → `ANALYSIS_LIMIT` on every target), declares an ISA above
   baseline even without `-march`, and links a *statically* linked glibc that
   is itself a v2+ artifact.
2. **Fixture `_start` exits without calling the payload.** A direct
   entry-to-`main` call edge makes the whole payload startup-reachable and
   turns every ISA fact under test into the STARTUP class. This was found by
   the gate itself on the first run.
3. **Expectations are exact where the build pins the fact, structural where
   the runner can drift.** Runner-dependent parts (which namespace a missing
   symbol manifests in, whether the CET-enabled crt turns a clean artifact
   `INCOMPLETE`) are structural with the runner property named per entry;
   the exact forms assert the classes that are the toolchain's own fact.

Four runner/product findings are recorded in
`docs/phase-10/qualification.md`, headlined by the `endbr64` over-conservatism
(since fixed: `src/cpu.rs` now maps `CET_IBT` to nothing, a NOP-encoded marker
that imposes no CPU requirement — see the `NO_REQUIREMENT_FEATURES` addendum)
and the observation that a gcc-15 build with `-fcf-protection=none` emits no
GNU ISA property, so `-march` facts are asserted at the instruction level.

## Release gate (b): dataset provenance

`data/targets/build_dataset.py` now emits per-profile provenance (source,
source URL, method, verification state, capture date) and derives the
provisional flag from the verification state. 15 of 23 profiles are verified
against release-notes or specification URLs; 8 (the newest and interim
profiles) are provisional and force `INCOMPLETE` rather than silently trusting
uncited ceilings. `scripts/verify_dataset_provenance.py` fails the gate on a
profile that is neither verified nor provisional.

## Release gate (d): the ruzstd envelope

`spikes/ruzstd-bench/BENCHMARKS.md` records 593-763 MiB/s streaming decode for
compressible payloads under the production byte budget, a 512 MiB bomb bounded
to the 256 MiB archive budget in 0.34 s, and the honest position: the C backend
stays banned by the purity audit, so the release claim is the documented
envelope plus the budget and deadline bounds. The spike also pinned two
behaviors worth knowing: ruzstd's *encoder* panics on `CompressionLevel::Best`
(production never compresses; the fixture packer uses `Fastest`), and a frame
with one flipped mid-frame byte decodes to plausible garbage rather than
erroring — frames without checksums carry no integrity protection, so the
decoded bytes face the tar member checksums, the zip CRC-32, and the
ELF/JSON structure checks downstream.

## Release gate (e): the pinned supply chain

All ten third-party `uses:` references in both workflows now pin to allowlisted
commit SHAs with version comments, and `scripts/check_action_pins.py` enforces
the pin form in the unified gate. Moving tags (`@stable`, `@master`) are
exactly why pinning matters; rotation is a documented procedure, not an
accident.

## Workstream A: the malformed-input gate

`scripts/mutate_fixtures.py` generates a seeded adversarial corpus from the
committed fixtures plus synthesized magic-header stubs: boundary truncations,
header-field bit flips, magic corruption, size/count-field inflation (the
classic parser-abuse class, with tar checksums recomputed so the parser reaches
the size logic), path-dangerous names, nested compression, mid-member
truncation, polyglots, self-concatenation.

`scripts/check_malformed.py` runs the compiled CLI over every case and enforces
four invariant classes: exit code in {0, 1, 2}; no panic or abort markers; a
verdict recomputed independently from the findings; a per-case wall-clock
guard. Per-case outcomes are compared against the committed golden file, so a
parser change that turns an `INCOMPLETE` into a `PASS` fails the gate until the
golden is updated in the same PR — the update *is* the documented
justification, visible in the diff.

Two host-dependence bugs in the harness itself were caught and fixed during
integration, both recorded in the trust-boundary doc: the seed set must be the
git-tracked file set (a filesystem walk sees `__pycache__` and the zstd
packer's `target/`), and the seed bytes must be the committed blobs
(`core.autocrlf=true` rewrites line endings on checkout, so a text fixture is
CRLF on one host and LF on another). The gate is byte-identical on every host
as a result.

## Workstream H: the performance harness

`spikes/perf-bench` times in-process analyze + evaluate over the committed
corpus: ~0.5 s for 104 cases, one deliberate gzip-bomb fixture at ~99% of the
total, every realistic artifact sub-millisecond, and a 0.00% median per-case
deadline overhead. The rejected alternative (criterion) is recorded with
rationale: a transitive dev-dependency chain for a fixed corpus, a median,
and a tolerance is a bad trade in a repository whose selling point is a
minimal, pure, locked graph.

## Verification

```text
python scripts/check.py: exit 0
195 library tests | 20 CLI | 20/9/19/7/18/27/22 phase 2-8 | 8 phase10 | 30 phase9 | 3 property | 1 spike
dependency purity audit: 38 packages
policy parity gate: 7 accepted, 10 rejected
malformed input gate: 256 cases, 0 violations
dataset provenance gate: 23 profiles, 15 verified, 8 provisional
action pin gate: 12 references pinned

CI on the phase branch: build, msrv, release-smoke, qualification all green
```

## Not done in Phase 10

- Coverage-guided fuzz targets (workstream B) — deferred, not dropped; see
  above.
- Unversioned imports (notably the musl loader, which has no symbol-version
  ABI) remain a separate `ANALYSIS_LIMIT` cause: abigate checks symbol-version
  requirements, not per-symbol availability, so a dynamic musl artifact can
  still be `INCOMPLETE` (recorded in `docs/phase-10/qualification.md`). The
  CET/IBT `endbr64` finding that headed that list is **fixed**: `src/cpu.rs`
  now maps `CET_IBT` to nothing, so a CET-enabled distro binary no longer
  forces `ANALYSIS_LIMIT`/`INCOMPLETE`.
- Phase 11 distribution: cargo-dist, uvx, npx, GitHub Action.
