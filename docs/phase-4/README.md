# Phase 4 — `.eh_frame` function recovery + startup classification

Phase 4 recovers function boundaries in stripped binaries and classifies
startup-reachable code, enabling the stronger `STARTUP_ISA_UNSUPPORTED` verdict
for instructions that provably run at startup.

## Scope

Supported:

- `.eh_frame` FDE recovery with `gimli` (pinned pure-Rust, per
  `docs/phase-0/dependency-decisions.md`), capped at `MAX_FUNCTIONS`; a malformed
  `.eh_frame` degrades to `ANALYSIS_LIMIT` (INCOMPLETE) with linear-sweep
  fallback instead of aborting the whole analysis — never a panic;
- symtab fallback for function ranges when `.eh_frame` is absent but a symbol
  table exists;
- deterministic synthetic names (`fcn_0x…`) for FDE-only stripped binaries;
- de-overlap of duplicate/overlapping FDEs (counted in coverage notes);
- per-function decoding via the Phase 3 scanner; uncovered executable bytes are
  still linear-swept, so observed coverage is unchanged;
- startup set = ELF entry point, `.init_array` targets, the `.init` section,
  `_init`/`_start` symbols. A pointer outside every recovered function marks a
  small conservative window — but only when at least one function was
  recovered; with zero recovered functions nothing is proven startup;
- `STARTUP_ISA_UNSUPPORTED` (violation) for unsupported instructions in startup
  functions, worded "incompatible with target on startup path" (the stronger
  wording is allowed only here, per `docs/phase-0/analysis-contract.md`);
- `UNGUARDED_ISA` ("may fault if executed") for everything else;
- findings carry `location.symbol_or_function`; coverage reports
  `functions_recovered`, `functions_total_estimate`, uncovered bytes;
- if `.eh_frame` and symtab are both absent, `ANALYSIS_LIMIT` is reported
  whenever some observed feature is missing on a requested target (otherwise
  the linear sweep already covers every executable byte and recovery could not
  change the verdict).

Implemented later beyond Phase 4: call-graph edges and conservative
`UNKNOWN_DISPATCH` reporting (Phase 5). Still not supported: a proven
`SAFE_DISPATCHED` verdict, indirect-edge following (GOT/PLT), and tail-call
edges.

## Fixtures and tests

- `fixtures/phase4/make_elf_fixtures.py` generates 17 synthetic ELFs covering
  startup classification, recovery fallbacks, malformed unwind data, duplicate
  section names, and address-range bounds; checked in.
- `tests/phase4.rs`: 19 integration tests covering startup vs unguarded classes,
  recovery and analysis-limit paths, malformed input, section identity, address
  bounds, CPU overrides, and determinism.
- Unit tests: `src/ehframe.rs` (FDE recovery, malformed input).

## Exit gate

```sh
cargo fmt -- --check
cargo test
cargo tree --target x86_64-unknown-linux-gnu -e normal,build
```

Representative CLI checks:

```sh
abigate check fixtures/phase4/startup_avx2.elf --target cpu:x86-64-v2
# FAIL, exit 1: STARTUP_ISA_UNSUPPORTED in _start

abigate check fixtures/phase4/nonstartup_avx2.elf --target cpu:x86-64-v2,cpu:x86-64-v3
# FAIL, exit 1: UNGUARDED_ISA in helper; v3 PASS

abigate check fixtures/phase4/malformed_eh_frame.elf --target cpu:x86-64-v1
# INCOMPLETE (ANALYSIS_LIMIT), exit 2 strict; exit 0 with --allow-incomplete
```

## Verified result

Verified locally on 2026-12-01 with Rust `1.100.1` after the scan-robustness fix and cleanups:

- `cargo fmt -- --check` passes.
- `cargo test` passes: 29 library tests, 10 generic CLI tests, 15 Phase 2 tests,
  9 Phase 3 tests, 19 Phase 4 integration tests (including per-class evidence
  sample pools, zero-FDE handling, malformed-`.eh_frame` degradation, the
  no-recovery negative case, the dataset feature-set equality test, plus
  duplicate-section identity and address-bounds regressions), and 7 Phase 5 tests.
- Linux-target dependency audit adds only `gimli 0.34` (+`stable_deref_trait`,
  `fallible-iterator`); no `cc`, `zstd-sys`, `libc`, or `capstone` pattern.
- JSON output is byte-stable across repeated runs.
