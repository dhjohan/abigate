# Phase 3 — x86-64 instruction scanning (observed CPU requirements)

Phase 3 adds the first CPU-behavior analysis: executable sections of a raw
x86-64 ELF are decoded with `iced-x86` (pure Rust) and the observed instruction
set is evaluated against each target's CPU baseline.

## Scope

Supported:

- linear sweep of all `SHF_EXECINSTR` sections (non-executable sections are ignored);
- per-instruction `CpuidFeature` mapping into the dataset feature vocabulary via
  the curated table in `src/cpu.rs`;
- observed feature set + derived observed level (lowest x86-64-vN whose feature
  set contains the observed features);
- `UNGUARDED_ISA` violations with instruction-level evidence (virtual address,
  file offset, section, code, features; the example is an instruction actually
  missing on an affected target) for targets whose CPU baseline lacks observed
  features;
- declared (`GNU_PROPERTY_X86_ISA_1_NEEDED`) and observed requirements reported
  separately in `requirement.cpu`; both can fail a target;
- unmapped CPUID features preserved raw and reported as `ANALYSIS_LIMIT`;
- undecodable bytes counted (`coverage.unknown_instructions`) and reported as
  `ANALYSIS_LIMIT`; decode resyncs by skipping one byte;
- decode caps (`MAX_DECODE_BYTES`, `MAX_INSTRUCTIONS`) reported as
  `RESOURCE_LIMIT` when hit;
- deterministic evidence samples (first N in decode order).

Not supported yet (Phases 4/5):

- `.eh_frame` FDE function recovery, so no `STARTUP_ISA_UNSUPPORTED`;
- CPUID/XGETBV/IFUNC dispatch-guard recognition, so no `SAFE_DISPATCHED` /
  `UNKNOWN_DISPATCH`; every observed instruction is treated as unguarded and
  the effective unguarded level equals the observed level.

## Known limitation: linear sweep over raw bytes

Executable sections can contain non-code bytes (jump tables, constant pools,
alignment padding). The sweep may decode some of those bytes as instructions,
so findings are deliberately worded **“may fault if executed”** and the evidence
says `linear sweep; may include non-code bytes`. Phase 4's function recovery
narrows this. Never use “certain SIGILL” here.

## Curated mapping policy

`cpuid_features()` alone is not sufficient for verdicts
(`docs/phase-0/dependency-decisions.md`). `src/cpu.rs` maps each relevant
`CpuidFeature` to the dataset vocabulary (`data/targets/build_dataset.py`):

- level features: v1 cmov/cx8/fxsr/mmx/sse/sse2; v2 +cx16/lahf_lm/popcnt/
  sse3/sse4_1/sse4_2/ssse3; v3 +avx/avx2/bmi1/bmi2/f16c/fma/lzcnt/movbe/
  osxsave/xsave; v4 +avx512bw/cd/dq/f/vl;
- baseline features present on every x86-64 CPU (X64, FPU, legacy INTEL*/FPU*
  flags, CPUID, MSR, TSC, SYSCALL, SEP, CLFSH, MULTIBYTENOP, PAUSE)
  carry no requirement; RDTSCP is deliberately **not** baseline (not universal
  on older x86-64 CPUs) and is reported as unmapped;
- `CET_IBT` carries no requirement for a different reason, and lives in its own
  list (`NON_REQUIREMENT_IGNORED`) rather than in the baseline one: iced-x86
  maps only `endbr64`/`endbr32` to it, and both are documented NOPs unless CET
  IBT is enforced, so an artifact containing them runs on a CPU without CET.
  Mapping it to an unmapped requirement made every distro-built glibc artifact
  `INCOMPLETE`; the fix is the Phase 10 qualification finding of
  `docs/phase-10/qualification.md`. `CET_SS` and the shadow-stack instructions
  are not covered by that decision — they are real requirements and stay
  unmapped;
- anything else is preserved raw (lowercased debug name) in
  `unmapped_features` and reported as `ANALYSIS_LIMIT`, never silently dropped.

## Fixtures and tests

- `fixtures/phase3/make_elf_fixtures.py` generates synthetic ELFs with known
  `.text` bytes (`baseline_v1`, `avx2_text`, `avx512_text`, `mixed_junk`,
  `rodata_avx2`, `rdtscp_text`, `sse_then_avx2`, `cet_ibt_text`,
  `endbr64_with_avx2`); fixtures are checked in.
- Integration tests: `tests/phase3.rs`. Unit tests for the mapping, level
  derivation, resync, and caps live in `src/cpu.rs` / `src/elf.rs`.

## Exit gate

```sh
cargo fmt -- --check
cargo test
cargo tree --target x86_64-unknown-linux-gnu -e normal,build
```

Representative CLI checks:

```sh
abigate check fixtures/phase3/avx2_text.elf --target cpu:x86-64-v2,cpu:x86-64-v3
# FAIL, exit 1: v2 FAIL (UNGUARDED_ISA, avx2), v3 PASS

abigate check fixtures/phase3/avx512_text.elf --target cpu:x86-64-v3,cpu:x86-64-v4
# FAIL, exit 1: v3 FAIL, v4 PASS

abigate check fixtures/phase3/rodata_avx2.elf --target cpu:x86-64-v2
# PASS, exit 0: non-executable .rodata is not scanned

abigate check fixtures/phase3/mixed_junk.elf --target cpu:x86-64-v1
# INCOMPLETE, exit 2 strict; exit 0 with --allow-incomplete
```

## Verified result

Verified locally with Rust on 2026-11-30:

- `cargo fmt -- --check` passes.
- `cargo test` passes: 24 library tests, 10 generic CLI tests, 15 Phase 2 tests,
  9 Phase 3 integration tests (including the RDTSCP unmapped-feature test and
  the evidence-example selection regression test).
- Linux-target dependency audit adds only `iced-x86 1.22.0` and `lazy_static`;
  no `cc`, `zstd-sys`, `libc`, or `capstone` pattern is present.
- JSON output is byte-stable across repeated runs.
