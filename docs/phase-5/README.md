# Phase 5 — call edges + conservative dispatch recognition

Phase 5 extends startup reachability through direct call edges and reports
dispatch idioms conservatively.

## Scope

Supported:

- direct `call rel32` edges collected per instruction (`FlowControl::Call`),
  capped at `MAX_CALL_EDGES`;
- transitive closure from startup functions (entry point, `.init_array`, `.init`,
  `_init`/`_start`) through those edges: unsupported instructions in callees now
  also produce `STARTUP_ISA_UNSUPPORTED` with reason `startup call edge`;
- indirect calls (`FlowControl::IndirectCall`) are never followed; they are
  counted in `coverage.unresolved_indirect_edges`;
- CPUID and XGETBV idioms per function, and IFUNC resolver symbols (symtab and
  dynsym), reported as `UNKNOWN_DISPATCH` (warning) whenever some observed
  feature is missing on a requested target;
- samples' startup flags are backfilled after the closure so evidence points at
  the actually-startup-reachable function.

Not supported yet:

- `SAFE_DISPATCHED`: nothing is proven guarded yet. CPUID/XGETBV/IFUNC idioms
  are reported as `UNKNOWN_DISPATCH`, never as a false SAFE. A proven guard
  recognizer is a later phase;
- indirect-edge following (GOT/PLT resolution);
- tail-call (`jmp`) edges.

Bug fixed in passing: `has_eh_frame` was always false (assigned from
`scan.functions` before it was populated); it is now computed from the local
function list, so the "no recovery info" rule only fires when recovery actually
failed.

## Fixtures and tests

- `fixtures/phase5/make_elf_fixtures.py` generates six ELFs (single/transitive
  call chains, non-startup, CPUID, IFUNC, indirect call); checked in.
- `tests/phase5.rs`: 7 integration tests (edge classes, transitive closure,
  unknown-dispatch vs no-SAFE, indirect-edge coverage, determinism).

## Exit gate

```sh
cargo fmt -- --check
cargo test
cargo tree --target x86_64-unknown-linux-gnu -e normal,build
```

Representative CLI checks:

```sh
abigate check fixtures/phase5/call_chain_startup.elf --target cpu:x86-64-v2
# FAIL, exit 1: STARTUP_ISA_UNSUPPORTED in helper_avx2 (startup call edge)

abigate check fixtures/phase5/ifunc_dispatch.elf --target cpu:x86-64-v2
# FAIL, exit 1: UNGUARDED_ISA + UNKNOWN_DISPATCH
```

## Verified result

Verified locally on 2026-12-01:

- `cargo fmt -- --check` passes.
- `cargo test` passes: 29 library tests, 10 generic CLI tests, 15 Phase 2 tests,
  9 Phase 3 tests, 15 Phase 4 tests, 7 Phase 5 integration tests.
- Linux-target dependency audit: no `cc`, `zstd-sys`, `libc`, or `capstone`.
- JSON output is byte-stable across repeated runs.
