# Phase 14 - Target runtime model

Status: **accepted**. Shipped in `0.2.0` on branch `phase-14-symbol-inventory`
(stacked on `phase-14-contract`). This document records the decisions; the
execution record and the reviewed verdict flips are in `README.md`.

## Problem

An ordinary dynamically linked glibc binary could only ever be proven
incompatible, never compatible:

- `src/evaluate.rs::evaluate_imports` emitted an `ANALYSIS_LIMIT` for every
  versioned import whose version the target provides, because only the version
  requirement was checked, never symbol presence.
- `src/evaluate.rs::evaluate_needed` recorded every non-core `DT_NEEDED` as
  unresolved for a raw ELF, because system-library provisioning was not modeled.

A gate that can only say `FAIL` or `INCOMPLETE` is a red light, not a gate.

## Decisions

1. **Data source: upstream-derived snapshots.** Real distro rootfs/container
   images are rejected: `AGENTS.md` forbids committing real container images,
   inspecting a rootfs would make dataset regeneration host- and
   network-dependent (the reproducibility gate requires byte-identical
   regeneration on any host), and a maintainer-side image snapshot goes stale
   invisibly. The dataset is generated from pinned upstream release tarballs,
   cited by URL and sha256, and refreshed only by
   `data/targets/fetch_sources.py`.
2. **Scope: the glibc runtime family plus `libgcc_s.so.1`.** The five glibc
   runtime sonames come from glibc's own x86_64 `.abilist` files; the libgcc
   unwind symbols come from GCC's version script. `GLIBCXX`/`CXXABI` and musl
   are deferred to v0.3. `libgcc_s` is included because a dynamically linked
   Rust or C binary imports `_Unwind_Resume@GCC_3.0`, and `GCC_` is an
   unsupported namespace today - without it the tool's own primary audience
   still could not get a green gate.
3. **Namespace handling: raw-token inventory lookup, never a namespace
   promotion.** `elf::normalize_version` and `VersionKind` are unchanged. The
   inventory matches the literal `symbol@VERSION` token. Promoting `GCC_` into
   `KNOWN_VERSION_PREFIXES` would turn today's `ANALYSIS_LIMIT` into a hard
   `MissingSymbolVersion` FAIL on targets without the inventory - a new
   false-FAIL surface.
4. **`provided_libraries` is limited to the glibc runtime plus libgcc_s.**
   Claiming a distro target provides `libz.so.1` or `libssl.so.3` is a claim
   about the deployment image, not the distro; a slim or distroless container
   lacks them and the gate would silently pass.
5. **Version: `0.2.0`.** The `v0.1.x` series is analyzer-invisible in this
   repository (v0.1.1-v0.1.4 are packaging changes); this release bumps the
   dataset schema and changes verdicts. AArch64 + Go moves to v0.3.

## Dataset contract

Additive fields on the embedded dataset (`src/targets.rs`,
`data/targets/dataset.json`):

```json
{
  "schema_version": "abigate.targets/0.2.0",
  "dataset_version": "2026-12-13.1",
  "symbol_inventories": [
    {
      "id": "glibc-2.28",
      "source_url": "https://ftp.gnu.org/gnu/libc/glibc-2.28.tar.xz",
      "tarball_sha256": "b1900051afad76f7a4f73e71413df4826dce085ef8ddb785a945b66d7d513082",
      "method": "glibc x86_64 .abilist union (sysdeps/unix/sysv/linux/x86_64/64)",
      "libraries": {
        "libc.so.6": {"namespace": "GLIBC", "symbols": ["memcpy@GLIBC_2.14"]}
      }
    }
  ],
  "profiles": [
    {
      "id": "rhel8-x86_64",
      "abi": {
        "kind": "glibc",
        "provided_libraries": ["libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1", "libgcc_s.so.1"],
        "inventories": ["glibc-2.28", "libgcc-gcc-13"]
      }
    }
  ]
}
```

Per-profile data is a pointer list, so the dataset grows with distinct upstream
releases rather than with profiles times symbols. The generated dataset is
1.16 MB with 8 inventories and 25,873 symbol tokens.

## Soundness contract

An import is reported as satisfied for a target only when:

1. the soname matches exactly;
2. the exact `symbol@RAW_VERSION` token is in a cited inventory for that
   soname;
3. the version node is already in the profile's `provided_symbol_versions` -
   the inventory can never out-claim the ABI ceiling;
4. `GLIBC_PRIVATE` keeps its dedicated violation;
5. musl targets never consult a glibc inventory;
6. anything absent reproduces the previous `ANALYSIS_LIMIT` wording, so missing
   data is neither an error nor a pass.

What a `PASS` asserts: the artifact's imports are provided by the cited
upstream releases, within the profile's recorded ABI ceiling. It does not
assert that every machine running the distro carries the same library build; a
distro-specific symbol removal is an accepted, documented residual risk.

## Provenance and gates

- `data/targets/fetch_sources.py` downloads the pinned tarballs, verifies their
  sha256, extracts the inventories, and writes deterministic snapshots. It is
  never run by `scripts/check.py`.
- `data/targets/build_dataset.py` merges the committed snapshots and bumps the
  dataset version. The reproducibility gate therefore stays offline.
- `scripts/verify_dataset_provenance.py` independently validates every
  inventory citation, the runtime-library whitelist, and the ceiling
  intersection, and prints the inventory and token counts.
- `src/targets.rs` validates the same invariants at load time; a unit test
  deletes one inventory entry and asserts the proof disappears.

## Verification

- The acceptance cases: `dynamic_modeled.elf` is `PASS` on rhel8, debian12,
  and ubuntu24.04; `dynamic_libgcc_unwind.elf` is `PASS` on rhel8;
  `dynamic_glibc_2_38.elf` is `PASS` on ubuntu24.04 and still `FAIL` on rhel8;
  `dynamic_glibc_2_28.elf` (an invented token) stays `INCOMPLETE`.
- The full suite, `python scripts/check.py`, the malformed-input golden, and
  both runtime smokes.
- `fixtures/phase10/qualification/expectations.json` was reviewed entry by
  entry: every OS-target entry is a CPU-only target, already `PASS`, or in an
  accepted `FAIL`/`INCOMPLETE` set. No expectation changed; the CI
  qualification job is the confirming run.

## Out of scope

`GLIBCXX`/`CXXABI` and musl inventories, AArch64 and Go `.gopclntab` (v0.3),
GOT/PLT and tail-call edges, IFUNC resolver bodies, kernel syscall floors,
directory inputs, report-schema changes, waivers, and exit-code mapping.
