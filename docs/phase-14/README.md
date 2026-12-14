# Phase 14 - Target runtime model

Landed on `phase-14-contract` (schema, validation, lookup) and the stacked
`phase-14-symbol-inventory` (pinned inventories, evaluation wiring, tests,
docs). Release version: `0.2.0`. Decision record: `plan.md`.

## What shipped

The target dataset now carries a runtime model:

- `provided_libraries` on every verified glibc profile: `libc.so.6`,
  `libm.so.6`, `libpthread.so.0`, `libdl.so.2`, `librt.so.1`,
  `libgcc_s.so.1`. Nothing outside that guaranteed runtime is claimed, so a
  slim deployment image cannot be silently assumed to carry `libz`/`libssl`.
- Eight cited symbol inventories (`symbol_inventories`): the x86_64 `.abilist`
  union for glibc 2.26, 2.28, 2.31, 2.34, 2.35, 2.36, and 2.39, plus the libgcc
  unwind symbols from GCC 13.2.0. Each is pinned by source URL and tarball
  SHA-256. 25,873 symbol tokens in total; the embedded dataset is 1.16 MB.
- Profiles cite inventories by id (`inventories`), so data grows with distinct
  upstream releases, not with profiles times symbols.
- `data/targets/fetch_sources.py` is the only refresh path (download, verify,
  extract). `build_dataset.py` reads the committed snapshots, so the
  reproducibility gate stays offline and host-independent.

An import is provided only when the exact `symbol@VERSION` token is inventoried
for that soname **and** the profile provides that version node. Exact soname,
exact token, no prefixes or globs. Anything absent reproduces the previous
`ANALYSIS_LIMIT`/`UNRESOLVED_DEPENDENCY` wording.

## Measured outcome

- `dynamic_modeled.elf --target rhel8,debian12,ubuntu24.04` -> `PASS` (0).
- `dynamic_libgcc_unwind.elf --target rhel8` -> `PASS` (0).
- `dynamic_glibc_2_38.elf --target rhel8` -> `FAIL` (1); `--target ubuntu24.04`
  -> `PASS` (0), where 0.1.4 said `INCOMPLETE`.
- `dynamic_glibc_2_28.elf --target rhel8` (invented token) -> `INCOMPLETE` (2).

## Reviewed verdict flips

Every changed assertion was edited by hand in this change. Nothing was
bulk-replaced.

| Suite | Test | Before | After | Why |
|---|---|---|---|---|
| `tests/phase2.rs` | `glibc_2_38_fails_rhel8_and_passes_ubuntu24` | ubuntu24.04 INCOMPLETE | ubuntu24.04 PASS | glibc 2.39 exports `__isoc23_strtol@GLIBC_2.38` |
| `tests/phase7.rs` | `wheel_is_recognized_and_nested_objects_are_named` | INCOMPLETE (2) | PASS (0) | contained ELFs import only provided glibc tokens; the bundled dep stays informational |
| `tests/phase7.rs` | `variant_declared_level_must_be_provided_by_the_target` (rhel8 + `--cpu v3` half) | INCOMPLETE (2) | PASS (0) | same |
| `tests/phase7.rs` | `node_package_is_recognized_and_declarations_are_consistent` | INCOMPLETE (2) | PASS (0) | same |
| `tests/phase8.rs` | `oci_clean_layout_is_incomplete_for_symbol_modeling` (renamed `oci_clean_layout_passes_with_the_runtime_model`) | INCOMPLETE (2) | PASS (0) | one modeled ELF layer |
| `tests/phase8.rs` | `opaque_directory_marker_drops_every_lower_layer_member_below_it` | INCOMPLETE (2) | PASS (0) | remaining files modeled; removed files still absent |
| `tests/phase8.rs` | `whiteout_of_a_directory_removes_the_whole_subtree` | INCOMPLETE (2) | PASS (0) | same |

No violation disappeared: the `MISSING_SYMBOL_VERSION` assertions in those
tests are unchanged, and the tests that keep an invented token still assert
`INCOMPLETE`.

## Malformed-input golden

The adversarial corpus is seeded from the tracked fixture set, so adding two
fixtures reshuffled it (203 -> 205 seeds) and every case id changed. The golden
was regenerated once after the corpus stabilized. Per-case ids are not
comparable across corpora, so the review point is the invariant checker: it
recomputes every verdict from its findings and forbids panics, hangs, and
out-of-contract exits. Final state: `256 cases, 0 violations` (18 `PASS`, 36
`FAIL`, 140 `INCOMPLETE`, 62 controlled errors). The two invented-token fixture
cases that must stay `INCOMPLETE` are asserted directly by `tests/phase2.rs`.

## Qualification corpus

`fixtures/phase10/qualification/expectations.json` was reviewed entry by entry.
Every OS-target entry is either a CPU-only target (no ABI path), already
`PASS`, or in an accepted `FAIL`/`INCOMPLETE` set (`verdict_any_of`). No
expectation changed. The release-blocking qualification job is the confirming
run, since it needs the Linux toolchain this host does not have.

## What stays INCOMPLETE on purpose

- `GLIBCXX`/`CXXABI` imports and musl's unversioned imports (v0.3).
- Symbols outside the cited inventories, including invented fixture tokens.
- Libraries outside the modeled runtime (`libz`, `libssl`, ...).
- Non-x86 ELF, dispatch without a proof, resource limits, and every other
  pre-existing cause.

## Dataset corrections that rode along

- glibc exports `GLIBC_2.2.6`, `GLIBC_2.3.2`, `GLIBC_2.3.3`, and `GLIBC_2.3.4`;
  the generator previously omitted them, so an artifact requiring one of those
  nodes failed on every target. The provided-version sets now include them.
- `libgcc_s.so.1` provides `GCC_3.0`, `GCC_3.3`, and `GCC_4.2.0`; the profiles
  now record those nodes so the cited unwind inventory passes the ceiling check.

## Verification

- `cargo test --workspace --all-targets --locked`: green (232 library tests
  plus every integration suite).
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
  and `cargo fmt -- --check`: green.
- `python scripts/verify_dataset_provenance.py`: 23 profiles, 15 verified,
  8 provisional; 8 inventories, 25,873 tokens.
- `python scripts/check_malformed.py`: 256 cases, 0 violations.
- `python scripts/check_release_version.py`: crate, three lockfiles, Python,
  npm, Action examples, and README agree on 0.2.0.
- `python scripts/check.py`: green (recorded in `WORKFLOW_STATE.md` when the
  release branch is committed).

## Residual risk

A distro could remove a symbol from an old version node while upstream still
lists it. A `PASS` therefore asserts "provided by the cited upstream release,
within the profile's recorded ABI ceiling", not "present on every machine
running that distro". Accepted and documented; the ceiling intersection, the
provenance gate, and the case-study corpus are the mitigations. Vendor
backports run in the conservative direction (`INCOMPLETE`, never a false
`PASS`).
