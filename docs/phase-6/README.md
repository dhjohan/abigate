# Phase 6 — archives + bundled dependency resolution

Phase 6 extends the analyzer from single raw-ELF files to archive packages and
resolves package-local `DT_NEEDED` dependencies through `RPATH`, `RUNPATH`, and
`$ORIGIN`.

## Scope

Supported:

- input formats detected by magic bytes: raw ELF, tar, gzip-compressed tar
  (`tar.gz`), zstd-compressed tar (`tar.zst`), and zip (both stored and deflate
  entries; Docker/OCI archives are a later phase);
- gzip through `flate2` with the pure-Rust `miniz_oxide` backend and zstd
  through the pure-Rust `ruzstd` decoder (both decisions are recorded in
  `docs/phase-0/dependency-decisions.md`; no `zstd-sys`, `libz-sys`, or C
  library is linked);
- a compressed payload that is a tar stream is unpacked as a package; a
  compressed payload that is a single bare ELF is analyzed as one object named
  after the file stem;
- ELF discovery by magic bytes, not filename: non-ELF members are skipped and
  recorded in `coverage.notes`; directories, symbolic links, hard links, and
  device/fifo members are recorded as skipped members with a reason;
- explicit archive budgets: `MAX_ARCHIVE_INPUT_BYTES`,
  `MAX_ARCHIVE_ENTRIES`, `MAX_ARCHIVE_ENTRY_BYTES`, and
  `MAX_ARCHIVE_TOTAL_BYTES` in `src/input.rs`. Budget exhaustion produces
  `coverage.notes` plus `RESOURCE_LIMIT`-class uncertainty (INCOMPLETE), never
  a panic and never a silent pass;
- per-object analysis: every ELF member keeps full provenance
  (`artifact_path` = the archive on the command line, `object_path` = the
  logical member path inside the archive), and each member is evaluated with
  the same declared-ISA, symbol-version, linkage, observed-ISA, startup, and
  dispatch rules as a raw ELF;
- bundled dependency resolution in `src/deps.rs`: `DT_NEEDED` sonames other
  than the core loader set are matched against package members using the
  object's own directory, `$ORIGIN`/`${ORIGIN}` expansion (including `..`
  segments), `DT_RUNPATH` before `DT_RPATH`, and exact member-path matching.
  Resolved edges produce `BUNDLED_DEPENDENCY` (informational, keeps
  provenance); unresolved or present-elsewhere edges produce
  `UNRESOLVED_DEPENDENCY` (warning, INCOMPLETE); unsupported runpath tokens
  such as `$LIB` or `$PLATFORM` produce `UNSUPPORTED_RUNPATH_TOKEN` (warning).

Not supported yet:

- finding the strongest `PASS`/`FAIL` verdict for a *system* library that the
  target distro would provide: only core loader sonames are known, so any other
  `DT_NEEDED` outside the package stays a warning rather than a pass;
- Python wheels (`.whl` uses a different metadata model and is Phase 7);
- Docker `save` archives and OCI image-layout archives (whiteouts, opaque
  directories, layer ordering) — Phase 8;
- `SAFE_DISPATCHED` guard recognition — unchanged from Phase 5.

## Nested-object contract

The report shape is additive:

- `artifacts` gains one row per ELF object inside an archive: `logical_path`
  is the member path, `source` is the archive path, and `format` is `raw-elf`.
- `findings[].object_path` now names the member path for package objects and
  the artifact path for raw ELF inputs.
- `coverage` gains optional `archive_entries` and `archive_elf_objects`.

Member order inside an archive is not trusted for report identity: findings are
sorted by `Report::sort` and coverage notes are prefixed with the object path,
so repeated runs are byte-identical.

## Fixtures and tests

- `fixtures/phase6/make_archive_fixtures.py` generates the ELF members under
  `fixtures/phase6/elf/` and the archives `bundle_*.tar`, `bundle_*.tar.gz`,
  `bundle_minimal.tar.zst`, `bundle_origin.zip`, and `bundle_broken.tar`.
  The zstd member is packed by the pinned pure-Rust helper
  `fixtures/phase6/zstdpack/` (its own locked workspace, like the dependency
  spike) because Python 3.13 has no stdlib zstd.
- `tests/phase6.rs`: 12 compiled-CLI integration tests covering nested-object
  provenance, `$ORIGIN` resolution, gzip/zstd/zip inputs, unresolved
  dependencies, unsupported runpath tokens, archives without ELFs, truncated
  tars, `--require-static` across members, nested symbol-version violations,
  and determinism.
- `src/archive.rs` unit tests cover tar checksum rejection, truncation,
  per-entry and total budgets, unsafe member paths, zip round-trips, missing
  end-of-central-directory records, and unsupported compression methods.
- `src/deps.rs` unit tests cover `$ORIGIN` resolution, present-elsewhere vs
  unresolved sonames, unsupported tokens, core-soname skipping, and absolute
  search paths.

## Exit gate

```sh
cargo fmt -- --check
cargo test
cargo tree --target x86_64-unknown-linux-gnu -e normal,build
```

Representative CLI checks:

```sh
abigate check fixtures/phase6/bundle_violation.tar --target cpu:x86-64-v2
# FAIL, exit 1: UNGUARDED_ISA for app/bin/app.elf and app/lib/libhelper.so.1

abigate check fixtures/phase6/bundle_origin.tar --target rhel8 --cpu x86-64-v3
# PASS, exit 0: BUNDLED_DEPENDENCY resolves libhelper.so.1 via $ORIGIN/lib

abigate check fixtures/phase6/bundle_missing_dep.tar --target rhel8
# INCOMPLETE, exit 2: UNRESOLVED_DEPENDENCY for libmissing.so.1
```

## Verified result

Verified locally on 2026-12-03:

- `cargo fmt -- --check` passes.
- `cargo test` passes across the workspace, including the Phase 6 compiled-CLI
  suite and the new `src/archive.rs` / `src/deps.rs` unit tests.
- Linux-target dependency audit: no `cc`, `zstd-sys`, `libc`, or `capstone`;
  the archive backend is `miniz_oxide` plus `ruzstd`, both pure Rust.
- JSON output is byte-stable across repeated runs.