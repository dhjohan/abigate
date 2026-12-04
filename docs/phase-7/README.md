# Phase 7 — wheels and Node native packages

Phase 7 adds package-format awareness on top of Phase 6 archive support:
platform-tag consistency for wheels, bounded PEP 825 variant-wheel metadata,
and declared-platform checks for Node native packages. Archive input handling,
bounded extraction, magic-byte ELF discovery, `$ORIGIN` resolution, and
per-object provenance are unchanged from Phase 6.

## Package detection

Package kind is decided by structure, not by file extension:

- **Wheel**: a zip whose members include a `*.dist-info/WHEEL` file. Reported
  `format` is `wheel`.
- **Node package**: a tar/tar.gz/tar.zst whose root contains `package.json`, or
  whose standard npm `package/package.json` metadata path is present. Reported
  `format` is `node-package`.

Anything else stays `tar`, `tar.gz`, `tar.zst`, or `zip` as in Phase 6.

## Wheel platform tags (PEP 600 subset)

Tags are read from the wheel's own `*.dist-info/WHEEL` `Tag:` lines rather
than the filename, so a renamed or mis-filed wheel is judged by what it
actually declares. Checks against contained ELF objects:

| Platform tag class | Check |
|---|---|
| `manylinux_<major>_<minor>_<arch>` | Contained ELFs must not require a `GLIBC` version above the tag ceiling → `PACKAGE_TAG_MISMATCH` (violation) |
| `manylinux1` / `manylinux2010` / `manylinux2014` | Mapped to their documented ceilings 2.5 / 2.12 / 2.17, then the ceiling check applies |
| `musllinux_<major>_<minor>_<arch>` | Contained ELFs must use a musl loader; a glibc loader is a `PACKAGE_TAG_MISMATCH` |
| arch component vs contained objects | Tag arch and contained ELF architectures must agree; both directions are reported |
| `any` | Declaring platform-independent contents while shipping ELF objects is a `PACKAGE_TAG_MISMATCH` |
| `linux_<arch>` (no glibc baseline) | Recorded as a coverage note; no ceiling is claimed, so no consistency verdict is produced |
| other platforms (macOS, Windows, …) | Recorded as a coverage note; outside the Linux tags evaluated here |

This is deliberately a **tag-consistency subset**, not manylinux conformance
validation: abigate compares declared claims against observed requirements and
reports mismatches; it does not certify policy compliance.

## PEP 825 variant wheels (bounded)

A wheel filename carrying a trailing variant label
(`{name}-{version}[-{build}]-{python}-{abi}-{platform}-{variant}.whl`) is
checked against `*.dist-info/variant.json`:

- Missing metadata for a declared label → `PACKAGE_TAG_MISMATCH` (violation).
- `$schema` is read from the URL path. Draft major `0` is supported; any other
  major, an unparseable schema, **or a missing `$schema` key** produces
  `ANALYSIS_LIMIT` (warning → strict exit `2`) rather than a guess.
  Unsupported metadata stops variant evaluation, it never produces a verdict.
- The metadata `variants` keys must include the filename's variant label.
  A mismatched label (or zero entries) → `PACKAGE_TAG_MISMATCH`.
- The `x86_64 :: level` feature is compared in two directions:
  - **Any-listed-value compatibility**: the requested target must provide at
    least one of the declared levels' feature sets. A target that provides
    none of them → `PACKAGE_TAG_MISMATCH`. This follows PEP 825's rule that
    "at least one value for every feature MUST be compatible".
  - **Under-declaration**: a declared level below the **highest** declared
    level, while contained objects observe a higher ISA →
    `PACKAGE_TAG_MISMATCH`.
- Values that do not map to an x86-64 level (e.g. `v5`, `avx2`) are reported
  as `ANALYSIS_LIMIT` and never silently skipped.
- A wheel `variant.json` must declare exactly one variant label for the wheel.
  Multiple labels are malformed artifact input and exit `2`; abigate does not
  evaluate a different variant's properties than the filename selected.
- Other namespaces and features are no longer ignored: each nonempty
  unsupported property produces `ANALYSIS_LIMIT`, because PEP 825 compatibility
  requires at least one compatible value for every declared feature.

## Node native packages

`package.json` is parsed under the same metadata size cap (1 MiB). Metadata over
the cap is a `RESOURCE_LIMIT`/`ANALYSIS_LIMIT` case, not silently missing
metadata. When `package.json` declares `cpu`, `os`, or `libc`, each contained
ELF object is compared:

- declared `cpu` (e.g. `x64`) against the object architecture → mismatch is a
  `PACKAGE_TAG_MISMATCH`;
- declared `libc` (`glibc` / `musl`) against the object's `PT_INTERP` loader →
  mismatch is a `PACKAGE_TAG_MISMATCH`;
- a musl object on a glibc target (or vice versa) additionally produces the
  existing `LINKAGE_POLICY_VIOLATION` from ELF linkage evaluation.

Absent declarations are recorded as a coverage note; they are never assumed.

## Fixtures and tests

- `fixtures/phase7/make_package_fixtures.py` generates the ELF members and the
  packages. Wheels carry real wheel filenames so variant labels are actually
  present in the filename:
  - consistent manylinux wheel (PASS),
  - manylinux tag lying about its glibc ceiling (violation),
  - manylinux 2.28 wheel with a nested bundled library (PASS),
  - aarch64-tagged wheel containing a foreign object (violation),
  - musllinux tag with a glibc loader (violation),
  - variant wheels: consistent `x86_64_v3`, under-declared `x86_64_v2`, a label
    with no `variant.json`, an unsupported `$schema` major version, a
    mismatched `variants` key, no `$schema` at all, a multi-value level list
    (`["v3","v2"]`), and an uninterpretable level value (`v5`),
  - Node packages: consistent glibc declarations (PASS without the symbol-presence
    limitation), contradictory `cpu`/`libc` declarations (violations), and a
    musl addon that passes an
    Alpine target and fails a glibc target.
- adversarial fixtures: `node_npm_layout.tar.gz` (npm `package/package.json`
  layout), `node_oversized_metadata.tar.gz` (metadata above the cap),
  `*-x86_64_v2_invalid.whl` (two variant labels), and
  `*-x86_64_v3_unsupported.whl` (valid PEP 825 metadata with an unsupported
  property).
- `tests/phase7.rs`: 20 compiled-CLI integration tests covering detection,
  tag ceilings, arch agreement, loader agreement, variant level-vs-target,
  variant under-declaration, missing variant metadata, unsupported schema,
  variant label mismatch, missing schema, multi-value level compatibility,
  uninterpretable level values, Node declaration consistency, per-object
  mismatch provenance, and determinism.
- `src/package.rs` unit tests cover platform classification (including legacy
  manylinux aliases and multi-underscore architectures), tag and record
  parsing, variant schema gating, and Node declaration parsing.

## Exit gate

```sh
cargo fmt -- --check
cargo test
cargo tree --target x86_64-unknown-linux-gnu -e normal,build
```

Representative CLI checks:

```sh
abigate check fixtures/phase7/wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl \
  --target rhel8
# PASS, exit 0: consistent manylinux tag, bundled library resolved via $ORIGIN

abigate check fixtures/phase7/wheelpkg_lie-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl \
  --target rhel8
# FAIL, exit 1: PACKAGE_TAG_MISMATCH, tag claims glibc 2.17 but an ELF needs 2.38

abigate check fixtures/phase7/wheelpkg-1.2.3-1-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3.whl \
  --target rhel8
# INCOMPLETE, exit 2: variant schema major is not supported

abigate check fixtures/phase7/wheelpkg_labelmismatch-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3.whl \
  --target rhel8
# FAIL, exit 1: variant metadata key does not match the filename variant label

abigate check fixtures/phase7/wheelpkg_multilevel-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_multi.whl \
  --target x86-64-v2
# PASS, exit 0: at least one declared level fits the target

abigate check fixtures/phase7/node_native.tar.gz --target rhel8
# INCOMPLETE, exit 2: package.json cpu/os/libc agree with the addon,
#   while symbol presence remains an explicit ANALYSIS_LIMIT
```

## Verified result

Verified locally on 2026-12-03:

- `cargo fmt -- --check` passes.
- `cargo test` passes across the workspace: 75 library tests, 13 generic CLI,
  15 Phase 2, 9 Phase 3, 19 Phase 4, 7 Phase 5, 16 Phase 6, 16 Phase 7, 3
  property tests, plus the dependency spike.
- Linux-target dependency audit: no `cc`, `zstd-sys`, `libc`, or `capstone`;
  no new production dependencies were added for Phase 7.
- JSON output is byte-stable across repeated runs.