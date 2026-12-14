# Target Model — Frozen for Phase 0

## Composition

A target is composed from three dimensions:

```text
Target = architecture + CPU baseline + OS/ABI baseline
```

Examples:

| CLI request | Meaning |
|---|---|
| `--target cpu:x86-64-v2` | CPU-only requirement check; no OS ABI requirement. |
| `--target rhel8-x86_64` | RHEL 8 x86-64 ABI plus its documented baseline CPU. |
| `--target ubuntu24.04-x86_64 --cpu x86-64-v3` | Ubuntu 24.04 ABI plus an explicit v3 CPU floor. |

A distro name alone must not imply that all machines running that distro have a newer CPU.

## Target dataset schema

Each target profile is stored in a versioned JSON dataset with:

```json
{
  "id": "rhel8-x86_64",
  "architecture": "x86_64",
  "cpu": {
    "id": "x86-64-v1",
    "features": ["cx8", "cmov", "sse", "sse2"]
  },
  "abi": {
    "kind": "glibc",
    "provided_symbol_versions": {
      "libc.so.6": {"GLIBC": ["2.28"]},
      "libstdc++.so.6": {"GLIBCXX": ["3.4.25"], "CXXABI": ["1.3.9"]}
    }
  },
  "provenance": {
    "source": "RHEL 8 glibc-2.28 package metadata",
    "source_url": "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/8.0_release_notes/index",
    "method": "distro release notes",
    "verified": true,
    "captured_at": "2026-12-05",
    "notes": "Vendor backports are represented as explicit provided versions, not inferred from the upstream release number."
  }
}
```

## Evaluation semantics

1. Architecture must match. An artifact for another architecture is not a pass for that target; it is `INCOMPLETE` or unsupported for v0.1 unless the target explicitly permits mixed-architecture packages.
2. Required CPU features must be a subset of the target CPU feature set.
3. Every required `soname + namespace + symbol + version` must be present in the target’s provided symbol sets.
4. Maximum versions are display summaries only. Evaluation uses explicit provided sets, so vendor backports are not missed.
5. `GLIBC_PRIVATE` is a dedicated violation class, not silently accepted as `GLIBC`.
6. musl targets use musl linkage semantics. They must not be evaluated as glibc symbol-version targets.
7. A CPU-only target performs CPU and declared-metadata checks but no glibc/musl ABI check.

## Runtime model

A profile may declare the runtime libraries it guarantees and cite upstream
symbol inventories:

- `provided_libraries` lists the libraries the target's runtime provides. It
  is deliberately limited to the glibc runtime family
  (`libc`, `libm`, `libpthread`, `libdl`, `librt`) plus `libgcc_s`. It does not
  claim that a deployment image carries an arbitrary shared library.
- `inventories` cites `symbol_inventories` entries, each pinned to an upstream
  release tarball by URL and SHA-256 and carrying one namespace per library.

An import is satisfied only when the exact `symbol@RAW_VERSION` token appears
in a cited inventory **and** the profile provides that version node. Exact
soname and exact token matching are required; there are no prefixes, globs, or
"probably present" rules. An import outside the inventories stays
`ANALYSIS_LIMIT`, and a library outside `provided_libraries` stays
`UNRESOLVED_DEPENDENCY`. Missing data is never a pass.

A `PASS` therefore asserts that the artifact's requirements are provided by the
cited upstream releases within the profile's recorded ABI ceiling. It does not
assert that every machine running the distro carries the same library build;
distro-specific symbol removal is a documented residual risk, and vendor
backports can only produce the conservative `INCOMPLETE`, never a false pass.

Inventories are refreshed by `data/targets/fetch_sources.py`, which verifies
the pinned tarball hashes before extracting. The normal gate never downloads
anything: it regenerates `dataset.json` from the committed snapshots.

## Version comparison

Symbol versions are compared as numeric component tuples, not lexicographically:

```text
GLIBC_2.38 > GLIBC_2.9 because (2, 38) > (2, 9)
```

The dataset must contain enough explicit provided-version information that numeric maximum comparison is not the primary safety mechanism.

## Dataset governance

- The dataset is embedded and versioned with the binary.
- Every profile has provenance: source, source URL, method, verification state, capture date, and notes.
- Updates are reviewed like code changes, and `dataset_version` changes whenever profile content changes.
- Profiles whose distro ABI data is provisional must be marked as provisional and
  can only produce `INCOMPLETE`, never a compatibility `PASS`, until their package
  metadata is verified.
- The provenance gate (`scripts/verify_dataset_provenance.py`, part of
  `python scripts/check.py`) fails on any profile that is neither verified nor
  marked provisional, so an uncited ceiling is never silently trusted.
- Report output includes `dataset_version`.
- Unknown target IDs are configuration errors with exit code `2`.
