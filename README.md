# abigate

**Stop shipping binaries that crash on your users' machines.**

Your CI runners have newer CPUs and newer system libraries than your users' servers. That's how two silent time bombs slip into a release: instructions the user's CPU doesn't have (SIGILL), and libraries it doesn't have (`GLIBC_2.38 not found`). abigate finds both **before release**, without executing your artifact.

Static pre-release compatibility gate for Linux artifacts — evidence-backed `PASS` / `FAIL` / `INCOMPLETE` per target, and never a silent pass.

## Why abigate

- **Nothing ever executes.** Your binary is parsed, never loaded or emulated. Magic bytes, not filenames, identify native objects.
- **Honest verdicts.** Anything that can't be proven comes back as `INCOMPLETE` with evidence — never a quiet "looks fine".
- **Deterministic and pure Rust.** Same input + policy + dataset → same JSON, byte for byte.
- **CPU and ABI in one pass.** Observed instruction requirements (AVX2, AVX-512, CET) plus glibc/libstdc++ version floors, with instruction-level evidence.

## Install

```sh
cargo install abigate --version 0.1.0-alpha.6 --locked        # crates.io
uvx abigate@0.1.0-alpha.6 --version                          # PyPI
npx abigate@0.1.0-alpha.6 --version                          # npm
```

Signed, checksummed binaries for x86_64 and aarch64 are attached to every GitHub release with build-provenance attestations.

## One command

```sh
abigate check ./dist/myapp.tar.gz --target rhel8,debian12,x86-64-v2
```

- `PASS` — every declared target is satisfied.
- `FAIL` — a real violation, naming the instruction or symbol and its location.
- `INCOMPLETE` — something couldn't be proven, stated explicitly.

Exit codes: `0` pass or allowed, `1` violation, `2` invalid input or strict incomplete — gate your pipeline on them directly.

## What it checks

- **Raw x86-64 ELF** — interpreters, `DT_NEEDED`, RPATH/RUNPATH, versioned symbols (`GLIBC`, `GLIBCXX`, `CXXABI`, private glibc symbols), declared GNU ISA properties.
- **Observed CPU requirements** — a bounded sweep of executable regions with per-function `.eh_frame` recovery and startup-path classification.
- **Archives** — tar/tar.gz/tar.zst/zip, with `$ORIGIN` bundled-dependency resolution.
- **Packages** — Python wheels (PEP 600 tags, bounded PEP 825 variants) and Node native packages.
- **Container images** — Docker save and OCI layouts resolved through whiteouts to the final visible filesystem, with layer provenance on every finding.

## In CI

```yaml
- uses: dhjohan/abigate@v0.1.0-alpha.6
  with:
    version: 0.1.0-alpha.6
    artifact: ./dist/myapp.tar.gz
    targets: rhel8,debian12,x86-64-v2
```

The version is pinned deliberately here, as everywhere else in this README:
release tags are immutable, so a workflow can't be switched under your
pipeline between runs. Downloads are pinned and checksum-verified before
execution, and provenance is verified when a token is available. No
`curl | sh`, anywhere.

## Honest limits

- **x86-64 only** for now. AArch64 and Go `.gopclntab` are the next milestone (v0.2).
- **Dispatch is conservative** by design: CPUID/IFUNC paths report `UNKNOWN_DISPATCH` rather than a fabricated "safe".
- **Unknowns stay loud**: unversioned musl imports and some symbol-presence questions surface as `INCOMPLETE`, not as passes.

## Develop

```sh
python scripts/check.py      # fmt, clippy, full tests, malformed-input gate, pin gate, reproducibility
```

Dual-licensed under **MIT OR Apache-2.0**.