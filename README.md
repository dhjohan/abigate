# abigate

**Static pre-release compatibility gate for Linux artifacts.**

abigate checks which Linux distributions and CPU ISA levels can safely run your release binaries—and which ones will crash—before your users find out in production.

Modern CI runners usually have new CPUs and new system libraries. Compilers can therefore accidentally bake two hidden time bombs into release artifacts:

1. **CPU mismatches (`SIGILL`)** — the binary uses instructions such as AVX2/AVX-512 that older servers, budget VMs, or NAS boxes do not have.
2. **System-library mismatches (`GLIBC_2.38 not found`)** — the binary requires newer glibc/libstdc++ symbol versions than RHEL 8/9, Debian 12, Amazon Linux 2, etc. provide.

abigate inspects build outputs **without executing them** and produces a deterministic, evidence-backed verdict per target.

> **Status:** alpha. Phases 2–10 are implemented and merged. The analyzer supports raw x86-64 ELF ABI/linkage checks, declared-ISA properties, observed CPU requirements, `.eh_frame` function recovery with startup-path classification, conservative dispatch reporting, archive packages (tar, tar.gz, tar.zst, zip) with `$ORIGIN` bundled-dependency resolution, wheel platform-tag consistency with bounded PEP 825 variant metadata, Node native package declarations, docker/OCI container images resolved to their final visible filesystem with layer provenance, `.abigate.toml` policy files with narrow waivers, SARIF/HTML reports, and a tool-internal wall-clock analysis deadline.

## What it does today

- Detects raw ELF files by magic bytes.
- Parses x86-64 ELF metadata: `PT_INTERP`, `DT_NEEDED`, RPATH/RUNPATH, dynamic symbols, GNU version requirements, and GNU property notes.
- Evaluates imported versioned symbols against an embedded, versioned target dataset:
  - `GLIBC`
  - `GLIBCXX`
  - `CXXABI`
  - dedicated `GLIBC_PRIVATE` violation
  - explicit `ANALYSIS_LIMIT` when symbol presence is not modeled; a provided version is not treated as proof that a symbol exists
- Treats unsupported version namespaces as `ANALYSIS_LIMIT`, not false failures.
- Checks glibc vs musl loader compatibility and enforces `--require-static` policies.
- Checks declared `GNU_PROPERTY_X86_ISA_1_NEEDED` CPU requirements.
- Scans executable sections with a pure-Rust decoder (`iced-x86`) and reports **observed** CPU requirements as `UNGUARDED_ISA` findings with instruction-level evidence ("may fault if executed").
- Recovers function boundaries from `.eh_frame` (symtab fallback) and flags unsupported instructions on startup paths as `STARTUP_ISA_UNSUPPORTED`, including through direct call edges.
- Reports CPUID/XGETBV/IFUNC dispatch idioms as `UNKNOWN_DISPATCH` (no unproven `SAFE_DISPATCHED`).
- Unpacks archive packages (tar, tar.gz, tar.zst, zip) under explicit resource budgets and analyzes every ELF object inside them by magic bytes, with member-level provenance.
- Resolves docker `save` and OCI image-layout archives layer-by-layer with whiteout and opaque-directory semantics, and analyzes only the ELF objects that survive in the final filesystem, with layer provenance on every finding.
- Resolves bundled `DT_NEEDED` dependencies through `$ORIGIN`, `DT_RUNPATH`, and `DT_RPATH` inside a package; unresolved dependencies are reported, never assumed.
- Produces per-target `PASS` / `FAIL` / `INCOMPLETE` verdicts with root causes.
- Emits deterministic human or JSON output.

## What it does not do yet

- Proven dispatch-guard recognition (`SAFE_DISPATCHED`), indirect-edge following.
- system-library provisioning for non-core `DT_NEEDED` outside packages.
- AArch64 or Go `.gopclntab` support.

## Install / run

The project is not published to crates/PyPI/npm yet: the release pipeline, the `uvx`/`npx` wrappers, and the GitHub Action are built and rehearsed (`docs/phase-11/README.md`), and the first release awaits the manual registry configuration. From a checkout:

```sh
cargo run -- check fixtures/phase2/dynamic_glibc_2_38.elf --target rhel8,ubuntu24.04
```

Planned wrappers for users without Rust:

```sh
uvx abigate check ./dist/myapp.tar.gz --target rhel8,debian12,x86-64-v2
npx abigate check ./dist/myapp.tar.gz --target rhel8,debian12,x86-64-v2
```

## CLI

```sh
abigate check <artifact>... \
  --target <target>... \
  [--cpu <cpu-baseline>] \
  [--format human|json] \
  [--json <path>] \
  [--allow-incomplete]
```

- `--target` accepts OS profiles (`rhel8`, `ubuntu24.04`, `alpine`, ...) and CPU-only profiles (`cpu:x86-64-v2`, `x86-64-v3`).
- `--cpu` overrides the CPU baseline for OS targets only; CPU-only targets keep their explicit baseline.
- Targets are composed as `architecture + CPU baseline + OS/ABI baseline`. A distro name alone does **not** imply a newer CPU floor.

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | `PASS`, or explicitly allowed incomplete/waived findings |
| `1` | at least one unwaived compatibility violation |
| `2` | invalid input/config, malformed data, resource limit, or strict `INCOMPLETE` |

`--allow-incomplete` changes strict incomplete from exit `2` to `0`, but the report still says `INCOMPLETE`.

## Examples

```sh
# newer glibc symbol: fails RHEL 8; Ubuntu 24.04 is version-compatible but
# symbol-presence modeling remains an explicit ANALYSIS_LIMIT
cargo run -- check fixtures/phase2/dynamic_glibc_2_38.elf --target rhel8,ubuntu24.04

# declared GNU property requires x86-64-v3
cargo run -- check fixtures/phase2/gnu_property_v3.elf --target cpu:x86-64-v2,cpu:x86-64-v3,rhel10

# musl loader is not a glibc-target binary
cargo run -- check fixtures/phase2/musl_loader.elf --target rhel8,alpine

# unsupported input is INCOMPLETE, never a silent PASS
cargo run -- check fixtures/phase2/not_elf.bin --target rhel8
```

## Design principles

- Never execute, load, or emulate the artifact.
- Magic bytes over filenames for native object detection.
- No silent unknowns: unsupported analysis is `INCOMPLETE`, not `PASS`.
- Evidence-backed findings with artifact path, object path, requirement, and affected targets.
- Deterministic output: same input + policy + tool + dataset produce the same JSON.
- Untrusted input is parsed under explicit bounds; malformed input is a controlled error.
- Pure-Rust runtime dependency graph; no C disassembler or C zstd dependency.

## Repository layout

```text
src/                 Rust library + CLI
  cli.rs             command parsing and report emission
  elf.rs             raw ELF inspection
  evaluate.rs        target evaluation and findings
  targets.rs         embedded target dataset model/resolution
data/targets/        versioned target dataset + generator
fixtures/phase2/     synthetic raw-ELF fixtures + generator
fixtures/phase6/     archive fixtures + generator (+ locked zstd packer)
fixtures/phase7/     wheel and Node package fixtures + generator
fixtures/phase8/     docker/OCI image fixtures + generator
tests/               CLI and phase integration tests
docs/phase-0/        frozen contracts
docs/phase-1/        Phase 1 notes
docs/phase-2/        Phase 2 notes
docs/phase-6/        Phase 6 notes
docs/phase-7/        Phase 7 notes
docs/phase-8/        Phase 8 notes
docs/feature-map.md  current module ownership and boundaries
docs/git-workflow.md phase-branch/PR workflow
docs/ci.md           CI workflows, gates, permissions, timeouts
AGENTS.md            durable coding-agent rules
WORKFLOW_STATE.md    living phase status
spikes/              Phase 0 dependency proofs
scripts/check.py     unified verification gate
```

## Development

```sh
python scripts/check.py
```

The gate runs formatting, compilation/type-checking, Clippy with warnings denied, the full test suite, unused-dependency checks, the independently pinned dependency-spike verification, the Linux-target dependency purity audit, and the dataset/fixture reproducibility gate. It requires Python 3, `rustfmt`, `clippy`, and `cargo-machete` 0.10.1. The declared MSRV is Rust 1.88 (`rust-version` in `Cargo.toml`), matching the verified locked dependency graph (see `docs/ci.md`).

The test suite includes compiled-CLI integration tests. For fast runtime checks, run:

```sh
cargo test --test cli
```

Phase-specific runtime suites are documented in `docs/feature-map.md`; the CI workflows, permissions, timeouts, and the reproducibility/purity gates are documented in `docs/ci.md`.

Dependency rule: keep the runtime dependency graph pure Rust. Do not add `capstone`, `zstd-sys`, `cc`, `cmake`, `pkg-config`, `bindgen`, or other native build bindings. The audit parses exact package names from `cargo tree --locked --all-features --target x86_64-unknown-linux-gnu -e normal,build` and cross-checks them against `Cargo.lock`, so path strings cannot cause false positives.

Fixtures and the target dataset:

- Synthetic fixtures are generated by committed Python scripts and checked in because tests must run on any host; a reproducibility gate regenerates all of them and fails on any byte drift against the committed files.
- Regenerate the target dataset with `python data/targets/build_dataset.py` (written as explicit UTF-8 bytes with LF newlines).
- Regenerate Phase 2 fixtures with `python fixtures/phase2/make_elf_fixtures.py`.
- Regenerate Phase 6 fixtures with `python fixtures/phase6/make_archive_fixtures.py` (the `.tar.zst` member is packed by the locked pure-Rust helper in `fixtures/phase6/zstdpack/`).
- Regenerate Phase 7 packages with `python fixtures/phase7/make_package_fixtures.py`.
- Regenerate Phase 8 images with `python fixtures/phase8/make_image_fixtures.py`.
- Regenerate the Phase 0 spike fixture with `python spikes/dependency-spike/fixtures/make_minimal_elf.py`.
- Generators pin tar/zip/gzip metadata (mtimes, ids, zip `create_system`), so regeneration reproduces the committed bytes on any host; gzip deflate payload identity is bound to the host zlib build (see `docs/ci.md`).
- Do not commit `target/`; commit `Cargo.lock` for the production package and the pinned dependency spike.

## Roadmap

- **Phase 3:** x86-64 instruction scanning and observed CPU requirements — **done**.
- **Phase 4:** stripped function recovery (`​.eh_frame`) and startup-code classification — **done**.
- **Phase 5:** dispatch-aware CFG and conservative guard recognition — **done** (call edges + `UNKNOWN_DISPATCH`).
- **Phase 6:** streaming archives and `$ORIGIN` bundled-dependency resolution — **done**.
- **Phase 7:** Python wheels and Node native packages — **done** (PEP 600 tag consistency, bounded PEP 825 variants, `package.json` platform declarations).
- **Phase 8:** Docker/OCI image archives with whiteout-aware final filesystem — **done** (layer overlay resolution, `docker-image`/`oci-image` formats, layer provenance).
- **Phase 9:** policy/waivers and SARIF/HTML reports — **done**.
- **Phase 10:** hardening, fuzzing, benchmarks, release qualification — **done**.
- **Phase 11:** release binaries, `uvx`, `npx`, GitHub Action, checksums — pipeline and wrappers merged; first release pending manual registry setup.
- **v0.2:** AArch64 and Go `.gopclntab`.

See `WORKFLOW_STATE.md` for current progress, `AGENTS.md` for coding-agent rules, and `docs/git-workflow.md` for the phase-branch/PR process.

## License

Dual-licensed under **MIT OR Apache-2.0** (see `Cargo.toml`). The full texts are in `LICENSE-MIT` and `LICENSE-APACHE`; `LICENSE` carries the MIT text.
