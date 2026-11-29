# WORKFLOW_STATE.md

Last updated: **2026-11-29**

Repository: `dhjohan/abigate` (public)  
Integration branch: `main`  
Workflow: one phase branch + one PR per phase, merged in order. See `docs/git-workflow.md`.  
This file is the single living source for phase status and next actions; `AGENTS.md` holds durable coding-agent rules.

## Merged phase PRs

| Phase | Branch | PR | Status | Scope |
|---|---|---:|---|---|
| 0 | `phase-0-contracts` | [#1](https://github.com/dhjohan/abigate/pull/1) | merged | contracts, dependency spikes, fixture strategy |
| 1 | `phase-1-skeleton` | [#2](https://github.com/dhjohan/abigate/pull/2) | merged | Rust skeleton, embedded target dataset, CLI, deterministic reports, review fixes, edge-case tests |
| 2 | `phase-2-raw-elf` | [#3](https://github.com/dhjohan/abigate/pull/3) | merged | raw x86-64 ELF ABI inspection, versioned symbol checks, loader rules, declared GNU ISA, fixtures, tests |

Note: Phases 0–2 were implemented before Git was initialized, so their branches were reconstructed as logical phase scopes rather than forensic intermediate commits. Future phases should branch before implementation for exact PR diffs.

## Current capability snapshot

Implemented:

- raw ELF detection by magic;
- x86-64 ELF metadata parsing;
- `PT_INTERP`, `DT_NEEDED`, RPATH/RUNPATH;
- versioned imported symbols: `GLIBC`, `GLIBCXX`, `CXXABI`;
- dedicated `GLIBC_PRIVATE_SYMBOL` violation;
- unsupported version namespaces → `ANALYSIS_LIMIT`;
- glibc/musl loader compatibility;
- `GNU_PROPERTY_X86_ISA_1_NEEDED` declared CPU requirement;
- per-target `PASS` / `FAIL` / `INCOMPLETE`;
- human + JSON output;
- deterministic sorting and byte-stable repeated runs;
- exit codes: `0` pass/allowed, `1` violation, `2` input/config/strict incomplete.

Not implemented yet:

- instruction-level observed/unguarded CPU scanning;
- stripped `.eh_frame` function recovery;
- CFG/dispatch-aware guard analysis;
- tar/zip/wheel/Node/container inputs;
- `$ORIGIN` bundled dependency resolution;
- `.abigate.toml` waivers;
- SARIF/HTML reports;
- AArch64 and Go `.gopclntab`;
- release wrappers: cargo-dist binaries, `uvx`, `npx`, GitHub Action.

## Latest verification

On merged `main`, locally with Rust `1.100.1`:

```text
cargo fmt -- --check: passed
cargo test: passed

13 library tests
10 generic CLI tests
11 Phase 2 integration tests
0 failures
```

Linux-target dependency audit: no `cc`, `zstd-sys`, `libc`, or `capstone` pattern. Production deps currently include `clap`, `serde`, `serde_json`, and `object 0.41.0` with compression disabled.

## Phase plan status

| Phase | Status | Notes |
|---|---|---|
| 0 — contracts + dependency spikes | done | docs/phase-0, spikes/ |
| 1 — skeleton + target model | done | src skeleton, data/targets, tests/cli.rs |
| 2 — raw ELF ABI checker | done | src/elf.rs, evaluate.rs, fixtures/phase2, tests/phase2.rs |
| 3 — x86-64 instruction scanning | next | add `iced-x86` scanning, observed requirements, decoder coverage |
| 4 — stripped function recovery + startup | not started | `.eh_frame` FDE recovery, dynsym/PLT, init arrays |
| 5 — dispatch-aware CFG | not started | CPUID/XGETBV/IFUNC recognizers, conservative SAFE_DISPATCHED |
| 6 — archives + local deps | not started | tar/gz/zst/zip streaming, `$ORIGIN`, resource limits |
| 7 — wheels + Node addons | not started | PEP 600/825 checks, `.libs`, `.node` |
| 8 — Docker/OCI images | not started | Docker save + OCI layout, whiteouts, final FS visibility |
| 9 — policy + reports | not started | `.abigate.toml`, waivers, SARIF 2.1.0, HTML |
| 10 — hardening + performance | not started | fuzz/malformed inputs, benchmarks, release qualification |
| 11 — distribution | not started | cargo-dist, uvx, npx, GitHub Action, checksums |
| v0.2 — AArch64 + Go | not started | yaxpeax-arm, getauxval, `.gopclntab` |

## Next action

Create the Phase 3 branch before writing code:

```sh
git switch -c phase-3-x86-instruction-scanning
```

Then implement x86-64 instruction scanning and observed CPU requirements, update tests/fixtures, run:

```sh
cargo fmt -- --check
cargo test
cargo tree --target x86_64-unknown-linux-gnu -e normal,build
```

Open one PR for Phase 3, merge it, and update this file.

## Open risks / release gates

- Dataset values for newer distros are provisional and need provenance verification before v0.1.
- `ruzstd` is pure Rust but slower than C zstd; benchmark before performance claims.
- Add `LICENSE-MIT` and `LICENSE-APACHE` files before the first public release.
- Add CI workflow for fmt/test/dependency audit before release.
- Keep synthetic fixtures non-proprietary; never commit customer binaries or real container images.
- Wrapper downloads must be pinned and checksum-verified; no `curl | sh` in the GitHub Action.
