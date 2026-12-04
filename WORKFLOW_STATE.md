# WORKFLOW_STATE.md

Last updated: **2026-12-03**

Repository: `dhjohan/abigate` (public)  
Integration branch: `main`  
Workflow: one phase branch + one PR per phase, merged in order. See `docs/git-workflow.md`.  
This file is the single living source for phase status and next actions; `AGENTS.md` holds durable coding-agent rules.

## Merged PRs

| Phase | Branch | PR | Status | Scope |
|---|---|---:|---|---|
| 0 | `phase-0-contracts` | [#1](https://github.com/dhjohan/abigate/pull/1) | merged | contracts, dependency spikes, fixture strategy |
| 1 | `phase-1-skeleton` | [#2](https://github.com/dhjohan/abigate/pull/2) | merged | Rust skeleton, embedded target dataset, CLI, deterministic reports, review fixes, edge-case tests |
| 2 | `phase-2-raw-elf` | [#3](https://github.com/dhjohan/abigate/pull/3) | merged | raw x86-64 ELF ABI inspection, versioned symbol checks, loader rules, declared GNU ISA, fixtures, tests |
| docs | `docs-root-handbook` | [#4](https://github.com/dhjohan/abigate/pull/4) | merged | root README, AGENTS.md rules, WORKFLOW_STATE.md |
| 2+ | `phase-2-require-static` | [#5](https://github.com/dhjohan/abigate/pull/5) | merged | `--require-static` policy flag |
| 3 | `phase-3-x86-instruction-scanning` | [#6](https://github.com/dhjohan/abigate/pull/6) | merged | iced-x86 linear sweep of executable sections, curated CPUID mapping (`src/cpu.rs`), `UNGUARDED_ISA` observed requirements, fixtures/phase3, tests/phase3.rs |
| 3+ | `phase-3-review-fixes` | [#7](https://github.com/dhjohan/abigate/pull/7) | merged | RDTSCP no longer ignored (silent-PASS fix); UNGUARDED_ISA evidence example now cites the actually-unsupported instruction; 2 regression tests |
| 3++ | `phase-3-cleanup` | [#9](https://github.com/dhjohan/abigate/pull/9) | merged | `serde(default)` on `require_static`; `file_offset` in UNGUARDED_ISA locations; evidence wording; RPATH-note pinning test |
| docs | `docs/agents-no-code-comments` | [#11](https://github.com/dhjohan/abigate/pull/11) | merged | AGENTS.md rule: agents must not add code comments |
| 4 | `phase-4-eh-frame-function-recovery` | [#12](https://github.com/dhjohan/abigate/pull/12) | merged | gimli FDE recovery (symtab fallback, synthetic names), per-function decode, startup set (entry/.init_array/.init/_init/_start) → `STARTUP_ISA_UNSUPPORTED`, fixtures/phase4, tests/phase4.rs, docs/phase-4 |
| 4+ | `phase-4-review-fixes` | [#14](https://github.com/dhjohan/abigate/pull/14) | merged | per-class evidence samples, zero-FDE handling, dataset feature-set equality test, init_array/symbol-estimate edges |
| 4++ | `review-group-b` | [#16](https://github.com/dhjohan/abigate/pull/16) | merged | malformed .eh_frame degrades to ANALYSIS_LIMIT instead of aborting; missing_features() helper; no-recovery negative test |
| 4+++ | `review-groups-cde` | [#18](https://github.com/dhjohan/abigate/pull/18) | merged | src/scan.rs split, decoder reuse, borrowed section data; test-gap fixtures/tests (entry window, .init, dup FDEs, FDE cap, --cpu+observed); CI workflow; shared fixtures/elfgen.py; 17 merged remote branches deleted |
| cleanup | `cleanup-dead-code` | [#20](https://github.com/dhjohan/abigate/pull/20) | merged | input_error consolidated into error.rs; iced-x86 `intel` feature dropped; dead `AppError::Unsupported` variant removed |
| 5 | `phase-5-dispatch-aware-cfg` | [#22](https://github.com/dhjohan/abigate/pull/22) | merged | direct call edges + transitive startup closure; CPUID/XGETBV/IFUNC → `UNKNOWN_DISPATCH` (no false SAFE); indirect-edge coverage; has_eh_frame bugfix; fixtures/phase5, tests/phase5.rs |
| 6 | `phase-6-archives-local-deps` | [#46](https://github.com/dhjohan/abigate/pull/46) | merged | bounded tar/tar.gz/tar.zst/zip readers, `$ORIGIN` bundled dependency resolution, nested-object provenance, budget notes; fixtures/phase6, tests/phase6.rs, src/archive.rs, src/deps.rs |
| 6+ | `phase6-review-fixes` | [#48](https://github.com/dhjohan/abigate/pull/48) | merged | PAX long member paths, `$LIB`/`${PLATFORM}` expansion, DT_RPATH/DT_RUNPATH precedence per `ld.so(8)`, zip64 notes; fixtures/phase6 regenerated, tests/phase6 grown to 16 |
| 7 | `phase-7-wheels-node` | [#49](https://github.com/dhjohan/abigate/pull/49) | merged | wheel platform-tag consistency (PEP 600 subset), bounded PEP 825 variant metadata, Node `package.json` declarations; fixtures/phase7, tests/phase7.rs, src/package.rs |
| 7+ | `phase7-pep825-fixes` | [#50](https://github.com/dhjohan/abigate/pull/50) | merged | variant label correspondence, missing-`$schema` gating, PEP 825 multi-value level semantics, uninterpretable values reported |
| 8 | `phase-8-docker-oci` | pending | in review | docker `save` + OCI image-layout resolution with whiteout/opaque overlay semantics, `docker-image`/`oci-image` formats, layer provenance and image coverage; src/image.rs, fixtures/phase8, tests/phase8.rs |

Note: Phases 0–2 were implemented before Git was initialized, so their branches were reconstructed as logical phase scopes rather than forensic intermediate commits. Phases 3+ branch before implementation for exact PR diffs.

## Current capability snapshot

Implemented:

- raw ELF detection by magic;
- x86-64 ELF metadata parsing;
- `PT_INTERP`, `DT_NEEDED`, RPATH/RUNPATH;
- versioned imported symbols: `GLIBC`, `GLIBCXX`, `CXXABI`;
- dedicated `GLIBC_PRIVATE_SYMBOL` violation;
- unsupported version namespaces → `ANALYSIS_LIMIT`;
- glibc/musl loader compatibility; `--require-static` linkage policy;
- `GNU_PROPERTY_X86_ISA_1_NEEDED` declared CPU requirement;
- instruction-level observed CPU requirements: bounded per-function decode with linear-sweep fallback, curated CPUID-feature mapping, `UNGUARDED_ISA` with instruction evidence ("may fault if executed"), unmapped features / undecodable bytes / cap truncation → `ANALYSIS_LIMIT`/`RESOURCE_LIMIT`;
- `.eh_frame` function recovery (gimli, symtab fallback, synthetic names for stripped binaries) and startup-path classification → `STARTUP_ISA_UNSUPPORTED`, extended through direct call edges (transitive closure);
- conservative dispatch reporting: CPUID/XGETBV/IFUNC idioms → `UNKNOWN_DISPATCH`; indirect calls → `coverage.unresolved_indirect_edges`;
- bounded archive packages (tar, tar.gz, tar.zst, zip) with per-object provenance and magic-byte ELF discovery inside members;
- bundled dependency resolution: `$ORIGIN`/`$LIB`/`${PLATFORM}`/`DT_RUNPATH`/`DT_RPATH` matching against package members → `BUNDLED_DEPENDENCY` / `UNRESOLVED_DEPENDENCY` / `UNSUPPORTED_RUNPATH_TOKEN`;
- wheel platform-tag consistency (PEP 600 subset): manylinux/musllinux ceilings, arch and loader agreement, `any`-with-ELF contents → `PACKAGE_TAG_MISMATCH`;
- bounded PEP 825 variant metadata: label correspondence plus `x86_64 :: level` checks against the target baseline and the observed ISA; unsupported schema majors → `ANALYSIS_LIMIT`;
- Node package `package.json` `cpu`/`libc` declaration checks against contained ELF objects → `PACKAGE_TAG_MISMATCH`;
- docker `save` and OCI image-layout archives resolved layer-by-layer (`.wh.<name>` and `.wh..wh..opq` overlay semantics, later-layer overrides) with `docker-image`/`oci-image` formats, per-object layer provenance, and `image_layers`/`image_files`/`image_whiteouts` coverage;
- per-target `PASS` / `FAIL` / `INCOMPLETE`;
- human + JSON output;
- deterministic sorting and byte-stable repeated runs;
- exit codes: `0` pass/allowed, `1` violation, `2` input/config/strict incomplete.

Not implemented yet:

- proven dispatch-guard recognition (`SAFE_DISPATCHED`); indirect-edge following (GOT/PLT); tail-call edges;
- system-library provisioning for non-core `DT_NEEDED` outside packages;
- `.abigate.toml` waivers;
- SARIF/HTML reports;
- AArch64 and Go `.gopclntab`;
- release wrappers: cargo-dist binaries, `uvx`, `npx`, GitHub Action.

## Latest verification

On branch `phase-8-docker-oci`, locally with Rust `1.100.1` on 2026-12-03, via
`python scripts/check.py` (exit 0):

```text
cargo fmt -- --check: passed
cargo check --workspace --all-targets --all-features --locked: passed
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings: passed
cargo test --workspace --all-targets --locked: passed

106 library tests (including src/archive.rs, src/deps.rs, src/package.rs, and src/image.rs units)
0 binary unittests
13 generic CLI tests
15 Phase 2 integration tests
9 Phase 3 integration tests
19 Phase 4 integration tests
7 Phase 5 integration tests
18 Phase 6 integration tests
20 Phase 7 integration tests
22 Phase 8 integration tests
3 property tests
1 dependency spike test
0 failures
```

Runtime smoke on `main` (7889d0d):

```text
cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8
verdict PASS, exit 0

cargo run -- check fixtures/phase6/bundle_origin.tar --target rhel8 --cpu x86-64-v3
verdict PASS, exit 0, BUNDLED_DEPENDENCY names app/lib/libhelper.so.1 via $ORIGIN

cargo run -- check fixtures/phase7/wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl \
  --target rhel8
verdict PASS, exit 0, consistent manylinux tag with a bundled library

cargo run -- check fixtures/phase7/wheelpkg_lie-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl \
  --target rhel8
verdict FAIL, exit 1, PACKAGE_TAG_MISMATCH: tag claims glibc 2.17 but an ELF needs 2.38
```

Runtime smoke on `phase-8-docker-oci`:

```text
cargo run -- check fixtures/phase8/docker_whiteout.tar --target rhel8,x86-64-v2
verdict FAIL, exit 1, MISSING_SYMBOL_VERSION app/server layer=l3/layer.tar [3/3];
the whited-out libstage member is absent from the report;
coverage image_layers=3 image_files=5 image_whiteouts=1

cargo run -- check fixtures/phase8/docker_opaque.tar --target rhel8,x86-64-v2
verdict PASS, exit 0, the opaque directory removed the future-version library

cargo run -- check fixtures/phase8/oci_layout.tar --target rhel8,x86-64-v2
verdict FAIL, exit 1, format=oci-image layer=sha256:… [1/1]

cargo run -- check fixtures/phase8/oci_layers.tar --target rhel8,x86-64-v2
verdict FAIL, exit 1, layer=sha256:… [3/3]; the layer-2 whiteout removed the
layer-1 library and the layer-3 override is the analyzed object
```

CI: `.github/workflows/ci.yml` runs the unified gate and `cargo deny check bans licenses sources` on push and PR to `main`; `.github/workflows/nightly.yml` reports scheduled regressions. Branch protection requires the `build` check, requires up-to-date branches, enforces admins, and blocks force pushes/deletions.

Current working tree (uncommitted scan-robustness fix plus cleanups) on the same toolchain, 2026-12-01:

```text
cargo fmt -- --check: passed
cargo test: passed

29 library tests
10 generic CLI tests
15 Phase 2 integration tests
9 Phase 3 integration tests
19 Phase 4 integration tests
7 Phase 5 integration tests
0 failures
```

CI: `.github/workflows/ci.yml` runs fmt/test/Linux-target dependency audit on push and PR to `main`.

Linux-target dependency audit: no `cc`, `zstd-sys`, `libc`, or `capstone` pattern. Production deps: `clap`, `serde`, `serde_json`, `object 0.41.0` (compression disabled), `iced-x86 1.22.0` (+`lazy_static`), `gimli 0.34.0` (+`stable_deref_trait`, `fallible-iterator`).

## Phase plan status

| Phase | Status | Notes |
|---|---|---|
| 0 — contracts + dependency spikes | done | docs/phase-0, spikes/ |
| 1 — skeleton + target model | done | src skeleton, data/targets, tests/cli.rs |
| 2 — raw ELF ABI checker | done | src/elf.rs, evaluate.rs, fixtures/phase2, tests/phase2.rs |
| 3 — x86-64 instruction scanning | done | src/cpu.rs, elf.rs scan, evaluate.rs, fixtures/phase3, tests/phase3.rs, docs/phase-3 |
| 4 — stripped function recovery + startup | done | src/ehframe.rs, elf.rs function decode, evaluate.rs startup classification, fixtures/phase4, tests/phase4.rs, docs/phase-4 |
| 5 — dispatch-aware CFG | done | scan.rs call edges + startup closure, evaluate.rs UNKNOWN_DISPATCH, fixtures/phase5, tests/phase5.rs, docs/phase-5 |
| 6 — archives + local deps | done | src/archive.rs, src/deps.rs, fixtures/phase6, tests/phase6.rs |
| 7 — wheels + Node addons | done | src/package.rs, fixtures/phase7, tests/phase7.rs, docs/phase-7 |
| 8 — Docker/OCI images | in review | src/image.rs, fixtures/phase8, tests/phase8.rs, docs/phase-8 |
| 9 — policy + reports | not started | `.abigate.toml`, waivers, SARIF 2.1.0, HTML |
| 10 — hardening + performance | not started | fuzz/malformed inputs, benchmarks, release qualification |
| 11 — distribution | not started | cargo-dist, uvx, npx, GitHub Action, checksums |
| v0.2 — AArch64 + Go | not started | yaxpeax-arm, getauxval, `.gopclntab` |

## Next action

Phase 8 is implemented on branch `phase-8-docker-oci`; open its PR after the
gate passes. The next phase branch is Phase 9 (policy files, waivers, SARIF):

```sh
git switch main
git pull --ff-only origin main
git switch -c phase-9-policy-reports
```

Run before every PR:

```sh
cargo fmt -- --check
cargo test
cargo tree --target x86_64-unknown-linux-gnu -e normal,build
```

## Open risks / release gates

- Dataset values for newer distros are provisional and need provenance verification before v0.1.
- `ruzstd` is pure Rust but slower than C zstd; benchmark before performance claims.
- Add `LICENSE-MIT` and `LICENSE-APACHE` files before the first public release.
- Keep synthetic fixtures non-proprietary; never commit customer binaries or real container images.
- Wrapper downloads must be pinned and checksum-verified; no `curl | sh` in the GitHub Action.
