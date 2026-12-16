# WORKFLOW_STATE.md

Last updated: **2026-12-16**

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
| 8 | `phase-8-docker-oci` | [#51](https://github.com/dhjohan/abigate/pull/51) | merged | docker `save` + OCI image-layout resolution with whiteout/opaque overlay semantics, `docker-image`/`oci-image` formats, layer provenance and image coverage; src/image.rs, fixtures/phase8, tests/phase8.rs |
| 8+ | `phase8-overlay-spec-fixes` | [#52](https://github.com/dhjohan/abigate/pull/52) | merged | whiteouts hide strictly lower layers only, per the OCI layer spec |
| docs | `docs-phase8-test-counts` | [#53](https://github.com/dhjohan/abigate/pull/53) | merged | post-merge Phase 8 test counts |
| 8++ | `phase8-review-fixes` | [#54](https://github.com/dhjohan/abigate/pull/54) | merged | closed the review's silent-unknown gaps across archives, images, ELF, dependency resolution, and packages |
| docs | `docs-phase8-review-counts` | [#55](https://github.com/dhjohan/abigate/pull/55) | merged | Phase 8 review-fix test counts |
| hardening | `cs-high-severity-fixes` | [#56](https://github.com/dhjohan/abigate/pull/56) | merged | sixteen high-severity no-silent-unknown review findings fixed with unit and compiled-CLI regressions |
| hardening | `cs-medium-low-fixes` | [#57](https://github.com/dhjohan/abigate/pull/57) | merged | hardened medium/low findings across archive parsing, dependency resolution, Node/wheel evaluation, coverage accounting, human output, CI/MSRV/reproducibility, and licensing |
| docs / low fixes | `cs-residual-low-fixes` | [#58](https://github.com/dhjohan/abigate/pull/58) | merged | strict OCI digest syntax, ambiguous multi-`dist-info` wheels reported instead of first-wins, deterministic-output documentation corrected |
| 10+ | `fix-cet-ibt-model` | [#70](https://github.com/dhjohan/abigate/pull/70) | merged | CET_IBT maps to no requirement; ENDBR NOP semantics; CET_SS stays unmapped |
| 10+ | `phase-10-qualification-tighten` | [#72](https://github.com/dhjohan/abigate/pull/72) | merged | `rust_v3_passes_v3` and `ifunc_resolver_v3` exact PASS; musl stays structural for unversioned imports |
| 10+ | `phase-10-property-generators-v2` | [#73](https://github.com/dhjohan/abigate/pull/73) | merged | deterministic grammar-aware proptest generators, 12 property tests |
| 10+ | `phase-10-libfuzzer-nightly` | [#74](https://github.com/dhjohan/abigate/pull/74) | merged | fuzz/ detached workspace, five targets, nightly fuzz job 120 s/target, artifacts on failure |
| 11 | `phase-11-distribution-plan` | [#81](https://github.com/dhjohan/abigate/pull/81) | merged | Phase 11 acceptance record (plan + spike) |
| 11+ | `phase-11-release-pipeline-v2` | [#82](https://github.com/dhjohan/abigate/pull/82) | merged | tag-triggered release pipeline: musl x86_64/aarch64 builds, dogfood gate, SHA256SUMS, attestation, dry-run rehearsal |
| 11+ | `phase-11-crates-io` | [#85](https://github.com/dhjohan/abigate/pull/85) | merged | crates.io readiness: 31-file crate, package-include gate, dry-run publish |
| 11+ | `crates-oidc-token` | [#86](https://github.com/dhjohan/abigate/pull/86) | merged | publish-crates `id-token: write` (OIDC ready state) |
| 11+ | `split-dryrun-publish` | [#87](https://github.com/dhjohan/abigate/pull/87) | merged | dry-run/publish split: PR rehearsals never wait on the release environment |
| 11+ | `phase-11-uvx` | [#88](https://github.com/dhjohan/abigate/pull/88) | merged | uvx platform wheels (manylinux + musllinux) with exit-passthrough rehearsal |
| 11+ | `phase-11-action` | [#89](https://github.com/dhjohan/abigate/pull/89) | merged | consumer GitHub Action: pinned download, checksum-then-attestation, exit passthrough |
| 11+ | `phase-11-npx` | [#90](https://github.com/dhjohan/abigate/pull/90) | merged | npx platform packages (optionalDependencies), staged publish, exit passthrough |
| 11+ | `wheel-description` | [#99](https://github.com/dhjohan/abigate/pull/99) | merged | wheel METADATA embeds the repository README as the PyPI long description; rehearsal asserts embedded/README byte equality |
| 11+ | `readme-rewrite` | [#100](https://github.com/dhjohan/abigate/pull/100) | merged | README rewrite: problem-first positioning, install routes, verdicts, honest limits |
| 11+ | `phase11-state` | [#101](https://github.com/dhjohan/abigate/pull/101) | merged | workflow-state dedupe and release reconciliation |
| 11+ | `alpha5` | [#102](https://github.com/dhjohan/abigate/pull/102) | merged | release bump to `0.1.0-alpha.5`; first description-bearing PyPI release |
| docs | `readme-version-fix` | [#103](https://github.com/dhjohan/abigate/pull/103) | merged | README pins and Action example corrected to a real release tag |
| 11+ | `phase-11-alpha6` | [#104](https://github.com/dhjohan/abigate/pull/104) | merged | release-version gate for crate/lockfiles/Python/npm/README; bump to `0.1.0-alpha.6`; required Action `version` documented |
| docs | `readme-usage-guide` | [#105](https://github.com/dhjohan/abigate/pull/105) | merged | full README command/input/target/exit-code guide plus CLI-vs-README consistency test; adjacent user-facing docs drift fixed |
| CI | `fix-verify-npm` | [#106](https://github.com/dhjohan/abigate/pull/106) | merged | consumer verifier exercises the documented `npx` path instead of replacing the runner's npm |
| 12 | `phase-12-dispatch-proof` | #109 | merged | bounded direct-branch CPUID/XGETBV dispatch-guard proof (`src/dispatch.rs`), informational `SAFE_DISPATCHED`, `fixtures/phase12`, `tests/phase12.rs`, real-toolchain qualification fixture, `docs/phase-12` |

Note: Phases 0–2 were implemented before Git was initialized, so their branches were reconstructed as logical phase scopes rather than forensic intermediate commits. Phases 3+ branch before implementation for exact PR diffs.

Merged: `cs-medium-low-fixes` (#57) closed the review's medium/low findings and integrated the CI improvements above: RustSec advisories, pinned MSRV 1.88.0, release smoke, job timeouts, least-privilege permissions, the dataset/fixture reproducibility gate, exact-package-name dependency purity audit, host-independent generator output, `LICENSE-MIT`/`LICENSE-APACHE`, and the documented internal-analysis-deadline release gate. `cs-residual-low-fixes` (#58) closed the remaining low-severity correctness and documentation items.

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
- bounded direct-branch dispatch-guard proof (Phase 12): a conditional branch on a CPUID/XGETBV result that provably gates every requirement-bearing instruction of a recovered function produces informational `SAFE_DISPATCHED` evidence for that site and suppresses only that site's `UNKNOWN_DISPATCH`; every other dispatch site, unguarded use, startup use, and unresolved indirect edge keeps its existing finding (contract: `docs/phase-12/README.md`);
- bounded archive packages (tar, tar.gz, tar.zst, zip) with per-object provenance and magic-byte ELF discovery inside members;
- bundled dependency resolution: `$ORIGIN`/`$LIB`/`${PLATFORM}`/`DT_RUNPATH`/`DT_RPATH` matching against package members → `BUNDLED_DEPENDENCY` / `UNRESOLVED_DEPENDENCY` / `UNSUPPORTED_RUNPATH_TOKEN`;
- wheel platform-tag consistency (PEP 600 subset): manylinux/musllinux ceilings, arch and loader agreement, `any`-with-ELF contents → `PACKAGE_TAG_MISMATCH`;
- bounded PEP 825 variant metadata: label correspondence plus `x86_64 :: level` checks against the target baseline and the observed ISA; unsupported schema majors → `ANALYSIS_LIMIT`;
- Node package `package.json` `cpu`/`libc` declaration checks against contained ELF objects → `PACKAGE_TAG_MISMATCH`;
- docker `save` and OCI image-layout archives resolved layer-by-layer (`.wh.<name>` and `.wh..wh..opq` overlay semantics, later-layer overrides) with `docker-image`/`oci-image` formats, per-object layer provenance, and `image_layers`/`image_files`/`image_whiteouts` coverage;
- a tool-internal wall-clock analysis deadline (`--deadline-seconds`, default 60 s, range 0-3600) as the outer net over the deterministic caps, checked at the existing per-object / per-function / per-member / per-layer checkpoints and failing closed into a non-waivable `RESOURCE_LIMIT` and `INCOMPLETE`;
- dataset provenance governance: every embedded target profile carries source, source URL, method, and verification state; unverified profiles are provisional and force `INCOMPLETE`, and the provenance gate fails on a profile that is neither verified nor provisional;
- a target runtime model: cited upstream symbol inventories for the glibc runtime family (`libc`, `libm`, `libpthread`, `libdl`, `librt`) and libgcc, pinned by tarball URL and SHA-256; an import is provided only when the exact `symbol@VERSION` token is inventoried and the profile provides that version node, so a fully modeled dynamic artifact can reach `PASS` while unmodeled symbols, invented tokens, and non-runtime libraries stay `INCOMPLETE`;
- a recorded ruzstd performance envelope (`spikes/ruzstd-bench/BENCHMARKS.md`): 593-763 MiB/s streaming decode for compressible payloads under the production byte budget, a 512 MiB bomb bounded to the 256 MiB archive budget in 0.34 s, and the documented position that the C backend stays banned by the purity audit — which is what justifies the 60 s deadline default;
- a std-only performance harness (`spikes/perf-bench`): the whole committed fixture corpus analyzes in ~0.5 s, one deliberate gzip-bomb fixture is ~99% of that, every realistic artifact is sub-millisecond, and the deadline's checkpoint overhead is 0.00% at the median per-case ratio;
- a seeded malformed-input gate (`scripts/mutate_fixtures.py`, `scripts/check_malformed.py`, `scripts/minimize_case.py`) with a committed golden-verdict file: every adversarial corpus case must end in {0,1,2}, a verdict recomputed from the findings, and no panic or hang; seed bytes are git-blob bytes so the corpus is host-independent;
- a real-toolchain qualification gate (release-blocking CI job): 13 artifacts built from 11 committed sources by gcc 15 / g++ / rustc / musl-gcc, 32 hand-authored expectations with the toolchain fact behind each, freestanding builds for the ISA-exact fixtures, and four runner/product findings recorded (headline: `endbr64` mapped to the unmapped `cet_ibt` feature, making every distro-built artifact honestly `INCOMPLETE` — corrected in the analysis model by `fix-cet-ibt-model`);
- CI supply-chain pinning: all ten third-party action references pinned to allowlisted commit SHAs, enforced by `scripts/check_action_pins.py` in the unified gate;
- `.abigate.toml` policy files (default targets/format, CWD-only discovery, fail-closed, policy echo with SHA-256 and waiver accounting), narrow waivers with per-class required discriminators, scoped `[[acknowledged_incomplete]]` entries for audited `UNKNOWN_DISPATCH` sites, and SARIF 2.1.0 / self-contained HTML side-channel reports;
- per-target `PASS` / `FAIL` / `INCOMPLETE`;
- `--target all` expands to every verified OS target and CPU baseline; provisional profiles are excluded from the expansion and stay name-only;
- human + JSON + SARIF + HTML output;
- deterministic sorting and byte-stable repeated runs;
- exit codes: `0` pass/allowed, `1` violation, `2` input/config/strict incomplete.

Not implemented yet:

- proven dispatch-guard recognition (`SAFE_DISPATCHED`); indirect-edge following (GOT/PLT); tail-call edges;
- system-library provisioning for non-core `DT_NEEDED` outside packages;
- `GLIBCXX`/`CXXABI` and musl symbol inventories;
- AArch64 and Go `.gopclntab`;
- publishing: PyPI/GitHub release/ghcr are fully pipeline-driven and were proven by the v0.2.0 tag run; crates.io and npm still publish owner-side by hand (crates.io has no OIDC path in cargo; npm trusted publishing is not configured), with `verify-release.yml` as the consumer-side proof per release.

## Latest verification

**v0.2.0 (2026-12-14) is tagged and published.** Tag run `49202257040` completed green (musl x86_64/aarch64 assets, SHA256SUMS, PyPI wheels, ghcr, GitHub release). Consumer verification run `49206790296` green: release download, `sha256sum -c`, build-provenance attestations (sigstore), x86_64 binary on the three fixture classes, `cargo install abigate@0.2.0`, `npx abigate@0.2.0`, `uvx abigate@0.2.0`. `verify_binstall` was not enabled for that run — the binstall path is unverified for 0.2.0 specifically (last verified for 0.1.4, run `48459795965`; the `[package.metadata.binstall]` template did not change). Release notes follow the draft with the runtime-model summary; the Marketplace listing shows `v0.2.0` as Latest.

Phase 14 (target runtime model, `0.2.0`) was merged on `main` as `8282145`
(#148). Locally on Windows before the PR, Rust 1.100.1, 2026-12-13/14:
`python scripts/check.py` green (all suites; malformed gate 256 cases / 0
violations; dataset provenance 23 profiles, 8 inventories, 25,873 tokens;
package contents 33 files; action pins, policy parity, release-version gate
green). Runtime smokes:
`static_no_interp.elf --target rhel8` PASS exit 0;
`dynamic_modeled.elf --target rhel8` PASS exit 0;
`dynamic_libgcc_unwind.elf --target rhel8` PASS exit 0;
`dynamic_glibc_2_38.elf --target ubuntu24.04` PASS exit 0 and `--target rhel8`
FAIL exit 1; `dynamic_glibc_2_28.elf --target rhel8` INCOMPLETE exit 2.
On the PR and on the merge commit CI ran the full `build`/`msrv`/`qualification`
/`release-smoke`/`action-check` set and the release rehearsal: all green
(`qualification` pass on the Linux runner, ~31s; the release rehearsal skipped
only the actual publish jobs, as designed).

Earlier record. On `main` at 24bb4d2 (Phase 10 merged, the post-Phase-10 follow-ups #70–#74, and Phase 11 PRs #81–#90), locally with Rust `1.100.1` on 2026-12-07,
`python scripts/check.py` passed with:

```text
200 library tests (including src/archive.rs, src/deps.rs, src/package.rs, src/ehframe.rs, src/scan.rs, src/cpu.rs, src/policy.rs, src/sarif.rs, src/html.rs, and src/deadline.rs units)
0 binary unittests
20 generic CLI tests
20 Phase 2 integration tests
11 Phase 3 integration tests
19 Phase 4 integration tests
7 Phase 5 integration tests
18 Phase 6 integration tests
27 Phase 7 integration tests
22 Phase 8 integration tests
30 Phase 9 integration tests
8 Phase 10 integration tests
12 property tests
1 dependency spike test (run by scripts/check.py)
0 failures
dependency purity audit: 38 Linux-target packages, no forbidden native build dependencies
policy parity gate: 7 accepted policies match tomllib, 10 rejected policies rejected
malformed input gate: 256 adversarial cases, 0 violations (outcome mix 129 INCOMPLETE / 81 controlled errors / 40 FAIL / 6 PASS)
dataset provenance gate: 23 profiles, 15 verified, 8 provisional
action pin gate: 35 action references pinned to allowlisted commit SHAs
supply-chain: serde_json 1.0.157 in all three workspaces (RUSTSEC-2026-0649/0650, #97); cargo deny green
```

CI on the Phase 10 branch also ran the release-blocking `qualification` job:
13 artifacts built from 11 committed sources by gcc 15.2.0 / g++ / rustc
1.100.1 / musl-gcc on ubuntu-26.04, 32 expectation entries and 273 checks, 0
failures (full record in `docs/phase-10/README.md` and
`docs/phase-10/qualification.md`).

The counts were verified against the suite output after the Phase 8 review fixes and the high-severity no-silent-unknown fixes merged; the 106-library/15-Phase-2 figures recorded before those merges are obsolete.

Runtime smokes re-verified on `main` at fbd6240 (2026-12-06, Rust `1.100.1`;
`static_no_interp` re-run today, exit 0):

```text
cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8
verdict PASS, exit 0

cargo run -- check fixtures/phase3/cet_ibt_text.elf --target rhel8
verdict PASS, exit 0: endbr64/endbr32 map to no CPU requirement (the old
behavior was INCOMPLETE, exit 2, with the cet_ibt ANALYSIS_LIMIT); the JSON
report carries an empty findings array

cargo run -- check fixtures/phase6/bundle_origin.tar --target rhel8 --cpu x86-64-v3
verdict INCOMPLETE, exit 2: BUNDLED_DEPENDENCY still resolves app/lib/libhelper.so.1
via $ORIGIN, and the merged symbol-presence ANALYSIS_LIMIT findings (memcpy@GLIBC_2.28
is not in the symbol-availability dataset) make the strict verdict incomplete

cargo run -- check fixtures/phase3/endbr64_with_avx2.elf --target cpu:x86-64-v2
verdict FAIL, exit 1: UNGUARDED_ISA on vpbroadcastd, no cet_ibt ANALYSIS_LIMIT
```

CI: `.github/workflows/ci.yml` runs the unified gate (which now includes the dataset/fixture reproducibility gate, the exact-package-name dependency purity audit, the policy TOML parity gate, the dataset provenance gate, and the GitHub Action pin gate) plus `cargo deny check advisories bans licenses sources` on push and PR to `main`; a pinned `msrv` job checks and tests the workspace on Rust 1.88.0 (the locked-graph MSRV; see release gates) with `--locked`; a `release-smoke` job builds `--release --locked` and runs `abigate --version` without publishing. `.github/workflows/nightly.yml` reports scheduled regressions. Jobs have `timeout-minutes` budgets and least-privilege permissions (`contents: read`; only the nightly issue job has `issues: write`). All third-party actions are pinned to allowlisted commit SHAs; rotation is documented in `docs/ci.md`. Details and rationale: `docs/ci.md`.

Release rehearsal (PR #90's branch, both workflows green): the tag-gated pipeline rehearsed end to end — x86_64 and aarch64 musl builds with the dogfood gate, SHA256SUMS packaging and re-verification, PyPI wheels on both arches, npm packages installed from tarballs with the launcher returning 0/1/2 on PASS/FAIL/INCOMPLETE fixtures, and the crates.io dry-run (the 31-file crate compiled from the packaged copy). Publish jobs stayed tag-only and skipped, as designed.

Release rehearsal (PR #90's branch, both workflows green): the tag-gated pipeline rehearsed end to end — x86_64 and aarch64 musl builds with the dogfood gate, SHA256SUMS packaging and re-verification, PyPI wheels on both arches, npm packages installed from tarballs with the launcher returning 0/1/2 on PASS/FAIL/INCOMPLETE fixtures, and the crates.io dry-run (the 31-file crate compiled from the packaged copy). Publish jobs stayed tag-only and skipped, as designed.

Linux-target dependency purity audit: `cargo tree --locked --all-features --target x86_64-unknown-linux-gnu -e normal,build` matched against exact package names — no `cc`, `cmake`, `pkg-config`, `bindgen`, `nasm-rs`, `vcpkg`, `capstone`, `zstd-sys`, or `libc`. Production deps: `clap`, `serde`, `serde_json`, `object 0.41` (compression disabled), `iced-x86 1.22` (+`lazy_static`), `gimli 0.34` (+`stable_deref_trait`), `flate2` (pure-Rust `miniz_oxide` backend), `ruzstd` (+`twox-hash`).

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
| 8 — Docker/OCI images | done | src/image.rs, fixtures/phase8, tests/phase8.rs, docs/phase-8 |
| 9 — policy + reports | done | `src/policy.rs`, `src/sarif.rs`, `src/html.rs`, `fixtures/phase9`, `tests/phase9.rs`, `docs/phase-9` |
| 10 — hardening + performance | done | `src/deadline.rs`, `scripts/` gates (malformed input, dataset provenance, action pins), `fixtures/phase10/qualification/`, `spikes/ruzstd-bench`, `spikes/perf-bench`, `tests/phase10.rs`, `docs/phase-10` |
| 11 — distribution | done | `v0.1.0` closed on all four channels. GitHub release assets and attestations, crates.io `0.1.0`, PyPI `0.1.0` with four wheels, and npm root/platform `0.1.0` with the root README rendered. Final four-channel consumer verification `48197968368` green. The npm root README defect from alpha.6 is closed, and `scripts/check_npm_tarballs.py` gates every future pack. crates.io alpha.1 remains yanked for the serde_json advisories. |
| 12 — bounded dispatch-guard proof | done | `src/dispatch.rs`, `src/scan.rs` proof pass, `src/evaluate.rs` informational `SAFE_DISPATCHED` plus conservative suppression, `fixtures/phase12`, `tests/phase12.rs`, `fuzz/fuzz_targets/dispatch_guard.rs`, real-toolchain `fixtures/phase10/qualification/sources/dispatch_guard_avx2.c`, `docs/phase-12`. Shipped in `v0.1.0`; measured against the real gcc build, whose inverted predicate shapes the recognizer now accepts, while the object itself still reports honestly because gcc vectorizes its unguarded prologue. |
| 13 — launch readiness | in progress | Track 0 on `phase-13-launch-hygiene`: `SECURITY.md`, `CONTRIBUTING.md`, issue forms, search-oriented crate metadata plus `[package.metadata.binstall]`, Action `branding`, README support links. Track A on `phase-13-launch-content`: real captured README demo, `docs/comparison.md`, `docs/incomplete.md`, launch-post brief. Track B on `phase-13-target-all`: `--target all` expands to verified OS targets and CPU baselines. Release prep on `release-v0.1.1`: version 0.1.1 across all manifests and README pins; owner runbook in `docs/phase-13/marketplace.md`. Next: owner tag/publish and Marketplace listing, then Track C. |
| 13+ | release-v0.1.1 | #116 | merged | Track A, Track B, and the `v0.1.1` release prep consolidated into `main`; the four Track PRs (#112-#115) had been merged into their stacked bases, and #116 carried the rest into `main`. |
| 13++ | v0.1.1 release cut | — | recorded | `v0.1.1` tagged and published on 2026-12-09: GitHub release with two attested musl assets and `SHA256SUMS`, PyPI four wheels via trusted publishing, crates.io 0.1.1. Release notes carried the highlights, install pins, and known limits. `CRATES_IO_PUBLISH`/`NPM_PUBLISH`/`PYPI_PUBLISH` repository variables set to `true` before the tag. |
| 13+++ | v0.1.1 four-channel verification | — | recorded | Consumer verification run `48246421370` green on all four channels: assets downloaded from the release, `SHA256SUMS` verified, build-provenance attestations verified through the sigstore chain, the x86_64 release binary exercised on the PASS/FAIL/INCOMPLETE fixture classes, and `cargo install abigate@0.1.1`, `npx abigate@0.1.1`, and `uvx abigate@0.1.1` each returning the documented verdicts and exit codes. The README's install pins are consumer-proven. |
| 13++++ | documentation | #117 | merged | release state and the crates.io/npm deviations recorded; later amended by the v0.1.1 verification note and the resolution of both deviations. |
| 13+++++ | fix-npm-staging-cli-prefix | #118 | merged | npm staging job's pinned CLI now installs into a writable prefix beneath `$RUNNER_TEMP` (the global install hit EACCES under the root-owned bundled npm) with a fail-closed guard that the pinned npm is the one on PATH before staging; the release notes' crates.io trusted publisher was configured by the owner afterwards. |
| 13++++++ | fix-action-metadata-marketplace | #119 | merged | Marketplace prerequisite: the `action.yml` top-level description shortened from 281 to 80 characters (limit 125), the full verification-order explanation retained as a YAML comment, and `scripts/check_action_metadata.py` added to `python scripts/check.py` so description length, branding, and input forwarding cannot drift again. Marketplace publishing itself needs a release containing this commit. |
| 13+++++++ | release-v0.1.2 | #121 | merged | packaging and release-infrastructure patch: version 0.1.2 across the crate, lockfiles, Python launcher, npm manifests, and README pins; README demo sessions re-verified byte-identical to real output. No analyzer changes. |
| 13++++++++ | fix-release-publish-diagnostics | #122 | merged | the two `v0.1.2` publish-job failures fixed: npm staging now passes absolute (readlink -f) tarball paths with a no-match guard, because a relative `dist/x.tgz` spec is parsed by npm as a github `user/repo` shorthand and resolved to ssh; and the crates.io job now has a `Diagnose the OIDC token` step that fails explicitly when no token is minted and otherwise prints the claim set (`sub`, `workflow`, `repository_owner_id`, `ref`) so the trusted-publisher triple can be compared. Runbook records both causes and that a workflow fix only lands on a new tag. |
| 13+++++++++ | v0.1.2 release cut | — | recorded | `v0.1.2` tagged 2026-12-09: GitHub release with the packaging/infrastructure notes applied and two attested musl assets plus `SHA256SUMS`, PyPI four wheels via trusted publishing, crates.io `0.1.2` published from the maintainer's machine (deviation: the trusted-publisher OIDC path failed for the second consecutive release, `no token found`). npm `0.1.2` is staged as verified workflow artifacts and waits on the owner's second factor (deviation: the CI staging job failed on the tarball spec, now fixed in #122 and first exercised by the next tag). Consumer verification for 0.1.2 follows once npm lands. |
| 13++++++++ | Marketplace listing published | — | recorded | The action is live at <https://github.com/marketplace/actions/abigate>, attached to release `v0.1.2` (the first release whose `action.yml` description passes the 125-char gate from #119): primary category **continuous-integration**, secondary **code-quality**, 80-char description, green shield branding, release note pasted from the runbook. Verified rendering live on 2026-12-09 (name, description, `v0.1.2` Latest, both category tags, README body). |
| 13++++++++++ | ghcr image + binstall verification | #126 | merged | Workstream C: `publish-image` (tag-gated, protected `release` environment, `packages: write`, `<version>` + `latest` tags, smoke the published image) plus its no-push rehearsal job, and `verify-release.yml`'s `verify_binstall` input with a pinned, digest-verified cargo-binstall install asserted to fetch the prebuilt musl asset (no source fallback). |
| 13+++++++++++ | evidence corpus | #128 | merged | Workstream D: 12-entry real-artifact corpus (URLs + sha256; hashes verified by download), stdlib scan/corroboration driver, `case-studies.yml` (binutils presence asserted, fail-closed hashes, `--target all`, generous deadline), methodology page. First CI run `48439683658`: 1,148 violations, **1,136 corroborated**, 12 uncorroborated (the UNGUARDED_ISA cases degraded by the evidence defect #127). Aggregate-only publication until upstream notification windows close. |
| 13++++++++++++ | release-v0.1.3 | #129 | merged | version 0.1.3 across the crate, three lockfiles, Python, npm, README pins + demo sessions, and the Action example. No analyzer changes. Gates, `cargo publish --dry-run`, and both runtime smokes green. |
| 13+++++++++++++ | fix-image-visibility-step | #130 | merged | `publish-image`'s first cut ended with `PATCH .../packages/container/abigate -f visibility=public`, an endpoint that does not exist in GitHub's packages REST API (get/delete/restore only; verified against the reference). The waiting `v0.1.3` tag run was cancelled before approval so the release could not be reddened by it; the step now reads the real visibility (validated against `gh api`'s error-JSON-on-stdout behaviour) and warns once with the one-time owner URL instead of failing a release whose image pushed and smoke-passed. |
| 13++++++++++++++ | fix-image-login-token | #131 | merged | the second `v0.1.3` tag run failed only `publish-image`: `GITHUB_TOKEN: unbound variable` under `set -euo pipefail` (the job exports `GH_TOKEN`), so docker login piped an empty password. Fixed at the call site; `twine upload` also gained `--skip-existing` so a re-cut tag's wheel job cannot fail on PyPI's immutable versions. |
| 13+++++++++++++++ | fix-binstall-version-flag | #132 | merged | first real exercise of `verify_binstall` (run `48458688250`): cargo-binstall v1.29.0 parses `--version` as *pin-this-crate-version*, so the sanity check exited 2 before installing. All other channels in that run verified green; the check now runs `--help` and asserts the binary identifies itself. |
| 13+++++++++++++++ | v0.1.3 launch | — | recorded | `v0.1.3` tagged and published 2026-12-10 after three tag re-cuts (tag immutability is enforced by the `release` tag ruleset with no bypass actor; the owner temporarily added one for the re-cut and it remains configured — decision pending whether to keep it as the documented admin escape hatch or remove it). Published on all five channels: GitHub release (attested assets + SHA256SUMS), PyPI `0.1.3` via trusted publishing, crates.io `0.1.3`, npm `abigate`/`@abigate/linux-x64`/`@abigate/linux-aarch64` `0.1.3` (owner OTP; `latest` dist-tag moved), and `ghcr.io/dhjohan/abigate` `0.1.3` + `latest` (digest `sha256:6bf8c8eddff88c50224a7f15dfa1c8d61ebcc4d9020ffe231ea43feab0424dc5`). Consumer verification run `48459795965` green: SHA256SUMS + attestations, the three fixture classes, `cargo install`, `npx`, `uvx`, and `cargo binstall` (prebuilt asset, 1.4s install, no compile). |
| 13+++++++++++++++ | fix-target-scoped-waivers | [#144](https://github.com/dhjohan/abigate/pull/144) | merged | A waiver with a `targets` scope suppressed its finding for every target of that finding (`waiver_applies` accepted any overlap, `apply_policy` stored one finding-wide waiver id, and `build_target_verdicts` skips a waived finding for all targets), so a waiver reviewed for one distro could turn another distro's violation into `PASS`/`INCOMPLETE`. `waiver_applies_to_target` now decides per target and `apply_policy` partitions a multi-target finding into one waived group per applied waiver plus one unwaived group - no schema change, and unscoped waivers keep the aggregated form. Issue #143. |
| 14 | `phase-14-release-v0.2.0` | [#148](https://github.com/dhjohan/abigate/pull/148) | merged | Target runtime model, shipped as `0.2.0`: cited upstream symbol inventories for the glibc runtime family and libgcc, `provided_libraries` limited to the guaranteed runtime, exact `symbol@VERSION` evaluation inside the ABI-ceiling intersection. Five commits (schema → data and evaluation → release → nightly drift gate → docs). Fully modeled dynamic artifacts can now reach `PASS`; AArch64 roadmap relabeled v0.3. |
| 13+++++++++++++++ | release-v0.1.4 | #147 | merged | version 0.1.4 across the crate, three lockfiles, Python, npm root + platform manifests, Action examples, and README pins; no analyzer change. Carries `abigate inspect` (#139), the plain-language stdout wording and actionable no-target error (#140), the target-scoped waiver fix (#144), the split-group target rendering (#146), and the registry descriptions from #142. `src/inspect.rs`'s test no longer hardcodes the version. Gates, `cargo publish --dry-run`, and both runtime smokes green; both README hero sessions byte-identical to the 0.1.4 binary. |
| 14 - target runtime model | done | `src/targets.rs` inventories and runtime-library model, `src/evaluate.rs` exact-token evaluation, pinned `data/targets/sources/` snapshots, `data/targets/fetch_sources.py`, provenance gate extension, and docs/phase-14. Merged as `8282145` (#148); CI `qualification` green. Ships as `0.2.0`. |
| v0.2.0 | `v0.2.0` | — | recorded | `v0.2.0` tagged 2026-12-14 by the owner (tag pushes are agent-blocked). Tag run `49202257040` completed green: version-gate, build (x86_64/aarch64 musl + dogfood), package-assets, and the `release`-environment approvers; PyPI four wheels via trusted publishing, ghcr image, GitHub release with both musl assets and `SHA256SUMS`. Consumer verification run `49206790296` green: release download, `sha256sum -c`, build-provenance attestations through the sigstore chain, x86_64 binary on the three fixture classes (note the FAIL fixture now reports the runtime-model reason: the wheel declares a glibc 2.17 ceiling against `__isoc23_strtol@GLIBC_2.38`), and `cargo install` (crates.io), `npx`, `uvx` installs all PASS. `verify_binstall` was **not** enabled for this run, so the cargo-binstall prebuilt path was not re-verified for 0.2.0 — the binstall template is unchanged from v0.1.4 (verified then, run `48459795965`). Marketplace listing re-attached and verified: <https://github.com/marketplace/actions/abigate> shows `v0.2.0` as Latest (continuous-integration / code-quality). crates.io and npm were published by the owner by hand as recorded deviations; PyPI/GitHub release/ghcr are fully pipeline-driven. Dataset `2026-12-13.1`; exit codes, report schema, waivers and acknowledgments unchanged. First release whose verdicts change: fully modeled dynamic glibc/C artifacts now reach `PASS`. |
| audit hardening | `fix-dispatch-provenance-2026-12-16` (stacked on `fix-audit-findings-2026-12-15`) | [#151](https://github.com/dhjohan/abigate/pull/151) | in progress | Closes the 2026-12-15 audit findings and its code-review residuals: the Phase 12 dispatch proof now derives pass polarity from the tested flag (`bt` only via `jb`/`jae`), tracks register clobbers/inversion/immediates, and rejects mid-block alternate entries (four new negative fixtures, one corrected positive); Solaris `X` tar headers apply to the next member only; zip unsafe members mark the archive incomplete; image overlay ancestor conflicts are resolved explicitly; the aggregate `functions_total_estimate` reset is reachable across objects; SARIF `exit_code` honors `--allow-incomplete`; the policy TOML grammar rejects leading/double array commas, inline-table trailing commas, and malformed integers while accepting literal-string backslashes; `.eh_frame` traversal observes the deadline; `has_eh_frame` means the section is present; `inspect` reports the artifact byte size; `$ORIGIN` absolute-path escapes are unsupported; and `GLIBCXX`/`CXXABI` imports on musl targets are `INCOMPLETE`, not silently passed. The stacked follow-up closes the review's residual dispatch unsoundness: CPUID/XGETBV provenance is preserved through `mov`/`xchg` by semantic output register instead of being relabelled to the destination, partial-register writes (high-byte registers included) clear the parent register, inverted multi-bit `and`/`cmp` predicates are refused, `XGETBV` evidence is accepted only from the `EAX` low half, and the mixed-object `functions_total_estimate` reset gained a regression test; six new Phase 12 fixtures cover the corrected shapes (two positive, four negative). |
| v0.3 - AArch64 + Go | not started | yaxpeax-arm, getauxval, `.gopclntab` |

## Next action

`v0.2.0` is released and verified (tag `49202257040`; consumer verification
`49206790296`; Marketplace listing live). The release pipeline is unchanged:
`PYPI_PUBLISH` is `true`, so PyPI/ghcr/GitHub release publish on tag;
`CRATES_IO_PUBLISH` and `NPM_PUBLISH` remain `false` and the owner publishes
crates.io and npm by hand (recorded deviations).

Three small items are carried forward:

- **`verify_binstall` for v0.2.0**: the consumer verification run did not
  enable it, so the cargo-binstall prebuilt path is unverified for this
  version specifically. One `gh workflow run verify-release.yml -f tag=v0.2.0
  -f verify_binstall=true` (plus `-f crates_version=0.2.0 -f verify_pypi=true
  -f verify_npm=true` to re-confirm all four channels) closes it; the result
  belongs in the next state note.
- The verification log shows `serde`/`serde_core`/`serde_derive` 1.0.229
  (pulled by our `Cargo.lock`) are yanked from crates.io, so `cargo install
  abigate@0.2.0` warns. A `cargo update -p serde -p serde_json` (plus the lockfile)
  should ride in the next release or a small PR; `cargo deny` has advisories
  green today, so this is hygiene, not a gate.
- The `verify-release` fixture-class FAIL example now reports the runtime-model
  message for the wheel's glibc 2.17 ceiling, which is the new runtime model
  doing its job on a release artifact — worth keeping as-is.

Next milestone: **v0.3 — AArch64 + Go `.gopclntab`** (see
`docs/phase-14/README.md` for what v0.2 deliberately excludes; branch from
updated `main`).

Target-scoped waivers were fixed in #144: a waiver naming one distro no longer
suppresses the same finding's verdict for the other targets. #146 then made the
split groups name their targets in the human and HTML renderings.

Three standing items remain open, in priority order: issue #127 (the degraded
`UNGUARDED_ISA` evidence example on large binaries, which also leaves 12
findings uncorroborated in the corpus); the launch post, which stays gated on
a named finding's upstream notification window (aggregates are already public
in `docs/phase-13/case-studies/`); and the decision on the admin bypass actor
added to the `release` tag ruleset during the launch (keep as the documented
escape hatch, or remove).

Phase 11 is closed: `v0.1.0-alpha.4`'s registry work and `v0.1.0-alpha.6`
completed distribution across GitHub, crates.io, PyPI, and npm, and the final
consumer verification run `48014698860` is green on all four channels. The
remaining known metadata deltas are intentionally deferred to the next release:
include the npm root `README.md`, and carry the current GitHub README into a
new crates/PyPI release because those metadata artifacts are immutable.

Phase 12 (bounded direct-branch dispatch-guard proof) is merged. IFUNC, global-memory, interprocedural, indirect, startup, unrecovered, truncated, capped, and deadline-exhausted dispatch all remain `UNKNOWN_DISPATCH`, and issue #84's dogfood gate is unchanged: abigate still reports exit 1 on its own musl-static binary because Rust's `std::arch` intrinsic library carries runtime-guarded AVX-512/PCLMULQDQ instructions and a musl-static artifact carries unresolved indirect edges, which refuse every proof by contract rule 4.

`v0.1.0` is released and verified on all four channels. Remaining work is the v0.3 scope: AArch64 and Go `.gopclntab` analysis, indirect-edge following (GOT/PLT), tail-call edges, and a stable public Rust library API with semantic-version guarantees. Two recorded follow-ups are not release blockers: `scripts/verify_qualification.py` still reports an honest unproven result for the real gcc dispatch fixture, and the dogfood gate still cannot assert `PASS` on abigate's own musl-static binary because `std::arch` carries runtime-guarded AVX-512/PCLMULQDQ instructions and a musl-static artifact carries unresolved indirect edges, which refuse every proof by contract rule 4 (issue #84).

Run before every PR:

```sh
python scripts/check.py
```

## Open risks / release gates

- The declared `rust-version = "1.88"` now matches the verified locked-graph MSRV (`ruzstd 0.9.1` needs 1.87; `gimli 0.34.0` and dev-dep `proptest 1.12.0` need 1.88). The CI `msrv` job verifies 1.88.0.
- Phase 10 product finding **resolved**: `endbr64` mapped to the unmapped `cet_ibt` CPUID feature, so every distro-built glibc artifact (static or dynamic) reported `ANALYSIS_LIMIT` and `INCOMPLETE` on every target. `fix-cet-ibt-model` corrects the analysis model — `CpuidFeature::CET_IBT` now maps to no requirement (`NON_REQUIREMENT_IGNORED` in `src/cpu.rs`, distinct from `BASELINE_IGNORED`), because iced-x86 reports it only for `endbr64`/`endbr32`, both NOPs unless CET IBT is enforced; `CET_SS` and the shadow-stack instructions stay unmapped. Dataset impact: none (no dataset vocabulary changed); test impact: 5 library tests (including decoded shadow-stack encodings), 2 phase-3 integration tests, 2 fixtures, and a regenerated malformed-input golden. The follow-up qualification-matrix change landed in #72: `rust_v3_passes_v3` and `ifunc_resolver_v3` now expect exact PASS; musl stays structural for unversioned imports.
- Phase 10 workstream B (coverage-guided fuzz targets): the infrastructure landed in #74 (`phase-10-libfuzzer-nightly`) — the `fuzz/` crate and nightly `fuzz` job are in place; the malformed-input gate remains the local, clang-free invariant checker, and libFuzzer campaigns run only in CI (no local Windows toolchain). The first campaign (manual dispatch 47624080977) ran all five targets at 120 s each (~37M executions) with no crash, timeout, or OOM — recorded in `docs/phase-10/fuzz-log.md` and explicitly not a crash-freedom claim; scheduled nights since have been green, and the two earlier dispatch failures (the cargo-fuzz pin, then the manifest marker) are closed with their triage in #75.
- Keep synthetic fixtures non-proprietary; never commit customer binaries or real container images.
- Release-gate deviation, recorded not silent: the dogfood gate in `release.yml` cannot assert `PASS` on abigate's own binary. The x86_64 leg ships Rust's runtime-guarded `std::arch` intrinsic library, whose avx512/clmul instructions the conservative sweep cannot prove unreachable; the aarch64 leg is `INCOMPLETE` because the analyzer does not support AArch64 yet (`non_x86_elf`, v0.3 scope). The gate therefore blocks only on loader/ABI findings and signal/panic exits, and records the conservative-ISA verdicts. The residual risk - that the gate cannot audit dispatch-guarded paths of the binary it ships - is tracked as issue #84 with candidate analyzer-side fixes, and the revision is recorded in `docs/phase-11/plan.md`.
- Wrapper downloads (Phase 11) must be pinned and checksum-verified; no `curl | sh` in the GitHub Action.
- Release deviation, recorded not silent and **root-caused**: crates.io's trusted publisher is unusable because cargo has no GitHub Actions OIDC support at all. Evidence: the release rehearsal (`release-rehearsal.yml`, run `48377024436`) minted a valid OIDC token whose `id-token: write` permission plainly works (`sub: repo:dhjohan@268250429/abigate@1477098269:environment:release`, `workflow_ref` and environment matching), yet cargo still reported `no token found`; and a scan of cargo's entire source tree (384 non-test files) found zero references to `ACTIONS_ID_TOKEN`, `GITHUB_ACTIONS`, or any OIDC exchange — `src/util/auth/` token acquisition consults only credential providers. So no crates.io configuration change could ever have fixed it. `CRATES_IO_PUBLISH` is now `false`, the `publish-crates` job is disabled by finding with the evidence recorded in the workflow comment and the runbook, and the crate is published by the owner from a machine holding a registry token as a recorded deviation. The `Diagnose the OIDC token` step stays in the job so the exact moment cargo gains OIDC support is checkable. Re-enable only then.
- Release deviation, recorded not silent: npm's staging path is fixed at the tarball-spec layer and **proven** — the rehearsal downloaded the verified tarballs, `npm stage publish` read them fully (manifest, README, `bin/abigate`) with the absolute-path fix. It then failed one layer later with `ENEEDAUTH: need auth ... npm adduser`, i.e. staging can only authenticate through trusted publishing. That requires the npm package owner to configure trusted publishers on npmjs.com for all three packages (`abigate`, `@abigate/linux-x64`, `@abigate/linux-aarch64`; repository `dhjohan/abigate`, workflow `release.yml`, environment `release`) — the same one-time owner-side step crates.io needed, and not yet done. `NPM_PUBLISH` is now `false` so the job cannot produce a red run for a config gap, and npm is published by the owner with `--otp` as a recorded deviation until those publishers exist. Set the variable back to `true` after configuring them; the staging loop and its fail-closed PATH guard are already proven.
- Release deviation, recorded not silent: npm has been published by hand on both releases rather than through CI staging. `v0.1.1` staged-and-failed at the pinned CLI install (EACCES, exit 243, fixed in #118) and was published directly by the owner. `v0.1.2` got past that fix and then failed *staging itself*: `npm stage publish` was called with a relative tarball path, which npm's spec parser reads as a github `user/repo` shorthand and resolves to `ssh://git@github.com/dist/<pkg>.tgz.git`, failing with `Permission denied (publickey)` — fixed in #122 by passing absolute `readlink -f` paths (proven locally; the job passes an absolute `stage publish <path>` argv). Both fixes land on the next tag, since a rerun reuses the workflow file at the run's commit.
- Release-pipeline finding, recorded not silent: the first cut of `publish-image` ended with a `PATCH .../packages/container/abigate -f visibility=public` call, and GitHub's packages REST API exposes **no** visibility-update endpoint (get/delete/restore only — verified against the REST reference). The waiting `v0.1.3` tag run was cancelled before approval for exactly this reason (its only unproven step would have 404'd and reddened the release), and the step was replaced with a read-and-warn design: verify the actual visibility, emit one loud `::warning::` with the one-time owner URL if it is not public, and never fail a release whose image pushed and smoke-passed. The `v0.1.3` tag had to be re-cut after this fix, because workflow changes only land on a new tag; tag deletion is ruleset-blocked to the agent, so the owner retracts and re-pushes it.
- One-time owner step after the first image release: <https://github.com/users/dhjohan/packages/container/abigate/settings> → set the ghcr package public. Until then the README's `docker run` line requires the image to be public; the release job log carries the same instruction.
