# WORKFLOW_STATE.md

Last updated: **2026-12-06**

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

Note: Phases 0–2 were implemented before Git was initialized, so their branches were reconstructed as logical phase scopes rather than forensic intermediate commits. Phases 3+ branch before implementation for exact PR diffs.

In flight: `fix-cet-ibt-model` — the atomic CET_IBT compatibility-model correction (Phase 10 product finding). Landed locally with a green `python scripts/check.py`; awaiting PR/merge, after which it moves to the table above.

In flight: `phase-10-libfuzzer-nightly` — Phase 10 workstream B: `fuzz/` crate with five libFuzzer targets over public APIs, a bounded nightly `fuzz` job (120 s per target, artifacts on failure via the existing `nightly-regression` issue path), and `docs/phase-10/fuzz-log.md`. Infrastructure only; no campaign has run yet. PR #74.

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
- bounded archive packages (tar, tar.gz, tar.zst, zip) with per-object provenance and magic-byte ELF discovery inside members;
- bundled dependency resolution: `$ORIGIN`/`$LIB`/`${PLATFORM}`/`DT_RUNPATH`/`DT_RPATH` matching against package members → `BUNDLED_DEPENDENCY` / `UNRESOLVED_DEPENDENCY` / `UNSUPPORTED_RUNPATH_TOKEN`;
- wheel platform-tag consistency (PEP 600 subset): manylinux/musllinux ceilings, arch and loader agreement, `any`-with-ELF contents → `PACKAGE_TAG_MISMATCH`;
- bounded PEP 825 variant metadata: label correspondence plus `x86_64 :: level` checks against the target baseline and the observed ISA; unsupported schema majors → `ANALYSIS_LIMIT`;
- Node package `package.json` `cpu`/`libc` declaration checks against contained ELF objects → `PACKAGE_TAG_MISMATCH`;
- docker `save` and OCI image-layout archives resolved layer-by-layer (`.wh.<name>` and `.wh..wh..opq` overlay semantics, later-layer overrides) with `docker-image`/`oci-image` formats, per-object layer provenance, and `image_layers`/`image_files`/`image_whiteouts` coverage;
- a tool-internal wall-clock analysis deadline (`--deadline-seconds`, default 60 s, range 0-3600) as the outer net over the deterministic caps, checked at the existing per-object / per-function / per-member / per-layer checkpoints and failing closed into a non-waivable `RESOURCE_LIMIT` and `INCOMPLETE`;
- dataset provenance governance: every embedded target profile carries source, source URL, method, and verification state; unverified profiles are provisional and force `INCOMPLETE`, and the provenance gate fails on a profile that is neither verified nor provisional;
- a recorded ruzstd performance envelope (`spikes/ruzstd-bench/BENCHMARKS.md`): 593-763 MiB/s streaming decode for compressible payloads under the production byte budget, a 512 MiB bomb bounded to the 256 MiB archive budget in 0.34 s, and the documented position that the C backend stays banned by the purity audit — which is what justifies the 60 s deadline default;
- a std-only performance harness (`spikes/perf-bench`): the whole committed fixture corpus analyzes in ~0.5 s, one deliberate gzip-bomb fixture is ~99% of that, every realistic artifact is sub-millisecond, and the deadline's checkpoint overhead is 0.00% at the median per-case ratio;
- a seeded malformed-input gate (`scripts/mutate_fixtures.py`, `scripts/check_malformed.py`, `scripts/minimize_case.py`) with a committed golden-verdict file: every adversarial corpus case must end in {0,1,2}, a verdict recomputed from the findings, and no panic or hang; seed bytes are git-blob bytes so the corpus is host-independent;
- a real-toolchain qualification gate (release-blocking CI job): 13 artifacts built from 11 committed sources by gcc 15 / g++ / rustc / musl-gcc, 32 hand-authored expectations with the toolchain fact behind each, freestanding builds for the ISA-exact fixtures, and four runner/product findings recorded (headline: `endbr64` mapped to the unmapped `cet_ibt` feature, making every distro-built artifact honestly `INCOMPLETE` — corrected in the analysis model by `fix-cet-ibt-model`);
- CI supply-chain pinning: all ten third-party action references pinned to allowlisted commit SHAs, enforced by `scripts/check_action_pins.py` in the unified gate;
- `.abigate.toml` policy files (default targets/format, CWD-only discovery, fail-closed, policy echo with SHA-256 and waiver accounting), narrow waivers with per-class required discriminators, scoped `[[acknowledged_incomplete]]` entries for audited `UNKNOWN_DISPATCH` sites, and SARIF 2.1.0 / self-contained HTML side-channel reports;
- per-target `PASS` / `FAIL` / `INCOMPLETE`;
- human + JSON + SARIF + HTML output;
- deterministic sorting and byte-stable repeated runs;
- exit codes: `0` pass/allowed, `1` violation, `2` input/config/strict incomplete.

Not implemented yet:

- proven dispatch-guard recognition (`SAFE_DISPATCHED`); indirect-edge following (GOT/PLT); tail-call edges;
- system-library provisioning for non-core `DT_NEEDED` outside packages;
- AArch64 and Go `.gopclntab`;
- release wrappers: cargo-dist binaries, `uvx`, `npx`, GitHub Action.

## Latest verification

On `main` (Phase 10 merged), locally with Rust `1.100.1` on 2026-12-05,
`python scripts/check.py` passed with the Phase 10 counts recorded below the
table. On `fix-cet-ibt-model` (CET_IBT model correction) the same command was
re-run on 2026-12-05 with Rust `1.100.1` and passes with:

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
3 property tests
1 dependency spike test (run by scripts/check.py)
0 failures
dependency purity audit: 38 Linux-target packages, no forbidden native build dependencies
policy parity gate: 7 accepted policies match tomllib, 10 rejected policies rejected
malformed input gate: 256 adversarial cases, 0 violations (outcome mix 129 INCOMPLETE / 81 controlled errors / 40 FAIL / 6 PASS)
dataset provenance gate: 23 profiles, 15 verified, 8 provisional
action pin gate: 12 third-party action references pinned to allowlisted commit SHAs
```

CI on the Phase 10 branch also ran the release-blocking `qualification` job:
13 artifacts built from 11 committed sources by gcc 15.2.0 / g++ / rustc
1.100.1 / musl-gcc on ubuntu-26.04, 32 expectation entries and 273 checks, 0
failures (full record in `docs/phase-10/README.md` and
`docs/phase-10/qualification.md`).

The counts were verified against the suite output after the Phase 8 review fixes and the high-severity no-silent-unknown fixes merged; the 106-library/15-Phase-2 figures recorded before those merges are obsolete.

Runtime smokes re-verified on `main` after #57/#58 (exit codes and verdicts recorded):

```text
cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8
verdict PASS, exit 0

cargo run -- check fixtures/phase6/bundle_origin.tar --target rhel8 --cpu x86-64-v3
verdict INCOMPLETE, exit 2: BUNDLED_DEPENDENCY still resolves app/lib/libhelper.so.1
via $ORIGIN, and the merged symbol-presence ANALYSIS_LIMIT findings (memcpy@GLIBC_2.28
is not in the symbol-availability dataset) make the strict verdict incomplete;
behavior confirmed identical on a clean HEAD worktree

cargo run -- check fixtures/phase7/wheelpkg_lie-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl --target rhel8
verdict FAIL, exit 1

cargo run -- check fixtures/phase8/docker_whiteout.tar --target rhel8,x86-64-v2
verdict FAIL, exit 1
```

Added on `fix-cet-ibt-model` (2026-12-05, Rust `1.100.1`), with the four smokes
above re-run on the branch and unchanged:

```text
cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8
verdict PASS, exit 0

cargo run -- check fixtures/phase3/cet_ibt_text.elf --target rhel8
verdict PASS, exit 0: endbr64/endbr32 map to no CPU requirement (the old
behavior was INCOMPLETE, exit 2, with the cet_ibt ANALYSIS_LIMIT); the JSON
report carries an empty findings array

cargo run -- check fixtures/phase6/bundle_origin.tar --target rhel8 --cpu x86-64-v3
verdict INCOMPLETE, exit 2 (unchanged: symbol-presence ANALYSIS_LIMIT)

cargo run -- check fixtures/phase3/endbr64_with_avx2.elf --target cpu:x86-64-v2
verdict FAIL, exit 1: UNGUARDED_ISA on vpbroadcastd, no cet_ibt ANALYSIS_LIMIT
```

CI: `.github/workflows/ci.yml` runs the unified gate (which now includes the dataset/fixture reproducibility gate, the exact-package-name dependency purity audit, the policy TOML parity gate, the dataset provenance gate, and the GitHub Action pin gate) plus `cargo deny check advisories bans licenses sources` on push and PR to `main`; a pinned `msrv` job checks and tests the workspace on Rust 1.88.0 (the locked-graph MSRV; see release gates) with `--locked`; a `release-smoke` job builds `--release --locked` and runs `abigate --version` without publishing. `.github/workflows/nightly.yml` reports scheduled regressions. Jobs have `timeout-minutes` budgets and least-privilege permissions (`contents: read`; only the nightly issue job has `issues: write`). All third-party actions are pinned to allowlisted commit SHAs; rotation is documented in `docs/ci.md`. Details and rationale: `docs/ci.md`.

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
| 11 — distribution | not started | cargo-dist, uvx, npx, GitHub Action, checksums |
| v0.2 — AArch64 + Go | not started | yaxpeax-arm, getauxval, `.gopclntab` |

## Next action

Phase 10 (hardening and release qualification) is complete and merged; see
`docs/phase-10/README.md`. The first follow-up is the atomic CET_IBT
compatibility-model correction on `fix-cet-ibt-model` (not a phase scope: a
product finding from the qualification gate); the matrix tightening it enables
(`ifunc_resolver_v3`, `rust_v3_passes_v3`, the `cxx_string` entries) is its own
change and stays after it. Phase 11 is distribution: cargo-dist binaries, uvx
and npx wrappers, the GitHub Action, and checksums.

```sh
# the CET_IBT correction is implemented on fix-cet-ibt-model:
git push -u origin fix-cet-ibt-model
# after it merges:
git switch main
git pull --ff-only origin main
git switch -c phase-11-distribution
```

Run before every PR:

```sh
python scripts/check.py
```

## Open risks / release gates

- The declared `rust-version = "1.88"` now matches the verified locked-graph MSRV (`ruzstd 0.9.1` needs 1.87; `gimli 0.34.0` and dev-dep `proptest 1.12.0` need 1.88). The CI `msrv` job verifies 1.88.0.
- Phase 10 product finding **resolved**: `endbr64` mapped to the unmapped `cet_ibt` CPUID feature, so every distro-built glibc artifact (static or dynamic) reported `ANALYSIS_LIMIT` and `INCOMPLETE` on every target. `fix-cet-ibt-model` corrects the analysis model — `CpuidFeature::CET_IBT` now maps to no requirement (`NON_REQUIREMENT_IGNORED` in `src/cpu.rs`, distinct from `BASELINE_IGNORED`), because iced-x86 reports it only for `endbr64`/`endbr32`, both NOPs unless CET IBT is enforced; `CET_SS` and the shadow-stack instructions stay unmapped. Dataset impact: none (no dataset vocabulary changed); test impact: 5 library tests (including decoded shadow-stack encodings), 2 phase-3 integration tests, 2 fixtures, and a regenerated malformed-input golden. The remaining follow-up from the same finding is a qualification-matrix change: the entries that tolerated the old `ANALYSIS_LIMIT` (`ifunc_resolver_v3`, `rust_v3_passes_v3`, and the two `cxx_string` entries) can now be tightened to exact expectations, and belongs with the matrix, not with this correction.
- Phase 10 workstream B (coverage-guided fuzz targets): the `fuzz/` crate and nightly `fuzz` job landed in `phase-10-libfuzzer-nightly`; the malformed-input gate remains the local, clang-free invariant checker, and libFuzzer campaigns run only in CI (no local Windows toolchain). No campaign results exist yet — the first run happens on the next scheduled nightly or a manual dispatch.
- Keep synthetic fixtures non-proprietary; never commit customer binaries or real container images.
- Wrapper downloads (Phase 11) must be pinned and checksum-verified; no `curl | sh` in the GitHub Action.
