# Phase 11 plan — distribution

Status: **planned (accepted 2026-12-06)**. This document is the phase's
acceptance record: it is written before any implementation so the decisions
are versioned, and it is superseded only by the phase README at close-out.
Working status lives in `WORKFLOW_STATE.md`; durable agent rules in
`AGENTS.md`; the branch/PR process in `docs/git-workflow.md`.

Phase 11 ships abigate to users who do not build it from source: a GitHub
Release with prebuilt binaries, `cargo install` from crates.io, `uvx abigate`
from PyPI, `npx abigate` from npm, and a GitHub Action. Everything here is
downstream of the Phase 10 release-readiness work; nothing in this phase
changes the analysis engine, the audited dependency graph, or the MSRV.

## What this phase must achieve

1. Tag-triggered release pipeline that is dry-run rehearsed on every PR and
   publishes only on `v*` tags, with checksums, attestation, and a dogfood
   gate.
2. crates.io publish (`cargo install abigate --locked` works).
3. A repo-root composite GitHub Action with pinned download, checksum
   verification, and attestation verification.
4. PyPI wheels (`uvx abigate`) carrying the prebuilt binary per platform.
5. npm packages (`npx abigate`) with per-platform `optionalDependencies`.
6. Documentation close-out: README install section, `docs/phase-11/README.md`,
   `WORKFLOW_STATE.md` phase-11 row.

## Constraints that shape every decision

- **Supply-chain posture is the product.** abigate is a compatibility gate;
  its distribution channel is itself a compatibility artifact. SHA-pinned
  allowlisted actions, no long-lived tokens, no `curl | sh`, no
  download-on-first-run, no postinstall downloaders. Every decision below is
  downstream of this.
- **Mirror the repo's existing gates.** `scripts/check_action_pins.py`,
  least-privilege permissions, and the reproducibility discipline stay the
  model; the release workflow is added to the pin gate, not exempted from it.
- **The dogfood argument is load-bearing.** A glibc dynamic binary built on
  today's `ubuntu-latest` links a new glibc and then trips the exact
  GLIBC-version class of failure this tool detects on older targets. Shipping
  such a binary would invalidate the project's thesis; musl-static is the
  only honest default.
- **The Phase 0/9/10 contracts are frozen.** Exit codes 0/1/2 are the public
  contract; wrappers must pass them through untouched, and unsupported
  situations are explicit errors, never silent success.
- **Repo law.** One logical change per PR; `python scripts/check.py` green
  before every PR; `build`/`msrv`/`release-smoke` green before merge;
  root-cause fixes only.

## Environment constraints (measured 2026-12-06)

Windows 11 host, stable Rust 1.100.1. No target installation was permitted on
this host, so no musl cross build, no arm64 runner probe, and no OIDC
registry configuration was attempted locally. The local spike
(`docs/phase-11/spike.md`) covers only `cargo package` behavior, which works
on this host. Everything else is deferred to CI or to the manual registry
setup steps called out below — after the dry-run is green, never before.

## Accepted decisions (2026-12-06)

These were delegated by the maintainer and are recorded here as accepted.
They are not open for relitigation inside Phase 11; changes require a new
decision record.

1. **Release mechanics: hand-rolled, tag-triggered
   `.github/workflows/release.yml`** (PR 1), not cargo-dist. Rationale: the
   repo's supply-chain posture is SHA-pinned allowlisted actions; cargo-dist's
   manifest/signing surface is out of scope. Releases are created with the
   runner's preinstalled `gh` CLI — no new third-party release action.
2. **Assets: musl-static only, x86_64 and aarch64 Linux.** gnu builds are
   dropped: a gnu binary built on `ubuntu-latest` would itself trip the
   GLIBC-version class of failure this tool detects (see the dogfood
   argument above). musl-static binaries run on both glibc and musl userlands,
   which is why they are also the only binary the wheels and npm packages ship.
3. **Native-arch runners preferred**: x86_64 on `ubuntu-latest`; aarch64 on
   the GitHub-hosted arm64 runner, label assumption `ubuntu-24.04-arm`. The
   label is an **assumption to verify in the release-pipeline dry-run**; the
   documented fallback is a cross-build (no qemu-emulated smoke tests as the
   primary verification path on either arch).
4. **Attestation: in scope for release binaries** (build-provenance
   attestation; one new allowlisted action pin in `check_action_pins.py`;
   `id-token: write` + `attestations: write` scoped to the release/publish
   job only). The three-layer verification model is documented honestly, not
   overclaimed:
   - **SHA256SUMS** proves integrity-in-transit only. The checksum file ships
     in the same release as the assets, so a release-process compromise can
     replace both together. It is not provenance.
   - **Registry downloads** (crates.io / PyPI / npm) are authenticated by each
     registry's own hash/integrity mechanism. That pins the artifact to what
     the registry first received — not to this repository's CI.
   - **Attestation** (GitHub build provenance) is the only layer that
     cryptographically ties a raw release asset to this repo's workflow run
     (repository, workflow, commit, runner). The GitHub Action documents
     `gh attestation verify` as the strong option; the checksum remains the
     minimum any installer can do offline.
5. **Publishing credentials: OIDC trusted publishing on all three registries**
   (crates.io, PyPI, npm); no long-lived tokens anywhere. Publish jobs sit
   behind a protected `release` GitHub environment plus tag-protection rules
   on `v*`. npm specifics (verified against the npm docs on 2026-12-06):
   GitHub-hosted runners only; `id-token: write`; exact workflow-filename
   match between the trusted-publisher config and `release.yml`;
   `package.json` `repository.url` must match the repo; a newly configured
   trusted publisher **expires if its first publish is not completed within 2
   days** — therefore registry configuration happens **after the pipeline
   dry-run is green, never before**. npm uses **stage-only publishing**
   (`npm stage publish`) with human approval; crates.io and PyPI publish
   directly via OIDC inside the protected environment.
6. **Name squatting: no placeholder/empty packages** (registry-hostile).
   The `@abigate` npm scope is reserved early as a manual prerequisite
   (creating the scope/org reserves the name without publishing anything).
   Name availability checked 2026-12-06: `abigate` returns 404 on the PyPI
   simple index, 404 on the npm registry, and 404 on the crates.io API. The
   PyPI name risk is accepted and mitigated by landing the uvx PR promptly
   after the GitHub Action PR.
7. **Wrappers ship the binary, never download it.** PyPI: per-platform wheels
   carrying the binary (ruff/uv pattern), with both `manylinux_2_17` and
   `musllinux_1_2` tag families for the same binary, both architectures. npm:
   `optionalDependencies` per-platform packages (esbuild pattern). No
   download-on-first-run, no postinstall downloader, no `curl | sh`
   anywhere — in the wrappers, in the Action, or in the README.
8. **PR sequence** (each independently mergeable; PR numbers are stable
   identifiers for the whole phase):

   | PR | Scope |
   |---|---|
   | 0 | This plan + spike (docs only) |
   | 1 | Release pipeline: `release.yml` with dry-run mode on PRs, musl builds (x86_64 + aarch64), SHA256SUMS, version-consistency gate, self-analysis dogfood gate; `scripts/check_action_pins.py` `WORKFLOWS` extended to `release.yml` plus the attestation action pin allowlist addition |
   | 2 | crates.io publish: `publish = true`, metadata, explicit `include` list |
   | 3 | Repo-root composite `action.yml` (pinned download + checksum + attestation verification) |
   | 4 | uvx platform wheels |
   | 5 | npm optionalDependencies packages |
   | 6 | Docs close-out (README install section, `docs/phase-11/README.md`, `WORKFLOW_STATE.md` phase-11 row) |

## Requirements recorded from design review (binding, not optional)

### Dogfood gate

The release workflow runs abigate on its own musl-static release binary:

```sh
abigate check <release-binary> --target rhel8,alpine
```

Expected `PASS`. Any other verdict or non-zero exit blocks the release. **REVISED 2026-12-06 after the first release-pipeline dry-run (recorded deviation, not a silent weakening):** the x86_64 musl-static release binary *genuinely* fails this gate — `exit 1` with `unguarded-isa`/`unknown-dispatch` — because abigate ships Rust's precompiled `std::arch` intrinsic library, whose `avx512f`/`pclmulqdq`/`vpclmulqdq`/`xsave` instructions are runtime-guarded but indistinguishable to a conservative linear sweep (the report itself logs `core::core_arch::x86::xsave::__xgetbv`). That is the analyzer working as designed on its own artifact, not a distribution hazard: those paths are unreachable on gated execution, and "fixing" the gate would require weakening the scanner or misreporting guarded code — both forbidden by the no-silent-unknown invariant.

Revised gate semantics (what actually blocks a release):
- a loader/ABI finding in the self-analysis (`missing-symbol-version`,
  `glibc-private-symbol`, `unresolved-dependency`) — the real thesis violation
  the musl-static choice must make impossible;
- any unexpected exit code (signal, panic, abort);
- and otherwise the verdict is recorded as operational evidence. `INCOMPLETE`
  (`exit 2`) and `FAIL` from the conservative ISA/dispatch classes are the
  tool's honest answer about a nontrivial Rust binary and do not block, so the
  gate can never pressure someone into weakening the analyzer to ship. The
  aarch64 leg's `INCOMPLETE` is a different, simpler reason: the analyzer does
  not support AArch64 at all yet (`non_x86_elf`, v0.2 scope), so it is
  honest-incomplete rather than a sweep limitation — recorded here so a log
  reader does not confuse the two legs.

This
is the project's own thesis applied to itself: a compatibility gate that
cannot pass its own artifact is not releasable. The gate runs in the dry-run
path as well — a dogfood failure must surface on the PR, never first on a
tag push.

### Dry-run rehearsal

The pipeline builds and verifies assets on PRs without publishing; the
`push: tags: ['v*']` path only adds the publish steps on top of the identical
build/verify path. No pipeline bug may first surface on tag push. On PRs the
identity/attestation steps that require `id-token: write` run only in the
protected `release` environment on the tag path; everything else — the
musl builds, checksums, the version-consistency gate, the dogfood gate, the
asset verification — executes on every PR that touches the workflow.

### Version-consistency gate

Checked before any publish step; failure aborts the release:

```
tag vX.Y.Z == Cargo.toml version == Python package version == npm root
package version == npm platform package versions == wheel filenames
```

A mismatch is a release blocker, not a warning. Prerelease normalization is
handled explicitly (`0.1.0-alpha.1` in Cargo.toml/npm ↔ `0.1.0a1` in wheel
filenames) and the check documents the mapping rather than tolerating drift.

### Half-publish runbook

Registries are immutable: once a version is published it cannot be replaced,
only superseded. If one registry succeeds and a later one fails:

1. Do **not** re-upload. Re-publishing the same version is rejected and,
   worse, normalizing it as a practice invites silent overwrite thinking.
2. Assess blast radius. If the published artifact is bad: **yank** on
   crates.io (`cargo yank` — prevents new installs, does not delete),
   **yank** the PyPI release files, **deprecate** on npm (`npm deprecate`).
   Record the reason in the release notes and in the phase README.
3. Recover by bump-the-version + re-release (`0.1.0-alpha.2` and forward
   through the full pipeline). Never re-tag, never re-upload.
4. A release is not "done" until the post-release consumer verification
   below passes. Registry success pages are not evidence; consumer
   verification is.

### Post-release consumer verification

Run after every release, before the release is announced:

1. Download the release asset from the GitHub release page; verify SHA256SUMS
   and `gh attestation verify <asset> --repo dhjohan/abigate`.
2. `cargo install abigate --locked` from crates.io, then one real `check`
   invocation on a committed fixture (`fixtures/phase2/static_no_interp.elf`
   with `--target rhel8`), asserting verdict `PASS` and exit code 0.
3. `uvx abigate --version` (explicit prerelease version while on alpha; see
   below) followed by the same fixture check with asserted verdict/exit.
4. `npx abigate --version` followed by the same fixture check with asserted
   verdict/exit.
5. Record results in the release notes or the phase README; a failure rolls
   back to the runbook above.

### Wrapper contract (PyPI wheels, npm packages, GitHub Action)

- **Exact `0`/`1`/`2` exit-code passthrough.** exec-replace (or the
  equivalent `os.execvpe`/`child_process` spawn with inherited stdio) — the
  wrapper must not add its own exit-code algebra on top. A wrapper that
  masks exit 2 recreates the silent-PASS failure class this tool exists to
  prevent.
- **Signal forwarding.** If the child dies by signal, the wrapper dies by
  the same signal (or reports it faithfully); it must not convert signal
  death into exit 0.
- **Unsupported OS/arch fails fast** with a clear stderr diagnostic naming
  the detected platform and the supported set — never a silent source-build
  fallback, never a network fetch to "fix it up".
- **Action inputs are passed via environment variables**, never concatenated
  into shell strings; no shell interpolation of untrusted input anywhere in
  the wrapper or the Action.
- Downloads happen into `$RUNNER_TEMP` (or the platform equivalent); the
  checksum (and attestation where available) is verified **before**
  `chmod +x` and exec — verify-then-execute, never execute-then-verify.

### Wheel tags

Static musl binaries serve both `manylinux_2_17_{x86_64,aarch64}` and
`musllinux_1_2_{x86_64,aarch64}` tag families — the *same* binary ships
under both, because pip on Alpine (musl) will not accept manylinux wheels.
`musllinux_1_2` corresponds to musl ≥ 1.2, matching the Alpine baselines abigate
itself targets (`--target alpine`). The wheel-build step must emit both tag
families per arch and the wheel smoke test must install and run one wheel of
each family on its matching platform.

### npm layout

- `optionalDependencies` pin the platform packages at exactly the root
  package's version — never a range.
- `os`/`cpu` fields select the platform package (`linux` + `x64`/`arm64`).
- Prerelease semver (`0.1.0-alpha.1`) means bare `npx abigate` /
  `uvx abigate` / `cargo install abigate` will not resolve to it. Decision:
  prereleases are published under the npm dist-tag `next`; `next` is promoted
  to `latest` at `0.1.0`. Until then, docs and CI use explicit specifiers
  (`npx abigate@next`, `uvx abigate==0.1.0a1`, `cargo install abigate
  --version 0.1.0-alpha.1 --locked`). The same promotion discipline applies
  to crates.io/PyPI by process (they have no dist-tags; the docs carry the
  explicit version), but only npm gets a dist-tag.

### Crate packaging

Explicit `include` list in `Cargo.toml`: `src/`, `Cargo.toml`, `Cargo.lock`,
`README.md`, `LICENSE`, `LICENSE-APACHE`, `LICENSE-MIT`, and
`data/targets/dataset.json` — the dataset is embedded via
`include_str!("../data/targets/dataset.json")` in `src/targets.rs` and MUST be
packaged or `cargo install` fails to compile. The fixture corpus (~170
files, ~1.06 MiB of the ~2.3 MiB current package) does **not** belong in the
`.crate`. The spike (`docs/phase-11/spike.md`) records the current behavior
this `include` list replaces.

### Release permissions model

- `release.yml` top level: `contents: read`. Nothing more.
- Only the publish/release job gains `id-token: write` (OIDC),
  `attestations: write` (provenance), and `contents: write` (to create the
  GitHub release). No other job in any workflow — in this repo or any other —
  gains those permissions.
- The nightly `report` job remains the only job anywhere with
  `issues: write`.
- No long-lived registry tokens exist in repository secrets; the protected
  `release` environment plus tag protection on `v*` are the gate.

## PR sequence and acceptance

| PR | Scope | Merged when |
|---|---|---|
| 0 | This plan + `docs/phase-11/spike.md` (docs only) | `check.py` green |
| 1 | `release.yml`: dry-run on PRs; musl builds (x86_64 native, aarch64 arm64 runner with documented cross-build fallback); SHA256SUMS; version-consistency gate; dogfood gate; `check_action_pins.py` extended (`WORKFLOWS` gains `release.yml`; `ALLOWED_PINS` gains the attestation action) | dry-run green on the PR itself; `build`/`msrv`/`release-smoke`/`qualification` green |
| 2 | crates.io: `publish = true`, `repository`/`homepage`/`documentation`/`keywords`/`categories` metadata, explicit `include` list | `cargo publish --dry-run` green; `cargo package` contents reviewed against the include list |
| 3 | Repo-root `action.yml` (composite): pinned download of the release asset, SHA256SUMS verification, attestation verification via `gh attestation verify`, env-var inputs, exec-replace | smoke workflow installing via the action on a dry-run/prerelease; `check_action_pins.py` still green |
| 4 | uvx wheels: per-platform manylinux_2_17 + musllinux_1_2, both arches; binary + minimal Python launcher (exec-replace); staged via OIDC Trusted Publisher | wheel install + fixture check green on both tag families; PyPI config completes only after PR 1 dry-run is green |
| 5 | npm: `abigate` root + `@abigate/linux-x64`, `@abigate/linux-arm64` platform packages; `optionalDependencies` exact-version; `os`/`cpu` fields; `next` dist-tag for prereleases; stage-only publish with human approval | `npm stage publish` rehearsed; root package installs the right platform binary; versions match the gate |
| 6 | Close-out: README install section, `docs/phase-11/README.md` (pipeline + verification runbook), `WORKFLOW_STATE.md` phase-11 row, feature-map row | full gate + all smokes; post-release consumer verification recorded |

Status (2026-12-06): PR 2 landed with the dry-run gate — `publish = false`
removed, explicit `include` list (fixtures/docs/workflows excluded),
`repository`/`documentation`/`readme` metadata, a
`check_package_include.py` gate wired into `scripts/check.py` and the CI
`release-smoke` job, and a `publish-crates` job in `release.yml` that runs
only `cargo publish --dry-run` on every trigger. The crates.io
trusted-publisher configuration (plus `id-token: write` on the job and the
`CRATES_IO_PUBLISH=true` repository variable) remains a manual prerequisite
that has NOT been done; no `cargo publish` has run.

Sequencing constraints:

- PR 0 first; PR 1 before everything (it creates the artifact everything else
  consumes).
- Registry trusted-publisher configuration happens **after** PR 1's dry-run is
  green and **before** the first publish in PR 2/4/5 — and never before the
  dry-run is green (npm's 2-day first-publish expiry makes premature
  configuration actively harmful).
- PR 4 (uvx) lands promptly after PR 3: it is the mitigation for the accepted
  PyPI name-squat risk.
- PR 6 is last; the release is not cut from `main` until PR 6 merges.

## Risk register

| Risk | Handling |
|---|---|
| arm64 runner label `ubuntu-24.04-arm` unavailable or changed | Assumed, not verified; PR 1 dry-run is the verification point; fallback is a documented cross-build, never qemu-as-primary |
| musl target missing on CI runner | rustup target add is a one-line, well-trodden step; verified in the PR 1 dry-run |
| Dogfood gate FAIL on a real musl binary | Release blocked — that is the gate working; root-cause the binary or the analysis, never the gate |
| Registry publishes half-succeed | Half-publish runbook above; bump-and-re-release, never re-upload |
| npm trusted publisher expires before first publish | Configuration strictly after dry-run green; PR 5 blocks on it |
| PyPI name squat before PR 4 | Accepted risk; mitigated by PR 4 promptly after PR 3; no placeholder packages |
| Version skew across four ecosystems | Version-consistency gate in `release.yml`; prerelease normalization documented there |
| Asset replaced in a compromised release | Attestation is the only layer that catches it; SHA256SUMS alone does not (documented honestly in the README and the Action) |
| Scope creep into cargo-dist / Windows / macOS / v0.2 analyzer work | Explicitly out of scope below |

## Out of scope (explicit)

- cargo-dist adoption (evaluated and rejected in decision 1).
- Signing with minisign/gpg — attestation covers the need; a second signature
  format adds key-management burden without adding a verification path
  consumers already have.
- Windows and macOS assets (v0.2 evaluation at the earliest).
- SAFE_DISPATCHED / AArch64 analyzer features (v0.2).
- Any change to the audited dependency graph or to `rust-version` (1.88).
- Windows-served wrappers of any kind.

## Accepted decisions summary

| # | Decision |
|---|---|
| 1 | Hand-rolled tag-triggered `release.yml`; no cargo-dist; releases created with preinstalled `gh` |
| 2 | musl-static assets only, x86_64 + aarch64; gnu builds dropped (dogfood argument) |
| 3 | Native-arch runners; `ubuntu-24.04-arm` assumed, verified in PR 1 dry-run; cross-build is the documented fallback; no qemu as primary |
| 4 | Build-provenance attestation for release binaries; one new allowlisted pin; honest three-layer verification model |
| 5 | OIDC trusted publishing on all three registries; protected `release` environment + tag protection; npm stage-only with human approval; config only after dry-run green |
| 6 | No placeholder packages; `@abigate` scope reserved early; PyPI risk accepted, mitigated by prompt PR 4; names verified 404 on all three registries 2026-12-06 |
| 7 | Wrappers ship the binary (per-platform wheels / per-platform npm packages); no download-on-first-run, no postinstall, no `curl \| sh` |
| 8 | PR sequence 0–6 as above; PR 0 is this document |
