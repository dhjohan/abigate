# Phase 11 — distribution

Status: **infrastructure building (plan accepted 2026-12-06)**. The accepted
decision record lives in `docs/phase-11/plan.md`; this file is the
operator-facing runbook for what ships in this phase and how a release is cut.

## What is being built

| PR | Deliverable |
|---|---|
| 1 | Tag-triggered release pipeline (this file's runbook) with dry-run rehearsal on PRs |
| 2 | crates.io publish — `cargo install abigate --locked` |
| 3 | Repo-root composite GitHub Action — pinning and verification rules for consumers |
| 4 | `uvx abigate` — per-platform PyPI wheels carrying the binary |
| 5 | `npx abigate` — per-platform npm packages via `optionalDependencies` |
| 6 | Close-out — README install section, this file's final state, `WORKFLOW_STATE.md` row |

Nothing in this phase changes the analysis engine, the audited dependency
graph, or the MSRV.

## What the release pipeline produces

Two musl-static Linux binaries per release —
`abigate-<version>-x86_64` (`x86_64-unknown-linux-musl`) and
`abigate-<version>-aarch64` (`aarch64-unknown-linux-musl`) — plus a
`SHA256SUMS` file over both. musl-static is the only binary shape shipped: a
glibc dynamic build would itself trip the GLIBC-version failure class this
tool exists to detect (see `docs/phase-11/plan.md`).

## How the pipeline is exercised

`release.yml` runs on three triggers, and only one of them publishes:

| Trigger | What runs |
|---|---|
| `v*` tag push | everything: build both architectures, package assets, attest, create/update the GitHub release |
| PR touching `.github/workflows/release.yml` | `version-check`, `build` (both musl builds, fixture smoke, dogfood gate) — the full rehearsal, publishing nothing |
| manual dispatch | same rehearsal by default; `dry_run: false` on a `v*` tag ref is the explicit opt-in to publish from a dispatch |

The PR rehearsal is the pipeline's only pre-tag proof. It is also what
validates the two things no local machine here can: the arm64 runner label
and the musl link for both architectures. If the arm64 leg cannot run, the
build job fails — a missing aarch64 asset can never ship silently.

## Release runbook

1. **Bump the version** in `Cargo.toml` (and keep the wrappers in step once
   PRs 4-5 exist). The tag must equal the manifest version exactly;
   `version-check` enforces it on every trigger.
2. **Open a PR** touching the pipeline (or the version) so the dry-run
   rehearses the new version's builds. All checks must be green.
3. **Configure registries** *after* that PR is green — crates.io, PyPI, and
   npm trusted-publisher setups happen strictly after the dry-run is green,
   because npm's trusted-publisher configuration expires if its first publish
   does not complete within two days. These are manual, OIDC-based,
   no-long-lived-token steps; they land with PRs 2-5.
4. **Tag and push** `v<version>`; push it from a machine where the tag
   protection rule allows. The `publish` job (protected `release`
   environment) attests the assets, then creates or updates the GitHub
   release with the binaries and `SHA256SUMS`.
5. **Verify the release as a consumer, not as the publisher**: download an
   asset, verify its checksum against `SHA256SUMS`, and (once PR 2-5 exist)
   `cargo install abigate --locked`, `uvx abigate@<version> check …`, and
   `npx abigate@<version> check …` — each running a real `check` on a
   committed fixture with the expected verdict. Until those pass, the release
   is not "done" even if the pipeline is green.

## Failure handling

- **A pipeline failure before publish** is a failed run: fix, bump nothing,
  re-run the dry-run, delete the tag if it was already pushed. Tags are
  cheap; published artifacts are not.
- **A half-published release** (one registry succeeded, another failed):
  registries are **immutable**. Do not re-upload. Yank/deprecate the bad
  artifact where the registry allows it (`cargo yank`, `npm deprecate`,
  yank the PyPI release files), bump the version, and re-run the pipeline for
  the new tag. Never re-tag the same version.
- **A post-publish verification failure** (consumer verification in step 5
  fails): yank/deprecate immediately, then treat it as a regression with the
  same protocol as any other defect — regression fixture, test, root-cause
  fix.

## What verification each layer proves

- `SHA256SUMS` proves integrity **in transit**. The file ships in the same
  release as the assets, so it is not an independent witness and says nothing
  about who built the binary.
- The attestation produced by `publish` ties each asset to this repository's
  workflow run (repository, workflow, commit, runner). It is the only layer
  that speaks to provenance for a raw release download.
- Registry installs (PR 2-5) are authenticated by each registry's own
  integrity mechanism — pins the artifact to what the registry first
  received, not to this repository's CI. npm additionally generates
  provenance attestations automatically when publishing via trusted
  publishing.
- Every layer is additive; none replaces another, and none of them is
  claimed to be more than it is.