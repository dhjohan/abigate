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
`abigate-<version>-x86_64-unknown-linux-musl` and
`abigate-<version>-aarch64-unknown-linux-musl` — plus a
`SHA256SUMS` file over both. musl-static is the only binary shape shipped: a
glibc dynamic build would itself trip the GLIBC-version failure class this
tool exists to detect (see `docs/phase-11/plan.md`).

## How the pipeline is exercised

`release.yml` runs on three triggers, and only one of them publishes:

| Trigger | What runs |
|---|---|
| `v*` tag push | everything: build both architectures, package assets, attest, create/update the GitHub release |
| PR touching `.github/workflows/release.yml` or `scripts/check_action_pins.py` | `version-gate`, `build`, `package-assets` — the full rehearsal, publishing nothing |
| manual dispatch | same rehearsal |

The PR rehearsal is the pipeline's only pre-tag proof. It is also what
validates the two things no local machine here can: the arm64 runner label
and the musl link for both architectures. If the arm64 leg cannot run, the
build job fails — a missing aarch64 asset can never ship silently.

## What the dogfood gate actually asserts (revised 2026-12-06)

Each build leg smokes the release binary on a committed fixture (asserted
`verdict PASS`, exit 0) and then runs the binary against itself on
`rhel8,alpine`. Measured in the first dry-run, the x86_64 binary reports
`exit 1` on itself — `unguarded-isa`/`unknown-dispatch` — because abigate
ships Rust's precompiled `std::arch` intrinsic library: its `avx512`/`clmul`
instructions are runtime-guarded but indistinguishable to a conservative
linear sweep. That is the analyzer working as designed on its own artifact,
not a distribution hazard, and forcing a `PASS` would mean weakening the
scanner. The gate therefore **blocks the release only on loader/ABI findings**
(`missing-symbol-version`, `glibc-private-symbol`,
`unresolved-dependency` — the thesis violation the musl-static choice makes
impossible), on any unexpected exit code (signal/panic/abort), and records
everything else as operational evidence. `INCOMPLETE` (`exit 2`) and
conservative-class `FAIL` (`exit 1`) are printed in the build log per run. On
aarch64 the `INCOMPLETE` is the analyzer's not-yet-supported-architecture
answer (`non_x86_elf`, v0.2 scope), not the sweep's conservatism — the two
legs' reasons are different and the log names them.
Full reasoning and the revision record: `docs/phase-11/plan.md`.

## Release runbook

1. **Bump the version** in `Cargo.toml` (and keep the wrappers in step once
   PRs 4-5 exist). The tag must equal the manifest version exactly;
   `version-gate` enforces it on every tag trigger.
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

## crates.io

After the publish job exists (PR 2), `cargo install abigate --locked` works
for consumers once a release is published — no GitHub token, no manual
download. Until the first publish happens, the crate name is unreserved on
crates.io.

The real publish is gated by two manual prerequisites, neither of which has
been done yet: crates.io trusted publishing (OIDC) for this repository and
this workflow filename must be configured on crates.io by a crates.io
owner of the `abigate` crate, and the `CRATES_IO_PUBLISH` repository
variable must be set to `true`. (The `id-token: write` permission the OIDC
exchange needs is already granted to the job; on its own it authenticates
nothing — cargo finds no credentials without the registry-side
configuration.) Do both only when publishing is imminent — a trusted
publisher that never gets used can expire (npm's analogous config lapses
after 2 days; treat crates.io the same way), and configuring it early buys
nothing. Until both steps are done, nothing publishes:
`publish-crates-dryrun` runs `cargo publish --dry-run` on every trigger
(including PRs, with no environment gate so rehearsals never wait for
approval), and the real `publish-crates` job — tag-only, inside the
protected `release` environment — has no credentials to authenticate with.

Rollback is `cargo yank --version <version>`: it prevents new installs of
the bad version while leaving existing lockfiles working. Registries are
immutable — never re-upload a fixed artifact under the same version; bump
and re-release per the half-publish runbook above.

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

## GitHub Action

```yaml
- uses: dhjohan/abigate@v1   # v1 is a moving tag; pin the full commit SHA instead
  with:
    version: 0.1.0-alpha.1   # required; there is no `latest` default
    targets: rhel8           # optional, comma-separated
    artifact: dist/myapp     # one path per line
  env:
    GITHUB_TOKEN: ${{ github.token }}   # optional but recommended
```

In order, the action: maps `runner.os`/`runner.arch` to the release asset
(`x86_64`/`aarch64` musl builds; anything else fails fast before any
download); downloads the versioned asset and `SHA256SUMS` into `$RUNNER_TEMP`
(never the workspace); verifies the SHA256 **before** the binary is made
executable or run; then runs it and passes its exit code through untouched
(`0` PASS, `1` FAIL, `2` INCOMPLETE/error in strict mode — a hard failure;
pass `extra-args: --allow-incomplete` to opt out). It ships no credentials.

What each verification layer proves — and does not prove:

- **SHA256SUMS** (always verified): the asset arrived intact. Integrity in
  transit only — it ships in the same release, so a compromised release could
  ship both. It is not provenance.
- **Attestation** (`gh attestation verify`, with a token in the environment):
  ties the asset to this repository's workflow run (repository, workflow,
  commit, runner) — the only layer that speaks to provenance, which is why
  `GITHUB_TOKEN` is recommended above. Without a token the action says so and
  continues on the checksum layer alone.

No release exists yet, so the action has not downloaded a real release
asset; the `action-check` CI job rehearses the full path (download, checksum
gate, execution, tamper rejection) against a locally built binary over
loopback HTTP. First real consumer verification happens after the first `v*`
release.
