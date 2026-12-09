# Phase 11 — distribution

Status: **closed** for manual distribution engineering. `v0.1.0-alpha.6` is published and consumer-verified on GitHub, crates.io, PyPI, and npm. The accepted decision record lives in `docs/phase-11/plan.md`; this file remains the operator-facing runbook.

## What ships

Every `v*` tag produces:

- musl-static Linux binaries for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`
- `SHA256SUMS` over both binaries
- Sigstore build-provenance attestations
- a GitHub release
- PyPI wheels that embed the release binary and the tagged README as the PyPI long description
- npm packages staged/rehearsed from those binaries; publication is manual today

musl-static is the only binary shape shipped: a glibc dynamic build would itself trip the GLIBC-version failure class this tool exists to detect.

## Pipeline triggers

`release.yml` runs on:

| Trigger | Behavior |
|---|---|
| `v*` tag push | full release; publish jobs run in the protected `release` environment |
| PR touching release inputs | full dry-run rehearsal, no publish |
| manual dispatch | dry-run rehearsal |

Release inputs include `release.yml`, `README.md`, the npm/Python manifests, the abigate lockfiles, and `scripts/check_release_version.py`. The rehearsal proves both architectures, both wheel tag families, crate packaging, npm packaging, checksums, attestations, and the wheel METADATA README equality guard.

The release-version gate uses `Cargo.toml` as the source of truth and fails unless the three abigate lockfiles, Python launcher, npm root/platform manifests, README install commands, README Action tag, and required Action `version` input all agree. A tag whose commit does not match the manifest version is also rejected.

## Dogfood gate

Each build leg smokes the release binary on a committed fixture and then runs the binary against itself on `rhel8,alpine`. The release is blocked only on loader/ABI findings (`missing-symbol-version`, `glibc-private-symbol`, `unresolved-dependency`), unexpected signals/panics/aborts, or unexpected exit codes. Conservative CPU findings (`unguarded-isa`, `unknown-dispatch`) and `INCOMPLETE` are printed as operational evidence, not hidden: forcing them to pass would weaken the scanner on its own artifact. Full reasoning is in `docs/phase-11/plan.md`.

## Release runbook

1. **Bump one release everywhere.** Move the version in `Cargo.toml`, the three lockfiles, `python/abigate/__init__.py`, all three npm manifests, and the README install/Action references in one PR. `scripts/check_release_version.py` enforces this locally and in CI.
2. **Open the PR and wait for the rehearsal.** All required checks and the release dry-run must be green.
3. **Merge, then tag from the exact merge commit.** Verify `git rev-parse HEAD` and the manifest version before pushing. The tag-protection ruleset blocks deleting `v*` tags; do not plan around deletion.
4. **Approve the protected `release` environment** when the tag run waits. This publishes the GitHub release assets/attestations and, with `PYPI_PUBLISH=true`, the PyPI wheels.
5. **Publish the remaining manual channels at the same version:**
   - crates.io: from a clean checkout of the tag, `cargo publish --locked`.
   - npm: use the `abigate-npm-packages` workflow artifact (never a hand-written archive), check it with `python scripts/check_npm_tarballs.py <dir>`, then `npm publish --access public` the platform packages first and the root package last. The root name is already published, so no name hold applies. The artifact has a one-day retention, so download it the same day the tag run finishes.
6. **Verify as a consumer, not as the publisher.** Dispatch `verify-release.yml` with the tag, the actually published `crates_version`, and `verify_pypi`/`verify_npm` enabled only for channels that are live. It downloads assets, checks SHA256SUMS, verifies attestations, runs PASS/FAIL/INCOMPLETE fixtures, and exercises `cargo install`, `uvx`, and `npx`.

Until step 6 is green, the release is not done, even if the pipeline is green.

## Registry state

`v0.1.0` is the aligned distribution, published and consumer-verified on all four channels:

| Channel | Published state |
|---|---|
| GitHub | `v0.1.0` with both binaries, `SHA256SUMS`, and build-provenance attestations |
| PyPI | `0.1.0`, four wheels, README embedded as the long description |
| crates.io | `0.1.0`, newest and max-stable, not yanked |
| npm | `abigate@0.1.0` with its README rendered, `@abigate/linux-x64@0.1.0` and `@abigate/linux-aarch64@0.1.0`, root `optionalDependencies` pinned at `0.1.0` |

The npm root page renders the repository README, which closes the alpha.6 defect. `scripts/check_npm_tarballs.py` gates every future pack: the root package must carry `README.md` byte-identical to the repository `README.md` after newline normalization, each platform package must carry an executable `bin/abigate`, and every manifest must agree on the version.

Final four-channel consumer verification run:

```text
48197968368 - success
```

It downloaded both release assets, verified `SHA256SUMS`, verified the build-provenance attestation chain, ran the PASS/FAIL/INCOMPLETE fixture classes on both architectures, and installed from every registry: `cargo install abigate --version 0.1.0 --locked`, `uvx abigate@0.1.0 --version`, and `npx --yes abigate@0.1.0 --version`, each followed by a fixture check that returned `PASS`.

The previous prerelease distribution is kept as a record:

`v0.1.0-alpha.6` was the aligned distribution:

| Channel | Current published state |
|---|---|
| GitHub | `v0.1.0-alpha.6` with both binaries, `SHA256SUMS`, attestations |
| PyPI | `0.1.0a6`, four wheels, README embedded as the long description |
| crates.io | `0.1.0-alpha.6` published and consumer-verified |
| npm | `abigate`, `@abigate/linux-x64`, and `@abigate/linux-aarch64` all published at `0.1.0-alpha.6` |

Final four-channel consumer verification run:

```text
48014698860 — success
```

The earlier npm-channel failure was a verifier defect, not a package defect: `verify-release.yml` replaced the runner's npm immediately before installing abigate and failed before emitting npm output. The workflow now exercises the documented `npx` path instead. The superseded failed run is `48010923613`; the successful run above replaced it.

The npm root package README defect is closed by `v0.1.0`: `abigate@0.1.0-alpha.6` shipped without its own `README.md` because it was published from a manually repacked tarball, so npm rendered the registry page without the repository description. The alpha.6 page could not be repaired in place because the registry is immutable; `v0.1.0` renders the repository README and the new gate keeps the defect from recurring. `scripts/check_npm_tarballs.py` now gates the packed tarballs - the root package's README must be present and byte-identical to the repository `README.md`, and every platform package's `bin/abigate` must carry an executable bit - so the alpha.6 failure cannot repeat. The crates.io and PyPI alpha.6 descriptions also predate the README usage-guide rewrite, because those artifacts are immutable.

## Failure handling

- **Before any registry accepts the version:** the run is simply red; fix and cut a corrected tag. Do not delete a pushed protected tag.
- **Half-published release:** registries are immutable. Never re-upload the same version. Use `cargo yank`, PyPI yank, or `npm deprecate` where appropriate, bump the version, and re-release.
- **Post-publish consumer verification failure:** yank/deprecate immediately, add a regression fixture and root-cause fix, then re-release.

## Verification layers

- `SHA256SUMS` proves integrity in transit only; it ships in the same release as the assets.
- The Sigstore attestation ties each asset to this repository's workflow run — repository, workflow, commit, runner. It is the provenance layer.
- Registry installs are pinned by each registry's own integrity mechanism to what the registry first accepted.
- Every layer is additive; none is claimed to prove more than it does.

## GitHub Action

```yaml
- uses: dhjohan/abigate@v0.1.0-alpha.6
  with:
    version: 0.1.0-alpha.6   # required; there is no `latest` default
    targets: rhel8           # optional, comma-separated
    artifact: dist/myapp     # one path per line
  env:
    GITHUB_TOKEN: ${{ github.token }}   # enables attestation verification
```

The action maps `runner.os`/`runner.arch` to the release asset, downloads the versioned asset and `SHA256SUMS` into `$RUNNER_TEMP`, verifies SHA256 **before** the binary is made executable or run, verifies the attestation when a token is present, then runs the binary and propagates its 0/1/2 exit code untouched. Unsupported OS/arch fails fast before download. The `action-check` CI job rehearses the exact entrypoint over loopback HTTP, including checksum-tamper rejection.