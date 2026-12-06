# CI and Verification Infrastructure

This document describes what the GitHub Actions workflows and
`scripts/check.py` enforce, and why. `docs/git-workflow.md` covers the
branch/PR process itself.

## Workflows

| Workflow | Trigger | Jobs |
|---|---|---|
| `.github/workflows/ci.yml` | push/PR to `main` | `build`, `msrv`, `release-smoke` |
| `.github/workflows/nightly.yml` | schedule (`0 3 * * *`) + manual dispatch | `verify`, `fuzz`, `report` |
| `.github/workflows/release.yml` | `v*` tags, PRs touching `release.yml`, manual dispatch | `version-check`, `build` (+ `package-assets`, `publish` on tags only) |

The `build` job id is part of the branch-protection required-check
configuration; do not rename it without updating protection rules.

### build (stable toolchain)

Runs `python3 scripts/check.py` — the unified gate: rustfmt, `cargo check`,
clippy with `-D warnings`, the full workspace test suite, cargo-machete for
both workspaces, the dependency-spike verification, the Linux-target
dependency purity audit, the policy TOML parity gate, the dataset/fixture
reproducibility gate, the dataset provenance gate, and the GitHub Action
pin gate.
Then `cargo deny check advisories bans licenses sources` runs the RustSec
advisory database plus the bans, licenses, and sources checks.

### msrv (pinned 1.88.0)

`cargo check --workspace --all-targets --all-features --locked` and
`cargo test --workspace --all-targets --locked` with the pinned MSRV
toolchain. The stable lint/format job (`build`) stays separate so MSRV
compliance and lint enforcement cannot mask each other.

The job pins **1.88.0** because that is the MSRV of the locked dependency
graph: `ruzstd 0.9.1` declares `rust-version = "1.87"`, and `gimli 0.34.0`
and the `proptest 1.12.0` dev-dependency declare `1.88`. `Cargo.toml` declares
`rust-version = "1.88"`, matching the locked graph.
Bump the pinned toolchain here and `rust-version` together when the locked
dependency graph changes.

### release-smoke

`cargo build --release --locked` followed by `./target/release/abigate
--version`. This proves the release profile compiles from the locked graph
and the binary links and starts. It does not publish or upload anything.

### nightly

`verify` reruns the unified gate and the cargo-deny checks on a schedule
and uploads `unified-check.log` / `cargo-deny.log` as an artifact on
failure. `fuzz` runs five bounded libFuzzer campaigns (120 s per target,
`-max_len=4096`, `elf_parse`, `analyze_classified`, `archive_extract`,
`ehframe_fde`, `package_meta`) from the `fuzz/` crate with a nightly
toolchain and `cargo-fuzz` pinned with `--locked --version 0.13.2`; on
failure it uploads `fuzz/artifacts/` as `fuzz-crash-artifacts` (14-day
retention). cargo-fuzz writes crash artifacts under `fuzz/artifacts/<target>/`
by default, so the workflow passes no `-artifact_prefix` override. `report`
(needs `verify` and `fuzz`, runs only on failure) opens or comments on the
`nightly-regression` issue; it is the only job anywhere with
`issues: write`. The fuzz job hunts panics, timeouts, and OOM only — it does
not check verdict correctness, which stays with the malformed-input gate,
the golden file, and the property tests; see `docs/phase-10/fuzz-log.md`.

### release (Phase 11 distribution pipeline)

`release.yml` is the tag-triggered distribution pipeline
(`docs/phase-11/README.md` is the operator-facing runbook). The shape is
deliberately asymmetric: **every trigger rehearses the whole build-and-verify
chain, and only a `v*` tag push publishes.**

- `version-check` — the triggering tag must equal `Cargo.toml`'s `version`
  exactly; a mismatch fails before anything builds.
- `build` — a two-entry matrix (`fail-fast: false`) over musl-static targets:
  `x86_64-unknown-linux-musl` on `ubuntu-latest` and
  `aarch64-unknown-linux-musl` on the arm64 hosted runner. If the arm64 leg
  cannot run, the job fails loudly; there is no skip path, because a silently
  missing aarch64 asset would make `npx abigate` work on one architecture and
  not the other. Each leg runs the release binary: a `--version` smoke, one
  `check` on a committed fixture (asserted PASS), and the **dogfood gate** —
  the binary checked against itself on `rhel8,alpine`. A musl-static binary
  passing its own gate is the project's thesis applied to itself; a glibc
  build would fail here, which is why gnu assets were dropped.
- `package-assets` — tag pushes only. Fetches both binaries with the
  preinstalled `gh` CLI (`gh run download`; no third-party download action),
  writes `SHA256SUMS` over the two `abigate-<version>-<target-triple>`
  assets, and re-verifies the checksums after download. It re-uploads the
  verified set as a `release-assets` artifact for the publish job.
- `publish` — tag pushes only. Runs in the protected `release` environment
  and is the only job anywhere with `contents: write`, `id-token: write`, or
  `attestations: write`. It re-verifies `SHA256SUMS` once more, attests the
  assets with `actions/attest-build-provenance` (SHA256SUMS proves
  integrity-in-transit only; attestation is the layer that ties an asset to
  this repository's workflow run), and creates or updates the GitHub release
  with the `gh` CLI — no third-party release action.

`release.yml` is added to `scripts/check_action_pins.py`'s workflow set: the
pin philosophy covers the release workflow most of all, since it is the one
workflow that can publish. The one new allowlisted pin is
`actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2`
(resolved from the `v4.2.2` tag; `v4` currently points there); registry
credential handling (OIDC trusted publishing) arrives with PR 2-5 and is a
no-long-lived-tokens model by design.

PRs that touch `release.yml` (and manual dispatches, which default to
dry-run) execute `version-check` and `build` in full — both musl builds,
both `--version` and fixture smokes, and the dogfood gate — and publish
nothing. `package-assets` and `publish` never run on PRs. That dry-run is
the pipeline's rehearsal, and it is what proves the arm64 label assumption
and the musl link before any tag exists. `workflow_dispatch` accepts a
`dry_run` boolean (default true); setting it to false on a tag ref is the
explicit, opt-in way to publish from a dispatch.
When a newer nightly breaks the pinned `cargo-fuzz` install graph, the
remediation is to move the version pin forward with `--locked` kept on,
never to drop the lock; the first such failure (2026-12-06, cargo-fuzz
0.13.1 vs. nightly 1.102.0) is recorded in the campaign log.

## Permissions and timeouts

Every job declares `timeout-minutes` (ci build 45, ci msrv 30, ci
release-smoke 20, nightly verify 60, nightly fuzz 25, nightly report 10,
release version-check 5, release build 45, release package-assets 20,
release publish 20). A hung verification — including a pathological artifact
that stalls analysis (see the known gap below) — is therefore bounded by the
workflow runner, not by an internal tool deadline.

Permissions are least-privilege: all three workflows set `contents: read` at
the top level. The nightly `report` job alone adds `issues: write`. The
release `publish` job alone adds `contents: write`, `id-token: write`, and
`attestations: write`. The release `package-assets` and `publish` jobs also
hold a read-only `actions: read`: the `gh` CLI downloads same-run artifacts
through the Actions API, and the pin gate deliberately does not allowlist a
third-party download action. No other job gains any scope, and the only
artifacts published outside job logs are the nightly log artifact and — on
tags — the release assets published by the `publish` job.

Third-party actions are referenced by **commit SHA with a version comment**
(`actions/checkout@11d5960… # v4.4.0`,
`dtolnay/rust-toolchain@3900882… # stable`, and so on). A tag or branch
reference is mutable — the action code that ran yesterday is not the code that
runs today — and that is not acceptable for a release gate.
`scripts/check_action_pins.py` (part of `python scripts/check.py`) parses the
three workflows, requires every third-party `uses:` reference to be an
`owner/repo@<40-hex-sha>` with a version comment, and requires the SHA to be on
the allowlist committed in that script, so every pin is a reviewed, visible
decision.

**Rotation procedure.** Resolve the new commit for the wanted tag or branch
(`git ls-remote https://github.com/actions/checkout refs/tags/v4`), update the
workflow reference and the allowlist together in one commit, and record why in
the commit message. A hand-maintained SHA that never rotates is still a risk,
so the rotation is a deliberate step, not an accident.

## Dependency purity audit

`scripts/check.py::dependency_audit` runs
`cargo tree --locked --all-features --target x86_64-unknown-linux-gnu
-e normal,build --prefix none` and matches exact package names against the
reviewed forbidden list: `cc`, `cmake`, `pkg-config`, `bindgen`,
`nasm-rs`, `vcpkg` (native build orchestrators that compile or bind C
code) and `capstone`, `zstd-sys`, `libc` (the banned native bindings, per
`docs/phase-0/dependency-decisions.md`). Names are parsed from
`name vX.Y.Z` tokens at line starts only — never from raw output text —
so path strings cannot trigger false positives. The parsed names are also
cross-checked against `Cargo.lock`, so the audit always runs over
reviewed, locked metadata. Extend the forbidden list only together with
`docs/phase-0/dependency-decisions.md`.

## Reproducibility gate

`scripts/check.py::reproducibility_gate` regenerates:

- `data/targets/dataset.json` via `data/targets/build_dataset.py`;
- Phase 2, 6, 7, and 8 fixtures via the committed `make_*.py` generators
  (Phase 6 regeneration invokes the locked pure-Rust zstd packer in
  `fixtures/phase6/zstdpack/`; this builds the packer but runs no Rust
  tests);
- the Phase 0 spike fixture via
  `spikes/dependency-spike/fixtures/make_minimal_elf.py`.

It then fails on any unstaged byte drift (`git diff --exit-code`) or any
untracked file under those generated paths. Only the generated paths are
compared, so unrelated work in the tree does not fail the gate. Staged
generator-and-output changes are the deliberate in-progress case and are
accepted; a legitimate generator change must be committed together with
the regenerated output it produces.

Determinism contract for the generators:

- the dataset is written as explicit UTF-8 bytes with LF newlines, never
  platform text-mode newlines;
- zip members pin `create_system = 0` (matching the committed fixtures)
  with the 1980 timestamp;
- tar members pin mtime 0, uid/gid 0, empty uname/gname;
- gzip members use `mtime = 0`.

The deflate payload itself is produced by the host zlib: it is stable for
a given zlib build, and a zlib upgrade that changes compressed bytes must
be committed together with the regenerated fixtures. Gzip byte-output
identity across arbitrary zlib versions is not guaranteed; when it
breaks, the gate surfaces it as a diff that must be resolved by
committing the new bytes, never by suppressing the check.

## Analysis resource model

abigate bounds analysis deterministically with byte/entry/instruction/function/call-edge/overlay-operation caps, so repeated runs produce the same result for the same input. The image resolver, instruction sweep, archive readers, and evaluator report controlled `RESOURCE_LIMIT`/`ANALYSIS_LIMIT` outcomes when those caps are reached.

A tool-internal wall-clock deadline (`src/deadline.rs`, `--deadline-seconds`, default 60 s, accepted range 0-3600) is the outer net for pathological inputs that stay within the deterministic caps. The caps stay authoritative for output content: the deadline only decides whether the run completes. Its checks run at the same checkpoints the caps already use — per ELF object, per recovered function in the instruction sweep, per archive member, and per image layer — so no new control flow is introduced. When the deadline fires, the artifact gains one `resource_limits` reason, the evaluator already converts that reason into a non-waivable, non-acknowledgeable `RESOURCE_LIMIT` finding, the verdict is `INCOMPLETE`, and the exit code is 2. The finding's evidence names the budget value and the checkpoint; no elapsed durations or timestamps enter the report, so determinism is unchanged for every in-budget run. A zero budget is a degenerate deterministic stop used by the tests. CI `timeout-minutes` remains the backstop for a hang outside the analysis loops.
