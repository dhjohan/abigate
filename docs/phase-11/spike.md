# Phase 11 spike — distribution feasibility (2026-12-06)

Pre-implementation checks for `docs/phase-11/plan.md`. Host: Windows 11,
stable Rust `1.100.1` (cargo 1.100.1). No Rust targets were installed, no
`Cargo.toml` was modified, and nothing outside this worktree was changed.
All commands were run in the worktree rooted at
`C:\Users\PC\.local\share\opencode\worktree\fbaae0\phase-11-plan`
(`git status` before and after: no modifications).

One process note, recorded for honesty: during this spike the same commands
were initially executed with the host default working directory (the main
checkout) instead of this worktree. Those runs wrote only to the main
checkout's git-ignored `target/package/`; that directory was checked to
contain no prior artifacts, the two artifacts produced (`abigate-0.1.0-alpha.1.crate`,
`tmp-crate/`) were deleted, and `git status` in the main checkout confirms it
is clean. Every result reported below was re-measured inside the worktree.

## 1. `cargo package --list --allow-dirty`

**Exit code 0.** Works despite `publish = false` in `Cargo.toml` — packaging
is allowed; only `cargo publish` is gated by that flag. The warning
`manifest has no documentation, homepage or repository` is emitted; PR 2
should add `repository` (and `documentation`, defaulting to docs.rs) as part
of the publish metadata.

Packaged-content summary (paths from the `--list` output, measured in the
worktree):

| Group | Files |
|---|---|
| `fixtures/` | 170 |
| `docs/` | 23 |
| `scripts/` | 9 |
| `src/` | 22 |
| `tests/` | 11 |
| `data/` | 2 (`data/targets/dataset.json`, `data/targets/build_dataset.py`) |
| top level + other (`.github/`, `deny.toml`, `WORKFLOW_STATE.md`, …) | remainder |

Total listed payload ≈ 2,447,247 bytes (~2.33 MiB); `fixtures/` accounts for
≈ 1,106,604 bytes (~1.05 MiB). `cargo package` itself reported
`Packaged 254 files, 2.4MiB` (see §2).

Two files are load-critical and both ship in the default set:

- `data/targets/dataset.json` (148,054 bytes) — embedded via
  `include_str!("../data/targets/dataset.json")` in `src/targets.rs`; without
  it, a `cargo install` build fails. It is included by the default rules, but
  PR 2's explicit `include` list must keep it.
- `Cargo.lock` — included; required for `cargo install --locked`.

**Conclusion:** the default package carries the entire fixture corpus, the
CI workflows, and the docs. With an explicit `include` list (plan, PR 2) the
`.crate` drops to roughly `src/` + `Cargo.{toml,lock}` + `README.md` +
`LICENSE*` + `data/targets/dataset.json`, on the order of ~400 KiB
uncompressed (src + dataset ≈ 300 KiB; the exact number is measured in PR 2,
not here).

## 2. `cargo package --allow-dirty --no-verify`

**Exit code 0.** Output: `Packaged 254 files, 2.4MiB (332.0KiB compressed)`.
Produced `target/package/abigate-0.1.0-alpha.1.crate`, **340,037 bytes**
(≈ 332 KiB) on disk. `target/` is git-ignored; nothing to clean up.

`--no-verify` was used deliberately: it packages without the rebuild
verification. The full `cargo publish --dry-run` (which compiles the packaged
crate) is PR 2's gate, not this spike's.

## 3. What was NOT verified locally, and why

- **musl cross builds** — no Rust target installation was permitted on this
  host. Deferred to the PR 1 dry-run on CI, which builds
  `x86_64-unknown-linux-musl` natively and `aarch64-unknown-linux-musl`.
- **arm64 runner availability** — the label `ubuntu-24.04-arm` is an
  assumption recorded in the plan; the PR 1 dry-run is where it is verified.
  Fallback if unavailable: documented cross-build; never qemu-as-primary
  verification.
- **OIDC registry setup** — trusted-publisher configuration for crates.io,
  PyPI, and npm is manual and happens only after the PR 1 dry-run is green
  (npm's trusted-publisher config expires if its first publish does not
  complete within 2 days). Nothing was configured.
- **Release workflow** — `.github/workflows/release.yml` does not exist yet;
  it is PR 1. No release has been cut, no asset exists, no attestation has
  been produced.
- **Registry name availability** — recorded as verified 2026-12-06 per the
  accepted decisions (PyPI simple-index 404, npm registry 404, crates.io API
  404 for `abigate`); not re-verified during this spike.
- **Packaged-build smoke test** — `--no-verify` was used; whether the
  packaged `.crate` compiles standalone was not exercised here.
- **`.crate` contents inspection** — the archive listing was taken from
  `--list` (git-tracked set), not from unpacking the `.crate`; PR 2 must diff
  `cargo package --list` against the intended `include` list explicitly.

## 4. Feasibility verdict

**Confirmed (by measurement, this host):**

- `cargo package` works with `publish = false`; exit 0 for both commands.
- `data/targets/dataset.json` is in the default package — the
  `include_str!` requirement is satisfiable and already satisfied today.
- The fixture corpus bloat is real and quantified (~170 files, ~1.06 MiB of
  ~2.33 MiB); an explicit `include` list closes it, and `Cargo.toml`'s
  `publish = false` flips to `true` without other changes for PR 2.
- The packaged size is small enough (~332 KiB compressed) that crates.io
  limits are a non-issue.

**Confirmed (by decision record, not measured here):** OIDC trusted
publishing exists on all three registries; npm stage-only publishing exists;
GitHub-hosted runners ship `gh` preinstalled; the three target names are
unregistered as of 2026-12-06.

**Assumptions with named fallbacks:**

| Assumption | Fallback |
|---|---|
| `ubuntu-24.04-arm` label exists and is available to this repo | Cross-build aarch64-musl on x86_64 in CI; smoke test on x86_64 only; revisit if cross-linking breaks |
| musl static link succeeds for the locked dependency graph (all pure-Rust; expected trivial) | PR 1 surfaces it on the dry-run; if a native dep ever crept in, the purity audit in `check.py` would already have failed |
| npm trusted-publisher first-publish-within-2-days window is met | Registry configuration is gated on dry-run green; PR 5 is blocked until PR 1–4 land and the config can be completed immediately before first publish |
| `gh attestation verify` works for consumers with only a GitHub token | Documented verification layering in the release docs; attestation is additive over SHA256SUMS, never a replacement for it |

**Single riskiest unknown for PR 1:** whether the `ubuntu-24.04-arm`
label on GitHub-hosted runners is real, correctly named, and available to
this repository — every other piece of PR 1 (musl x86_64 build, checksums,
dogfood gate, version-consistency gate, pin-gate extension) is exercised
locally or on well-understood infrastructure. If the label is wrong, the
aarch64 leg silently never runs and the "native-arch preferred" decision
degrades to cross-building; the dry-run must therefore fail loudly when the
arm64 leg cannot execute, not skip it.

**Overall verdict:** feasible as planned. No decision in `plan.md` is
blocked by anything found in this spike; the two items that can only be
settled empirically (arm64 runner, musl link) are owned by the PR 1 dry-run,
which is exactly what the dry-run exists to catch before any tag exists.
