# Phase 13 — launch readiness

Status: **opened 2026-12-09**. Track 0 (hygiene and discoverability) landed on
`phase-13-launch-hygiene`; Track A documentation (README demo, comparison page,
INCOMPLETE guide, launch-post brief) landed on `phase-13-launch-content`; Track B
(`--target all`) landed on `phase-13-target-all`; the `v0.1.1` version bump
landed on `release-v0.1.1`. The tag, registry publishes, and Marketplace listing
are owner-side steps in `docs/phase-13/marketplace.md`; Tracks C–D remain open.

## Context

`v0.1.0` was published on 2026-12-09 to GitHub, crates.io, PyPI, and npm with no
public launch. The repository has been public since 2026-11-29 and had no
stars, forks, or external issues at publication time, so the first weeks after
release are the cheapest window to shape positioning, metadata, and the
contribution surface before anyone depends on them.

Three findings drove this phase:

- `linux-abi-scan` (`rustcommons/linux-abi-tools`, crates.io, first published
  2026-10-11, roughly seven thousand downloads by 2026-11-19) is the closest
  neighbor. It is a std-only static inspector for x86_64 ELF binaries against
  glibc and kernel floors. abigate is a superset in input formats and CPU ISA
  analysis, but no document in this repository says so.
- The README already leads with the user-facing failure (PR #100), and the
  GitHub Action already exists, is checksum/attestation verified, and was
  rehearsed end to end. The remaining gaps are launch artifacts and
  discoverability, not the core pitch.
- abigate still cannot assert `PASS` on its own release binary (issue #84).
  Every public claim must respect that; the dogfood gate records the
  conservative ISA and dispatch verdicts instead of hiding them.

## Accepted decisions

1. **Plan first.** This phase doc is the accepted decision record; phase 11
   (`docs/phase-11/plan.md`) is the precedent. Track 0 rides in the first PR.
2. **Named real-world case studies, conditionally.** A published finding names
   the project only after at least one independent tool corroborates it and the
   maintainers were notified with a reasonable response window. Cases where a
   maintainer states the requirement is deliberate are reframed as a
   documentation mismatch or dropped, and aggregate counts are published
   alongside the named examples.
3. **`--target all` in v0.1.x; `inspect` in v0.2.** Target-set expansion is
   sugar over the existing list and changes no report shape. A target-free
   `inspect` mode is a permanent CLI contract and belongs with v0.2, where the
   requirement summary can cover AArch64 and `.gopclntab` as well.
4. **Marketplace publishing is owner-side.** It requires a repository admin
   action and a release tag. The repository-side prerequisite (Action
   `branding`) lands here; the listing is published after the next tag.

## Track 0 — this PR (`phase-13-launch-hygiene`)

- `SECURITY.md`: private reporting route, supported versions, what counts as
  security-relevant (false `PASS`, silent unknown, panic or hang, wrong floor,
  asset integrity), and the explicit non-issues.
- `CONTRIBUTING.md`: requirements, the one gate command and what it runs,
  branch/PR rules, the invariants a change must not break, fixture and style
  rules, licensing.
- `.github/ISSUE_TEMPLATE/`: a bug report form that asks for the version,
  channel, command, and JSON report, and an INCOMPLETE form that maps the
  expected finding classes. `config.yml` links the security policy and the
  result-reading section.
- `Cargo.toml`: a search-oriented description, a `homepage`, and
  `[package.metadata.binstall]` so `cargo binstall abigate` fetches the
  published musl assets (bare-binary format, GitHub `v{ version }` tag,
  QuickInstall disabled to keep third-party builds out of the install path;
  the compile fallback stays available for targets without an asset).
- `action.yml`: `branding` block, the only repository-side requirement for a
  GitHub Marketplace listing.
- `README.md`: link the security policy and contributing guide.
- `WORKFLOW_STATE.md`: phase row and next action.

## Track A — landed (`phase-13-launch-content`)

- `README.md`: a "What it looks like" section with two real captured sessions
  from the committed fixture corpus (a `GLIBC_2.38` failure and an archive that
  is `INCOMPLETE` while resolving a bundled `$ORIGIN` dependency), and links to
  the new guides.
- `docs/comparison.md`: a scope comparison against linux-abi-scan, auditwheel,
  elfx86exts, lddtree, libabigail, abi-compliance-checker, rpminspect, and the
  `objdump` status quo, including the honest "what abigate does not do" list
  (kernel syscall floors, AArch64, ABI diffs).
- `docs/incomplete.md`: what was proven, the cause table keyed by rule ID, the
  coverage-line reference, and the three adoption paths (`--allow-incomplete`,
  scoped acknowledgment, concrete-only waivers).
- `docs/phase-13/launch-post.md`: the launch brief and evidence rules. The post
  itself stays blocked on Track C corroboration; no unverified findings are
  written anywhere.

## Track B — landed (`phase-13-target-all`)

- `--target all` expands to every verified OS target plus the four CPU
  baselines. Provisional profiles are excluded because they force
  `INCOMPLETE` by construction; naming one explicitly still includes it.
- Expansion reuses the existing resolver, so aliases, the `--cpu` override,
  deduplication, report sorting, and the unknown-target exit-2 error are
  unchanged. The keyword is case-sensitive and policy files may use it.
- Tests: `src/targets.rs` unit coverage for verified-only expansion, dedupe,
  and CPU-override interaction, plus a compiled-CLI test that runs the whole
  matrix on a static fixture and asserts `PASS`.
- README, `docs/feature-map.md`, and the phase status record the keyword. The
  target-free `inspect` mode stays deferred to v0.2; its contract sketch will
  be written with the AArch64 work rather than before it.

## Release and Marketplace (`release-v0.1.1`)

- Version 0.1.1 across the crate, all three lockfiles, the Python launcher, the
  npm root and platform manifests, and every README pin (install commands and
  Action tag/input). The README demo sessions were re-captured at 0.1.1.
- The release carries the Track 0 metadata and Action branding, the Track A
  guides, and the Track B `--target all` keyword. There are no other code
  changes.
- Owner runbook, including the tag, pipeline checks, consumer verification, and
  the Marketplace checklist: `docs/phase-13/marketplace.md`.

## Deferred tracks

- **C — evidence:** a bounded corpus of well-known open-source release
  artifacts, JSON reports committed as a manifest, a corroboration step per
  published finding, upstream notification, and the case-study write-up.
- **D — distribution:** a `scratch`-based ghcr.io image, macOS/Windows builds
  (deferred until launch signal), and a Homebrew tap (deferred; perpetual
  maintenance surface).

## Verification

Tracks 0 and A are docs, metadata, and Action branding; Track B is a resolver
and CLI-documentation change with unit and compiled-CLI coverage; the release
branch is a version bump. The full `python scripts/check.py` gate plus the
documented runtime smoke is the verification for these PRs; Track B additionally
runs `cargo run -- check fixtures/phase2/static_no_interp.elf --target all`,
and the release branch runs `python scripts/check_release_version.py`.

`cargo binstall` metadata could not be exercised on the development host
because cargo-binstall is not installed there. The verification point is the
next release: after the tag, run `cargo binstall abigate@<version>` on x86_64
and aarch64 Linux and confirm it fetches
`abigate-<version>-<target>` from the GitHub release without compiling.

## Risks

- Registry metadata is immutable, so the description and homepage changes only
  reach crates.io, PyPI, and npm at the next release, together with the README
  they embed.
- Marketplace listing requires a tag that contains the `branding` block;
  publishing the listing before that tag would attach the wrong revision.
- The binstall URL template assumes the release asset naming in
  `.github/workflows/release.yml` (`abigate-<version>-<target>`) and the
  `v<version>` tag. If either changes, the template must change in the same PR.
