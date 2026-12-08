# abigate (PyPI)

`uvx abigate check <artifact> --target rhel8,alpine`

This package is a launcher, not a reimplementation: each platform wheel
carries the matching musl-static abigate binary in `abigate/_bin/abigate`,
and every invocation `exec`-replaces the Python process with it. Exit codes
(0 = PASS/allowed, 1 = violation, 2 = strict INCOMPLETE or input error) and
signals reach your shell exactly as the tool defines them — a wrapper that
swallowed exit 2 would turn "INCOMPLETE" into a silent pass, which is the
failure mode this project exists to prevent.

## Packaging

Two wheels per architecture, one per platform-tag family:

- `manylinux_2_17_{x86_64,aarch64}` — glibc distros
- `musllinux_1_2_{x86_64,aarch64}` — Alpine

The payloads are byte-identical (musl-static binaries run on both userlands);
the two tags exist because pip on Alpine refuses to install a manylinux
tagged wheel. Built by `make_wheels.py` (stdlib only — no build backend in
the audited dependency graph) from the release binaries produced by
`.github/workflows/release.yml`.

## Versioning

One release, one version string: `make_wheels.py` asserts
`python/abigate/__init__.__version__` equals the root `Cargo.toml` version
and fails the build on mismatch. PyPI normalizes prerelease versions with
PEP 440: `0.1.0-alpha.6` publishes as `0.1.0a6`. Since the wheel description
fix, each wheel also embeds the repository README as its PyPI long
description; the release rehearsal asserts the embedded body equals the
tagged README.

## Publishing

Publishing is CI-only, via OIDC trusted publishing (no long-lived tokens):
the `publish-wheels` job runs on `v*` tags, inside the protected `release`
environment, gated on the `PYPI_PUBLISH` repository variable. The PyPI
trusted publisher for this repository + the release workflow filename is
already configured. PyPI releases are immutable — never re-upload the same
version; rollback is the PyPI "yank release" action, followed by a new
version.