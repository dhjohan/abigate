# abigate (npm)

```
npx abigate@<version> check ./dist/myapp.tar.gz --target rhel8,debian12,x86-64-v2
```

The root package is a launcher; the platform packages
(`@abigate/linux-x64`, `@abigate/linux-aarch64`) carry the musl-static
binary as `optionalDependencies` pinned at the exact same version. npm
skips the packages that do not match the host `os`/`cpu`, and the launcher
fails loudly - exit 2, a clear message - when no binary matches. There is
no postinstall step and nothing is downloaded at install time.

Exit codes (0 = PASS/allowed, 1 = violation, 2 = strict INCOMPLETE or
input error) pass through untouched, including signal disposition.

## Publishing

Today publishing is **manual by the maintainer**, not CI-driven: the
`@abigate` scope exists, but trusted publishers for the three packages are
not configured, so the release pipeline rehearses npm packaging and stages
tarballs without publishing. The maintainer packs the three tarballs from
checksum-verified release assets and runs:

Stage the root README and the platform binaries first:

```sh
install -m 0644 README.md npm/README.md
install -D -m 0755 path/to/abigate-x86_64-unknown-linux-musl npm/platform/linux-x64/bin/abigate
install -D -m 0755 path/to/abigate-aarch64-unknown-linux-musl npm/platform/linux-aarch64/bin/abigate
```

PowerShell equivalent of the README staging step:

```powershell
Copy-Item README.md npm/README.md
```

```sh
npm publish --access public abigate-linux-x64-<version>.tgz
npm publish --access public abigate-linux-aarch64-<version>.tgz
npm publish --access public abigate-<version>.tgz
```

Platform packages publish before the root package, whose
`optionalDependencies` point at them. If the root name was previously
unpublished, npm puts the name on a 24-hour hold; retry the root publish
only after that hold expires, and never re-run a publish that already
succeeded. Manual publishes currently use the `latest` dist-tag so
`npx abigate@<version>` resolves.

If CI-driven publishing is wanted later, the intended shape is OIDC trusted
publishing in the protected `release` environment with `NPM_PUBLISH=true`,
configured for all three packages and restricted to the release workflow
filename, the `release` environment, and `npm stage publish` +
`npm dist-tag`. Configure it only when a tag is imminent: a newly configured
npm trusted publisher expires if its first publish does not complete within
2 days. The staged-publish path itself cannot be exercised until those
trusted publishers exist.

Rollback for a bad release is `npm deprecate` (the registry never accepts a
re-upload of the same version; bump and re-publish per the half-publish
runbook in `docs/phase-11/README.md`).

The CI rehearsal (`build-npm`, on every trigger including PRs) packs all
three packages from the release binaries, installs them as tarballs into a
prefix, and asserts the launcher resolves the platform binary and returns
0/1/2 on PASS/FAIL/INCOMPLETE fixtures.

## The alpha.6 README defect

`abigate@0.1.0-alpha.6` was published on npm without its README. It was
published from a manually written archive that contained only
`package/package.json` and `package/bin/abigate.js`, so npm had no README
to render and the registry page shows no description.

Registry metadata is immutable: the alpha.6 page cannot be repaired, and the
defect only disappears in a later version. The permanent rule that follows
from it is to publish only real `npm pack` output, or the
`abigate-npm-packages` workflow artifact the release pipeline produces -
never a hand-written archive. `scripts/check_npm_tarballs.py` now fails a
pack whose root package is missing the README or whose README is not the
repository README, and fails a platform package whose binary is not
executable.
