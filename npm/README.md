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

Publishing is CI-only, via OIDC trusted publishing - no long-lived tokens.
The `publish-npm` job runs on `v*` tags inside the protected `release`
environment, gated on the `NPM_PUBLISH` repository variable, and uses
**staged publishing** (`npm stage publish`): the packages land in the npm
staging area and a human promotes them with a second factor (`npm stage
approve`, or the package's "staged" page on npmjs.com). Promotion is
deliberately not automated - npm's staged flow exists so a compromised or
mistaken workflow run cannot put bytes in front of users without a human.

Prerequisites, in this order and only when publishing is imminent:

1. Create the `@abigate` scope on npm (an empty org reserves the name;
   publishes nothing).
2. Configure the trusted publisher for **all three packages** (`abigate`,
   `@abigate/linux-x64`, `@abigate/linux-aarch64`) with this repository,
   the release workflow filename, the `release` environment, and the
   allowed actions `npm stage publish` + `npm dist-tag`.
3. A newly configured trusted publisher **expires if its first publish
   does not complete within 2 days** - do this step when the tag is
   minutes away, not days.
4. Set `NPM_PUBLISH=true`, push the tag, then promote each staged package
   manually.

Prereleases publish under the `next` dist-tag; promotion to `latest`
happens at 0.1.0 (recorded decision - change it deliberately, not by
drift). Rollback for a bad release is `npm deprecate` (the registry never
accepts a re-upload of the same version; bump and re-publish per the
half-publish runbook in `docs/phase-11/README.md`).

The CI rehearsal (`build-npm`, on every trigger including PRs) packs all
three packages from the release binaries, installs them as tarballs into a
prefix, and asserts the launcher resolves the platform binary and returns
0/1/2 on PASS/FAIL/INCOMPLETE fixtures. The staged-publish path itself
cannot be exercised until the trusted publishers exist; that job is
gated and untested by design.