# Publishing the action to GitHub Marketplace

Status: **owner-side manual runbook**. The repository work is done; only the
release publish and Marketplace UI steps remain. They require
repository-admin access, 2FA, and (once) acceptance of the GitHub Marketplace
Developer Agreement.

## Before you start

- The Marketplace listing attaches to a **published release whose commit
  contains the metadata that passes Marketplace validation**. The `v0.1.1`
  release was cut with the pre-fix `action.yml`, whose description exceeded
  Marketplace's 125-character limit; the description was shortened and
  `scripts/check_action_metadata.py` now gates the repo-side prerequisites
  (description length, branding, input forwarding) as part of
  `python scripts/check.py`. **Publishing the listing requires a release whose
  commit contains that fix — see the tag note below.**
- GitHub publishes action listings without review, but requires:
  - a public repository with a single `action.yml` at the root (satisfied);
  - a unique action `name`; `abigate` is the current `name`;
  - a top-level `description` of at most 125 characters (the pre-fix value was
    281; the current value is 80, gated in CI);
  - the owner to accept the Marketplace Developer Agreement;
  - 2FA on the publishing account.
- Repository variables used by the release pipeline must still be `true`:
  `CRATES_IO_PUBLISH`, `PYPI_PUBLISH`, `NPM_PUBLISH` (Settings → Secrets and
  variables → Actions → Variables). The 0.1.0 trusted-publisher configuration
  is reused; nothing new is needed there.

## 1. Get the metadata fix into a release

The phase-13 branches are merged and `v0.1.1` is published, so this section is
history kept for the record:

| # | Branch | State |
|---|---|---|
| 1 | `phase-13-launch-hygiene` (Track 0) | merged |
| 2 | `phase-13-launch-content` (Track A) | merged |
| 3 | `phase-13-target-all` (Track B) | merged |
| 4 | `release-v0.1.1` (version bump) | merged |
| 5 | `fix-action-metadata-marketplace` (description + gate) | merge, then tag |

**The tag matters:** Marketplace validates the `action.yml` at the release you
attach the listing to. Listing `v0.1.1` will fail on the old 281-character
description. Cut a patch release (`v0.1.2` — version bump across the crate, the
three lockfiles, the Python launcher, the npm manifests, and every README pin,
all enforced by `scripts/check_release_version.py`) whose commit contains the
metadata fix, and use that tag for the listing. Let the pipeline publish it as
usual.

## 2. Tag and let the pipeline publish

```sh
git switch main && git pull
git tag -a <patch-release> -m "abigate <patch-release>"
git push origin <patch-release>
```

Watch `.github/workflows/release.yml`:

- `version-gate` — the tag matches `Cargo.toml`;
- `build` — x86_64 and aarch64 musl binaries, smoke checks, dogfood gate;
- `package-assets` — `SHA256SUMS` and build-provenance attestations;
- `publish` — GitHub release created with generated notes;
- `publish-crates`, `publish-wheels`, `publish-npm` — only on the tag and only
  when their repository variable is `true`.

Confirm the release exists with both assets:

```sh
gh release view <patch-release> --repo dhjohan/abigate
```

## 3. Run consumer verification

Dispatch the consumer verifier (it is never run by the publisher):

```sh
gh workflow run verify-release.yml --repo dhjohan/abigate \
  -f tag=v0.1.1 -f crates_version=0.1.1 -f verify_pypi=true -f verify_npm=true
```

Wait for it to finish green, then record the run id. This is the four-channel
proof that the assets, crate, wheels, and npm packages all install and gate
correctly at 0.1.1.

## 4. Publish the Marketplace listing

1. Open the patch release you just published: **Releases → Edit** (pencil).
2. Tick **“Publish this Action to the GitHub Marketplace.”**
   - If the checkbox is disabled, accept the **GitHub Marketplace Developer
     Agreement** via the link on the page, then reload.
3. Confirm the metadata banner says **“Everything looks good!”**. A warning
   means an `action.yml` label needs fixing; fix it in a new commit and cut
   the next patch release rather than editing the tag.
4. Choose the categories:
   - **Primary:** Continuous integration.
   - **Secondary (optional):** Code quality.
5. Keep the tag and the generated release notes; edit them only if needed.
6. Click **Publish release** / **Update release** (2FA prompt).

Publishing a *new* release does not automatically keep the listing on the new
version: repeat the checkbox step for every future release you want listed.

## 5. Verify the listing

- Open `https://github.com/marketplace/actions/abigate` (the slug follows the
  action `name`; if the name was changed, use the new slug).
- Search Marketplace for `abigate` and for `GLIBC`; the listing should appear.
- Click **Use latest version** and confirm the snippet pins the patch release
  you published (`uses: dhjohan/abigate@<patch-release>` with the matching
  `version:` input).

- Confirm the listing description, README, and icon match `action.yml` and the
  repository README.

## Troubleshooting

Release failures seen in practice, with their actual causes:

| Symptom | Cause | Fix |
|---|---|---|
| `Publish to crates.io`: `error: no token found, please run cargo login` | **cargo has no GitHub Actions OIDC support**, so every crates.io trusted-publisher configuration is unusable: token acquisition (`src/util/auth/`) only consults credential providers (`CARGO_REGISTRY_TOKEN`, `credentials.toml`, keychain) and never the OIDC env vars. Verified by scanning cargo's full source tree (384 non-test files, zero references to `ACTIONS_ID_TOKEN`, `GITHUB_ACTIONS`, or an OIDC exchange) and by the rehearsal minting a valid token the job could not have refused | The job is **disabled by finding** (`CRATES_IO_PUBLISH=false`) and the crate is published by the owner from a machine holding a registry token, as a recorded deviation. Re-enable only when cargo gains OIDC support: the `Diagnose the OIDC token` step prints the claim set so the crates.io trusted-publisher triple can be re-checked at that moment. Stop changing crates.io settings |
| `Stage npm packages for review`: `git --no-replace-objects ls-remote ssh://git@github.com/dist/<pkg>.tgz.git` + `Permission denied (publickey)` | a **relative** tarball path parsed by npm as a github `user/repo` shorthand | Fixed in the pipeline (absolute `readlink -f` paths) and **proven** by the rehearsal: npm read the whole tarball and reached authentication |
| `Stage npm packages for review`: `ENEEDAUTH: need auth ... authorize this machine using npm adduser` | staging needs authentication, which in Actions comes from a trusted publisher configured on npmjs.com per package (repository `dhjohan/abigate`, workflow `release.yml`, environment `release`) | Owner-side one-time step, same shape as the crates.io one. Configure trusted publishers for all three packages (`abigate`, `@abigate/linux-x64`, `@abigate/linux-aarch64`), then set `NPM_PUBLISH=true`. Until then npm is published by the owner with `--otp` as a recorded deviation, and the variable stays `false` |
| `Publish container image (ghcr.io)` | **no REST endpoint exists for container-package visibility.** GitHub's packages API is get/delete/restore only, so a `PATCH .../packages/container/abigate -f visibility=public` from the first tag run 404s and fails the job; the first push always creates the package private | Fixed by design: the job's `Confirm the ghcr package is publicly pullable` step reads the real visibility and warns once with the owner URL if it is not public, instead of failing a release whose image pushed and smoke-passed. One-time owner step after the first image release: <https://github.com/users/dhjohan/packages/container/abigate/settings> → public. Every later release inherits the package's existing visibility |
| `Install pinned npm CLI` fails with EACCES (exit 243) | A global npm install into the runner's root-owned bundled prefix | Install into a writable prefix beneath `$RUNNER_TEMP` and prepend it to `PATH` (PR #118) |
| “Description must be less than 125 characters” | The top-level `action.yml` description exceeds Marketplace's limit (the pre-0.1.2 value was 281) | Use the shortened description and publish the listing on a release containing `scripts/check_action_metadata.py`; never try to list an older tag |
| Marketplace checkbox disabled | Developer Agreement not accepted, or no 2FA | Accept the agreement as the owner; enable 2FA |
| Name rejected or listing points elsewhere | `abigate` is already used on Marketplace, matches a user/org, or a category | Change `name` in `action.yml` (for example `abigate compatibility gate`), commit, and cut the next patch release before listing |
| “Everything looks good!” missing | `action.yml` metadata invalid or missing `branding` | Fix `action.yml`, commit, new release; never move an existing tag |
| Listing shows the old version | New release was published without the Marketplace checkbox | Edit the release and tick the box |

**A workflow fix only takes effect on a new tag.** `gh run rerun` re-runs the
jobs against the workflow file *at the run's commit*, so re-running a failed
release never picks up a merged fix — it needs the next tag. That is also why a
release cut with a defect must be completed on the other channels and then
superseded, rather than replayed.

## After publishing

- Add the Marketplace badge to `README.md` if wanted; the listing reads the
  repository README, so no new release is needed for that change (registry
  long descriptions still update only at the next release).
- Record the listing URL and the verification run id in `WORKFLOW_STATE.md`.
- Keep the action `version` input pinned in every example; Marketplace users
  should never receive a floating release.
