# Publishing the action to GitHub Marketplace

Status: **owner-side manual runbook**, prepared for `v0.1.1`. The repository
work is done; only the release, verification, and Marketplace UI steps remain.
They require repository-admin access, 2FA, and (once) acceptance of the GitHub
Marketplace Developer Agreement.

## Before you start

- The Marketplace listing attaches to a **published release whose commit
  contains the `branding` block** in `action.yml`. `v0.1.1` does.
- GitHub publishes action listings without review, but requires:
  - a public repository with a single `action.yml` at the root (satisfied);
  - a unique action `name`; `abigate` is the current `name`;
  - the owner to accept the Marketplace Developer Agreement;
  - 2FA on the publishing account.
- Repository variables used by the release pipeline must still be `true`:
  `CRATES_IO_PUBLISH`, `PYPI_PUBLISH`, `NPM_PUBLISH` (Settings → Secrets and
  variables → Actions → Variables). The 0.1.0 trusted-publisher configuration
  is reused; nothing new is needed there.

## 1. Merge and verify the branches

Merge in this order, from `main`:

1. `phase-13-launch-hygiene` (Track 0)
2. `phase-13-launch-content` (Track A)
3. `phase-13-target-all` (Track B)
4. `release-v0.1.1` (version bump)

The branches are stacked. If a PR was squash-merged, rebuild the next branch
instead of rebasing the original commits:

```sh
git switch main && git pull
git switch release-v0.1.1
git rebase main
# or, after a squash merge:
git switch -c release-v0.1.1-rebuilt main
git cherry-pick <release-bump-commit>
```

Then confirm the version and the gate on `main`:

```sh
grep '^version' Cargo.toml          # expect 0.1.1
python scripts/check.py             # must be green
```

## 2. Tag and let the pipeline publish

```sh
git switch main && git pull
git tag -a v0.1.1 -m "abigate v0.1.1"
git push origin v0.1.1
```

Watch `.github/workflows/release.yml`:

- `version-gate` — tag `v0.1.1` matches `Cargo.toml`;
- `build` — x86_64 and aarch64 musl binaries, smoke checks, dogfood gate;
- `package-assets` — `SHA256SUMS` and build-provenance attestations;
- `publish` — GitHub release created with generated notes;
- `publish-crates`, `publish-wheels`, `publish-npm` — only on the tag and only
  when their repository variable is `true`.

Confirm the release exists with both assets:

```sh
gh release view v0.1.1 --repo dhjohan/abigate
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

1. Open the repository release: **Releases → v0.1.1 → Edit** (pencil).
2. Tick **“Publish this Action to the GitHub Marketplace.”**
   - If the checkbox is disabled, accept the **GitHub Marketplace Developer
     Agreement** via the link on the page, then reload.
3. Confirm the metadata banner says **“Everything looks good!”**. A warning
   means an `action.yml` label needs fixing; fix it in a new commit and cut
   the next patch release rather than editing the tag.
4. Choose the categories:
   - **Primary:** Continuous integration.
   - **Secondary (optional):** Code quality.
5. Keep the tag `v0.1.1` and the title `v0.1.1` (the generated release notes
   are already attached; edit them only if needed).
6. Click **Publish release** / **Update release** (2FA prompt).

Publishing a *new* release does not automatically keep the listing on the new
version: repeat the checkbox step for every future release you want listed.

## 5. Verify the listing

- Open `https://github.com/marketplace/actions/abigate` (the slug follows the
  action `name`; if the name was changed, use the new slug).
- Search Marketplace for `abigate` and for `GLIBC`; the listing should appear.
- Click **Use latest version** and confirm the snippet is:

  ```yaml
  - uses: dhjohan/abigate@v0.1.1
    with:
      version: 0.1.1
  ```

- Confirm the listing description, README, and icon match `action.yml` and the
  repository README.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Marketplace checkbox disabled | Developer Agreement not accepted, or no 2FA | Accept the agreement as the owner; enable 2FA |
| Name rejected or listing points elsewhere | `abigate` is already used on Marketplace, matches a user/org, or a category | Change `name` in `action.yml` (for example `abigate compatibility gate`), commit, and cut the next patch release before listing |
| “Everything looks good!” missing | `action.yml` metadata invalid or missing `branding` | Fix `action.yml`, commit, new release; never move an existing tag |
| Listing shows the old version | New release was published without the Marketplace checkbox | Edit the release and tick the box |

## After publishing

- Add the Marketplace badge to `README.md` if wanted; the listing reads the
  repository README, so no new release is needed for that change (registry
  long descriptions still update only at the next release).
- Record the listing URL and the verification run id in `WORKFLOW_STATE.md`.
- Keep the action `version` input pinned in every example; Marketplace users
  should never receive a floating release.
