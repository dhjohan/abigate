# Git workflow

This repository uses a simple phase-branch workflow:

- `main` is the integration branch.
- Each phase gets a branch named `phase-N-short-name`.
- Open one PR per phase, merge in order, then branch the next phase from updated `main`.

## Existing branches

| Branch | Phase | Status |
|---|---|---|
| `phase-0-contracts` | Phase 0: contracts and dependency spikes | merged into `main` |
| `phase-1-skeleton` | Phase 1: application skeleton, target model, CLI hardening | merged into `main` |
| `phase-2-raw-elf` | Phase 2: raw ELF ABI inspection, fixtures, tests | merged into `main` |

The phase branches were reconstructed after the code was already written, so they are **logical phase scopes**, not a forensic replay of every intermediate edit. Future phases should branch before implementation so each PR has exact diffs.

## Push and open PRs

Authenticate once:

```sh
gh auth login
```

Create the GitHub repository and connect it:

```sh
gh repo create abigate --private --source=. --remote=origin --push
```

Or connect an existing empty repository:

```sh
git remote add origin git@github.com:YOUR-USER/abigate.git
git push -u origin main
```

Push phase branches and open PRs in order:

```sh
git push -u origin phase-0-contracts
gh pr create --base main --head phase-0-contracts --title "Phase 0: contracts and dependency spikes" --fill

# merge the PR, then:
git push -u origin phase-1-skeleton
gh pr create --base main --head phase-1-skeleton --title "Phase 1: application skeleton and target model" --fill

git push -u origin phase-2-raw-elf
gh pr create --base main --head phase-2-raw-elf --title "Phase 2: raw ELF ABI inspection" --fill
```

The PR template is in `.github/pull_request_template.md`.

## Rules going forward

1. Branch before starting a phase: `git switch -c phase-N-name`.
2. Keep each PR limited to one phase.
3. Run `python scripts/check.py` before opening the PR.
4. Merge PRs in phase order to avoid stacked conflicts.
5. Commit generated artifacts that tests depend on: `Cargo.lock`, `data/targets/dataset.json`, and `fixtures/**/*.elf`.
6. Do not commit `target/` directories; keep production and dependency-spike lockfiles committed and up to date.
