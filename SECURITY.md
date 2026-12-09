# Security policy

abigate is a compatibility gate, so a wrong verdict can ship a crash or a
missing symbol to users. Analysis-correctness bugs are treated with the same
seriousness as memory-safety bugs.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (latest release) | yes |
| older releases and pre-releases | no |

Only the latest release published on GitHub, crates.io, PyPI, and npm is
supported.

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/dhjohan/abigate/security/advisories/new).
If that route is unavailable to you, open a minimal public issue that names no
details and asks for a private channel; do not publish a working reproducer
first.

Please include, where possible:

- the output of `abigate --version`, and the install channel (crate, `uvx`,
  `npx`, release binary, or GitHub Action);
- the exact command, including `--target` values and any policy file;
- the `--format json` report;
- a minimized artifact, or the smallest description that reproduces the
  problem.

Do not attach customer binaries, proprietary artifacts, or anything you do not
have permission to share. The JSON report and a synthetic fixture are usually
enough.

Reports are reviewed on a best-effort basis. Please allow time for a fix before
disclosing publicly.

## What counts as security-relevant

- a **false `PASS`** — a real incompatibility reported as safe;
- a silent unknown — unsupported input or constructs that do not become
  `INCOMPLETE`;
- a panic, hang, unbounded allocation, or nondeterminism on untrusted input;
- a wrong version floor or CPU mapping that turns a real violation into a pass;
- release-asset integrity — a published binary, wheel, or npm package that does
  not match its checksum or attestation.

Documented analysis limits are not security issues: conservative dispatch
(`UNKNOWN_DISPATCH`), unsupported architectures, provisional target profiles,
and unversioned musl imports are expected `INCOMPLETE` causes. Report those
through the INCOMPLETE issue form instead.

## Scope and guarantees

abigate never executes, loads, or emulates an artifact, and makes no network
requests while analyzing. It reports compatibility evidence for the analyzed
input, not a universal runtime-safety guarantee; the analysis contract is
`docs/phase-0/analysis-contract.md`.
