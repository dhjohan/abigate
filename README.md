# abigate

**Stop shipping binaries that crash on your users' machines.**

Your CI runners have newer CPUs and newer system libraries than your users' servers. That's how two silent time bombs slip into a release: instructions the user's CPU doesn't have (`Illegal instruction` / SIGILL on older Xeon, AMD, or cloud VMs), and libraries it doesn't have (`GLIBC_2.38 not found` when a dependency pulled in newer glibc symbols). abigate finds both **before release**, without executing your artifact.

Static pre-release compatibility gate for Linux artifacts — evidence-backed `PASS` / `FAIL` / `INCOMPLETE` per target, and never a silent pass.

## Why abigate

- **Nothing ever executes.** Your binary is parsed, never loaded or emulated. Magic bytes, not filenames, identify native objects.
- **Honest verdicts.** Anything that can't be proven comes back as `INCOMPLETE` with evidence — never a quiet "looks fine".
- **Deterministic and pure Rust.** Same input + policy + dataset → same JSON, byte for byte.
- **Runs from any host.** The runtime graph is pure Rust with no `ldd`, `patchelf`, docker/podman daemon, or system tooling: the same binary analyzes Linux artifacts from macOS, Windows, or a minimal CI runner, for release pipelines built with cargo-dist, goreleaser, or maturin.
- **CPU and ABI in one pass.** Observed instruction requirements (AVX2, AVX-512, CET) plus glibc/libstdc++ version floors, with instruction-level evidence.

## What it looks like

A glibc floor that breaks RHEL 8, found without running the binary:

```text
$ abigate check fixtures/phase2/dynamic_glibc_2_38.elf --target rhel8
abigate 0.1.3 | dataset 2026-12-05.1 | verdict FAIL

artifact: fixtures/phase2/dynamic_glibc_2_38.elf (raw-elf, 1048 bytes)

Target        CPU required / baseline  Runtime required / provided  Status  Root cause
rhel8-x86_64  x86-64-v1                GLIBC_2.38                   FAIL    __isoc23_strtol@GLIBC_2.38 from libc.so.6 is not provided by target ABI

coverage: executable 5 B; decoded 5 B; uncovered 0 B; unknown instructions 0; functions 0; unresolved indirect edges 0
coverage: note: fixtures/phase2/dynamic_glibc_2_38.elf: 5 executable byte(s) outside recovered functions (linear-swept)
coverage: note: fixtures/phase2/dynamic_glibc_2_38.elf: Phase 5 follows direct call edges for startup reachability and reports CPUID/XGETBV/IFUNC idioms as UNKNOWN_DISPATCH, except the Phase 12 bounded direct-branch guard proof, whose proven sites are reported as informational SAFE_DISPATCHED; every other dispatch site stays UNKNOWN_DISPATCH

finding: MissingSymbolVersion severity=Violation artifact=fixtures/phase2/dynamic_glibc_2_38.elf evidence=__isoc23_strtol@GLIBC_2.38 from libc.so.6 is not provided by target ABI
```

And an archive that abigate refuses to call safe, because one symbol's
availability is not in the dataset:

```text
$ abigate check fixtures/phase6/bundle_origin.tar --target rhel8 --cpu x86-64-v3
abigate 0.1.3 | dataset 2026-12-05.1 | verdict INCOMPLETE

artifact: app/bin/app.elf in fixtures/phase6/bundle_origin.tar (raw-elf, 1176 bytes)

artifact: app/lib/libhelper.so.1 in fixtures/phase6/bundle_origin.tar (raw-elf, 1128 bytes)

artifact: fixtures/phase6/bundle_origin.tar (tar, 10240 bytes)

Target        CPU required / baseline  Runtime required / provided  Status      Root cause
rhel8-x86_64  x86-64-v3                -                            INCOMPLETE  symbol memcpy@GLIBC_2.28 is not in the target symbol-availability dataset; only its GLIBC version requirement was checked

coverage: executable 10 B; decoded 10 B; uncovered 0 B; unknown instructions 0; functions 0; unresolved indirect edges 0
coverage: archive entries 2; ELF objects 2
coverage: note: app/bin/app.elf: 5 executable byte(s) outside recovered functions (linear-swept)
coverage: note: app/lib/libhelper.so.1: 5 executable byte(s) outside recovered functions (linear-swept)
coverage: note: fixtures/phase6/bundle_origin.tar: app/bin/app.elf: DT_NEEDED libhelper.so.1 resolved to bundled member via $ORIGIN (app/lib/libhelper.so.1)
coverage: note: fixtures/phase6/bundle_origin.tar: tar archive enumerates 2 member(s)

finding: AnalysisLimit severity=Warning artifact=fixtures/phase6/bundle_origin.tar object=app/bin/app.elf evidence=symbol memcpy@GLIBC_2.28 is not in the target symbol-availability dataset; only its GLIBC version requirement was checked

finding: AnalysisLimit severity=Warning artifact=fixtures/phase6/bundle_origin.tar object=app/lib/libhelper.so.1 evidence=symbol memcpy@GLIBC_2.28 is not in the target symbol-availability dataset; only its GLIBC version requirement was checked

finding: BundledDependency severity=Info artifact=fixtures/phase6/bundle_origin.tar object=app/bin/app.elf evidence=DT_NEEDED libhelper.so.1 resolved to a bundled member via $ORIGIN (app/lib/libhelper.so.1)

```

`FAIL` names the symbol or instruction and where it came from. `INCOMPLETE`
means the analysis could not prove compatibility, and abigate will not round
that up to `PASS`; [Reading an INCOMPLETE](docs/incomplete.md) explains each
cause and the gradual-adoption paths. Both sessions above are real output from
the committed fixture corpus at abigate 0.1.3: reproduce them with
`cargo run -- check <fixture> --target <target>` in a checkout.

## Install

```sh
cargo install abigate --version 0.1.3 --locked        # crates.io
cargo binstall abigate@0.1.3                         # crates.io, prebuilt (no compile)
uvx abigate@0.1.3 --version                          # PyPI
npx abigate@0.1.3 --version                          # npm
```

Checksummed, provenance-attested binaries for Linux x86_64 and aarch64 are attached to every [GitHub release](https://github.com/dhjohan/abigate/releases). A `FROM scratch` container image with just the static x86_64 binary is published to ghcr.io on every release (see [Run from the container image](#run-from-the-container-image)).

## Quickstart

```sh
abigate check ./dist/myapp.tar.gz --target rhel8,debian12,x86-64-v2
```

That prints one row per target and returns an exit code your pipeline can gate on directly.

## Commands

The public command surface is one analysis subcommand plus the normal lifecycle commands:

```text
abigate --help
abigate --version
abigate inspect --help
abigate inspect <artifact...>
abigate check --help
abigate check <artifact...> --target <target...> [options]
```

There is no shorthand such as `abigate ./dist/app`; use `check`. `abigate check --help` and `abigate inspect --help` are the authoritative option references.

## `abigate check` reference

### Inputs

Multiple artifact paths are allowed. Input type is detected by magic bytes, not by filename:

| Input | Examples |
|---|---|
| Raw ELF | `dist/myapp`, `dist/addon.so` |
| Archive | `.tar`, `.tar.gz`, `.tar.zst`, `.zip` |
| Python wheel | `dist/myapp-1.0-py3-none-manylinux_2_17_x86_64.whl` |
| Node native package | npm package directory/archive with native code |
| Docker save image | `docker save …` tar |
| OCI image layout | OCI layout archive with `index.json` |

Artifact directories are not supported yet; pass files.

### Options

| Option | Meaning |
|---|---|
| `--target <targets>` | Target IDs or aliases; comma-separated or repeated. `all` expands to every verified OS target and CPU baseline. Required unless `.abigate.toml` supplies defaults. |
| `--cpu <baseline>` | Overrides the CPU baseline for OS targets, e.g. `--cpu x86-64-v3`. CPU-only targets keep their named baseline. |
| `--format human\|json` | Default human table. `json` makes stdout machine-readable JSON. |
| `--json <path>` | Also write the JSON report to a file. |
| `--sarif <path>` | Also write a SARIF 2.1.0 report. |
| `--html <path>` | Also write a self-contained HTML report. |
| `--allow-incomplete` | Exit `0` instead of `2` for strict incomplete analysis; the report still says `INCOMPLETE`. |
| `--require-static` | Fail dynamically linked raw ELF artifacts. |
| `--policy <path>` | Load this policy file instead of auto-discovering `.abigate.toml`. |
| `--no-policy` | Never read a discovered policy file. Cannot be combined with `--policy`. |
| `--strict-waivers` | Exit `2` when a waiver or acknowledgment matches no finding. |
| `--deadline-seconds <n>` | Analysis budget in seconds, `0`–`3600`; default `60`. Exceeding it produces `RESOURCE_LIMIT` / `INCOMPLETE`, never a partial pass. |

### Targets

A target is architecture + CPU baseline + OS/ABI baseline. Choose the oldest machine class you must support, not the newest CI runner.

- **OS target:** checks the distro ABI plus its documented CPU baseline. Examples: `rhel8`, `rhel9`, `rhel10`, `alma8`, `alma9`, `alma10`, `debian11`, `debian12`, `debian13`, `ubuntu20.04`, `ubuntu22.04`, `ubuntu24.04`, `amazonlinux2`, `amazonlinux2023`, `alpine`.
- **CPU-only target:** checks only the CPU baseline. Examples: `x86-64-v1`, `x86-64-v2`, `x86-64-v3`, `x86-64-v4`.
- **All verified targets:** `--target all` expands to every verified OS target plus the four x86-64 CPU baselines. Provisional profiles are excluded because they can only produce `INCOMPLETE`; name one explicitly to include it.
- **`--cpu`** raises the CPU floor for an OS target; it does not change the OS ABI floor.

An unknown target is a configuration error and exits `2`.

## Common workflows

### Inspect what an artifact requires (no target needed)

Before choosing targets, see what an artifact actually needs:

```sh
abigate inspect ./dist/myapp.tar.gz
```

```text
object: myapp (raw-elf, 1048 bytes)
  architecture: x86_64
  interpreter: /lib64/ld-linux-x86-64.so.2
  declared ISA: x86-64-v2
  observed ISA: x86-64-v3 (avx2, bmi2, fma)
  DT_NEEDED: libc.so.6, libm.so.6
  minimum GLIBC: 2.38 (requires __isoc23_strtol@GLIBC_2.38)
```

That is the output you paste into an issue: the loader, every `DT_NEEDED`,
the declared and observed CPU levels with the features that set them, and the
lowest glibc/libstdc++ version each namespace requires together with the
symbols that require it. Add `--format json` (or `--json <path>`) for
machines. `inspect` never prints a verdict and never exits non-zero on
analysis results — it reports requirements; `check --target ...` decides
compatibility.

### Basic multi-target gate

```sh
abigate check ./dist/myapp.tar.gz --target rhel8,ubuntu24.04,x86-64-v2
```

### Check the whole supported matrix

```sh
abigate check ./dist/myapp.tar.gz --target all
```

That prints one row per verified OS target and CPU baseline — the compatibility
matrix people paste into release notes and issue reports. Add `--format json`
when the matrix should be consumed by another tool.

### Check several artifacts at once

```sh
abigate check ./dist/myapp ./dist/libhelper.so \
  --target rhel8,debian12 \
  --target alpine
```

### Machine-readable CI output

```sh
abigate check ./dist/myapp.tar.gz \
  --target rhel8,debian12 \
  --format json \
  --json abigate-report.json \
  --sarif abigate.sarif \
  --html abigate.html
```

`--format json` changes stdout. `--json`, `--sarif`, and `--html` add report files without changing the gate exit code. Reports are deterministic and contain no wall-clock timestamp.

### Require a static binary

```sh
abigate check ./dist/myapp --target rhel8 --require-static
```

### Use a policy file

Create `.abigate.toml` in the directory where you run abigate:

```toml
targets = ["rhel8", "ubuntu24.04"]
require_static = true
```

Then:

```sh
abigate check ./dist/myapp.tar.gz
```

A discovered policy is loaded only from the current working directory. `--policy <path>` loads a specific file, `--no-policy` disables discovery, and CLI `--target` replaces policy targets rather than appending to them. Advanced waivers, scoped acknowledgments, and the report digest are documented in [docs/phase-9/README.md](docs/phase-9/README.md).

### Acknowledge an audited dispatch path

Conservative dispatch analysis reports `UNKNOWN_DISPATCH` rather than guessing that CPUID/IFUNC code is safe. If you audited that one site, scope an acknowledgment narrowly:

```toml
[[acknowledged_incomplete]]
id = "ack-cpuid-dispatch"
rule = "abigate.unknown-dispatch"
object = "app/bin/app.elf"
reason = "CPUID dispatch is guarded by an audited runtime check"
```

The report still says `INCOMPLETE`; only that site's exit-`2` gate is suppressed.

### Check a container image

```sh
abigate check ./dist/myimage.tar --target rhel8,alpine
```

Whiteouts and opaque directories are resolved to the final visible filesystem; findings retain layer provenance.

## Interpret results

Human output is a scorecard with one row per target, for example:

```text
Target        CPU required / baseline  Runtime required / provided  Status  Root cause
rhel8-x86_64  x86-64-v1                -                            PASS    -
```

Verdicts:

- `PASS` — every declared target is satisfied.
- `PASS_WITH_WAIVERS` — violations remain in the report, but every violation was explicitly waived.
- `FAIL` — a real violation, naming the instruction or symbol and its location.
- `INCOMPLETE` — something couldn't be proven, stated explicitly. [Reading an INCOMPLETE](docs/incomplete.md) walks through each cause and the gradual-adoption paths.

Exit codes:

| Exit | Meaning |
|---:|---|
| `0` | `PASS`, explicitly allowed incomplete, or waived findings |
| `1` | At least one unwaived compatibility violation |
| `2` | Invalid input/config, malformed data, unknown target, resource limit, or strict `INCOMPLETE` |

Precedence: invalid input/config wins, then violations, then strict incomplete, then pass. `--allow-incomplete` turns strict incomplete into exit `0`; it never turns malformed input into a pass.

Human output and JSON are the only stdout payloads; diagnostics go to stderr.

## In CI

```yaml
- uses: dhjohan/abigate@v0.1.3
  with:
    version: 0.1.3
    artifact: ./dist/myapp.tar.gz
    targets: rhel8,debian12,x86-64-v2
  env:
    GITHUB_TOKEN: ${{ github.token }}
```

The version is pinned deliberately here, as everywhere else in this README: release tags are immutable, so a workflow can't be switched under your pipeline between runs. Downloads are pinned and checksum-verified before execution, and provenance is verified when `GITHUB_TOKEN` is present. No `curl | sh`, anywhere.

### Action inputs

| Input | Required | Default | Meaning |
|---|---|---|---|
| `version` | yes | — | Release version to use, e.g. `0.1.3`. There is no `latest` default |
| `artifact` | yes | — | Artifact path(s), one per line; blank lines ignored, paths with spaces kept verbatim |
| `targets` | no | `rhel8` | Comma-separated target IDs passed to `--target` |
| `checks` | no | `check` | abigate subcommand to run |
| `extra-args` | no | empty | Extra arguments appended after the artifact paths. Whitespace-split, never evaluated by a shell — e.g. `--allow-incomplete` or `--cpu x86-64-v3` |
| `download-base-url` | no | canonical GitHub release URL | Asset download base. https required (plain http only for loopback, as used by the CI rehearsal). Overriding it trusts the new host for both the binary and `SHA256SUMS` — set `GITHUB_TOKEN` so the attestation layer still protects you |

### Run from the container image

Every release also pushes `ghcr.io/dhjohan/abigate:<version>` — a `FROM scratch` image containing only the static x86_64 binary (no loader, no shell; abigate never executes artifacts and makes no network requests):

```sh
docker run --rm -v "$PWD:/w" -w /w ghcr.io/dhjohan/abigate:0.1.3 check ./dist/myapp.tar.gz --target rhel8,debian12,x86-64-v2
```

The workspace is mounted at `/w` so `--json` / `--sarif` / `--html` reports can be written back to it. The container runs as root by default, so pass `--user "$(id -u):$(id -g)"` when the workspace is not root-writable. `ghcr.io/dhjohan/abigate:latest` tracks the newest stable (non-prerelease) tag; pin the version tag in real pipelines, as everywhere else in this README.

## Honest limits

- **Analysis coverage is x86-64 ELF for now.** Release binaries run on x86_64 and aarch64 Linux hosts, but analyzing AArch64 artifacts and Go `.gopclntab` is the next milestone (v0.2); today those inputs are `INCOMPLETE`, not passes.
- **Dispatch is conservative** by design: CPUID/IFUNC paths report `UNKNOWN_DISPATCH` rather than a fabricated "safe". abigate recognizes a bounded subset of direct-branch CPUID/XGETBV dispatch guards - where a conditional branch on a CPUID or XGETBV result provably gates every requirement-bearing instruction of a recovered function - and reports those proven sites as informational `SAFE_DISPATCHED` evidence that never changes a verdict. IFUNC, global-memory, interprocedural, indirect, startup, unrecovered, truncated, capped, and deadline-exhausted dispatch all stay `UNKNOWN_DISPATCH`.
- **Unknowns stay loud**: unversioned musl imports and some symbol-presence questions surface as `INCOMPLETE`, not as passes.
- **This is compatibility evidence, not a universal runtime-safety guarantee.** It proves what was analyzed; it never executes the artifact to prove what will happen on a specific machine.

## Docs and support

- [Output and CLI contract](docs/phase-0/output-contract.md)
- [Target model](docs/phase-0/target-model.md)
- [Policy files, waivers, SARIF, HTML](docs/phase-9/README.md)
- [Full feature map](docs/feature-map.md)
- [Reading an INCOMPLETE](docs/incomplete.md)
- [Alternatives and when to use what](docs/comparison.md)
- [Case studies: real-artifact evidence corpus](docs/phase-13/case-studies/README.md) — 1,136 of 1,148 violation findings independently corroborated with binutils in the first CI run
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Issues](https://github.com/dhjohan/abigate/issues)

## Develop

```sh
python scripts/check.py      # fmt, clippy, full tests, malformed-input gate, pin gate, reproducibility
```

In a local checkout, substitute `cargo run --` for `abigate`, e.g. `cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8`.

Dual-licensed under **MIT OR Apache-2.0**.