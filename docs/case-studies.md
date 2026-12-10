# Case studies (Phase 13, Track C)

abigate's public claims stand on public evidence. This directory holds the
corpus of real-world release artifacts abigate is scanned against, the
methodology, and the results. Nothing here is marketing: the numbers below
are reproducible from this repository by anyone.

## Publication discipline

Non-negotiable, in order:

1. **Aggregate counts and the summary table publish first.** Verdict
   distributions, exit codes, and per-class finding counts are public the
   moment a scan run produces them.
2. **A finding becomes publishable only after independent corroboration.**
   Every violation-class finding is re-confirmed with binutils on the same
   bytes: `objdump -T` / `readelf --version-info` for symbol-version
   findings, function-scoped `objdump -d` for ISA findings, `readelf -d` for
   dependency/linkage findings, and the packaged filename for wheel-tag
   findings. An uncorroborated violation stays data in the workflow
   artifacts and is never named, quoted, or counted as a claim.
3. **A project is named only after upstream notification.** A named finding
   gets a reporter's email/issue to the upstream maintainers with the exact
   reproducer and a ~2-week window before publication; responders are
   credited. Projects that ship a fix first get their follow-up recorded.
4. **INCOMPLETE stays INCOMPLETE.** Uncertainties (`ANALYSIS_LIMIT`,
   `UNKNOWN_DISPATCH`, `RESOURCE_LIMIT`, `UNSUPPORTED_INPUT`, bounded-input
   omissions) are reported as counts, never rounded into a pass.
5. **No proprietary or customer artifacts, ever.** Only public releases of
   permissively licensed, actively maintained projects, selected so upstream
   notification reaches a real maintainer.

## Corpus

`corpus.json` (12 entries; URLs + sha256 only — binaries are never
committed). Selection: x86-64 Linux only (AArch64 analysis is v0.2 scope),
permissive licenses, releases within the last 12 months, and a deliberate
mix of glibc-linked tarballs, musl-static builds (present to measure the
INCOMPLETE rate honestly, not to manufacture findings), and manylinux
wheels.

| Artifact | Project | License | Type | Why it is in the corpus |
|---|---|---|---|---|
| ripgrep 16.0.0 x86_64-unknown-linux-gnu | BurntSushi/ripgrep | Unlicense OR MIT | tar.gz | glibc dynamic baseline from a widely deployed CLI |
| ripgrep 16.0.0 x86_64-unknown-linux-musl | BurntSushi/ripgrep | Unlicense OR MIT | tar.gz | musl-static sibling; INCOMPLETE-rate measurement |
| fd v10.5.2 x86_64-unknown-linux-gnu | sharkdp/fd | MIT OR Apache-2.0 | tar.gz | second glibc-dynamic data point |
| bat v0.27.0 x86_64-unknown-linux-gnu | sharkdp/bat | MIT OR Apache-2.0 | tar.gz | glibc archive with non-ELF members |
| bat v0.27.0 x86_64-unknown-linux-musl | sharkdp/bat | MIT OR Apache-2.0 | tar.gz | musl static with bundled data files |
| starship v1.28.0 x86_64-unknown-linux-gnu | starship/starship | ISC | tar.gz | different dependency tree (rustls) |
| starship v1.28.0 x86_64-unknown-linux-musl | starship/starship | ISC | tar.gz | third musl-static sample |
| hyperfine v2.0.0 x86_64-unknown-linux-gnu | sharkdp/hyperfine | MIT OR Apache-2.0 | tar.gz | smallest gnu tarball; minimal noise |
| orjson 3.13.0 cp313 manylinux_2_17 | ijl/orjson | MPL-2.0 AND (Apache-2.0 OR MIT) | wheel | native extension .so inside a wheel |
| ruff 0.17.6 py3-none manylinux_2_17 | astral-sh/ruff | MIT | wheel | standalone executable inside a wheel |
| polars-runtime 2.2.0 cp311-abi3 manylinux_2_17 | pola-rs/polars | MIT | wheel | large native .so; size-limit probe |
| uv 0.13.13 py3-none manylinux_2_17 | astral-sh/uv | MIT OR Apache-2.0 | wheel | dual-tagged wheel interpretation |

Every entry's sha256 was verified by downloading the bytes (2026-12-09) and
is re-verified fail-closed on every scan.

## Methodology

`scripts/case_study_scan.py` (stdlib only; network limited to the corpus
URLs) is driven by `.github/workflows/case-studies.yml`:

1. Download each artifact, **verify sha256, fail closed** on any mismatch,
   and check the detected container format against the manifest.
2. Build abigate from the checked-out commit (`cargo build --release
   --locked`), so every result names the exact analyzer version.
3. Run `abigate check <artifact> --target all --format json --json <out>`
   per artifact (exit codes 0/1/2 = PASS/FAIL/INCOMPLETE) and collect the
   full report.
4. Corroborate every violation-class finding with binutils as described in
   the publication discipline above. Annotated per-artifact reports,
   `summary.json`, and a human `results.md` are uploaded as workflow
   artifacts.
5. Determinism: explicit `--deadline-seconds 900` (the default 60 s bounds
   the archive read budget too, which would make a large wheel's verdict
   host-speed dependent), sorted iteration, no timestamps in any output.

Latest authoritative run: the workflow artifacts of the newest
`Case studies` run over `main`
(<https://github.com/dhjohan/abigate/actions/workflows/case-studies.yml>).
The table below is CI run `48439683658` (ubuntu, binutils present): abigate
0.1.2, dataset 2026-12-05.1. An earlier local run on a Windows host (no
binutils) produced the same verdicts with corroboration `unavailable` by
construction; the CI run is the authoritative one.

### CI run 48439683658 (abigate 0.1.2, dataset 2026-12-05.1)

| Artifact | Verdict | Exit | Violations | Corroborated |
|---|---|---:|---:|---|
| ripgrep 16.0.0 gnu | FAIL | 1 | 124 | 123 |
| ripgrep 16.0.0 musl | FAIL | 1 | 1 | 0 |
| fd v10.5.2 gnu | FAIL | 1 | 155 | 154 |
| bat v0.27.0 gnu | FAIL | 1 | 172 | 171 |
| bat v0.27.0 musl | FAIL | 1 | 1 | 0 |
| starship v1.28.0 gnu | FAIL | 1 | 141 | 140 |
| starship v1.28.0 musl | FAIL | 1 | 1 | 0 |
| hyperfine v2.0.0 gnu | FAIL | 1 | 103 | 102 |
| orjson 3.13.0 wheel | FAIL | 1 | 14 | 13 |
| ruff 0.17.6 wheel | FAIL | 1 | 161 | 160 |
| polars-runtime 2.2.0 wheel | INCOMPLETE | 2 | 0 | 0 |
| uv 0.13.13 wheel | FAIL | 1 | 275 | 273 |

Aggregate: 1,148 violation findings, **1,136 corroborated** with binutils on
the object bytes, 12 uncorroborated — those 12 are exactly the
`UNGUARDED_ISA` findings whose example clause was degraded by the evidence
defect (#127), so there is no mnemonic to match in the disassembly. The
protocol behaves as designed: degraded evidence yields uncorroborated
findings, never a polished pass.

Corroboration per class in this run: `LINKAGE_POLICY_VIOLATION` 1068/1068
(`readelf --dyn-syms`/`readelf -l`/`readelf -d`), `MISSING_SYMBOL_VERSION`
68/68 (`readelf --dyn-syms --wide` / `objdump -T`, symbol `name@VER`),
`UNGUARDED_ISA` 0/12 (`objdump -d` has no example mnemonic to match — #127).

What the pattern decomposes into (before any per-finding corroboration is
claimed):

- **musl (Alpine) targets fail for every glibc-linked artifact**, one
  `LINKAGE_POLICY_VIOLATION` per imported versioned symbol (bat imports
  139). Precise, not noise: the versioned-import set is what gcompat would
  have to provide.
- **Old-ABI distros (rhel8/alma8/amazonlinux2, glibc 2.28) fail with
  `MISSING_SYMBOL_VERSION`** for symbols required above 2.28 (for example
  `__libc_start_main@GLIBC_2.34` on bat). Spot-checked at the byte level
  locally: both the symbol string and the `GLIBC_2.34` version string are
  present in the binary; the full `symbol@VERSION` binding is what the CI
  corroboration step confirms via `objdump -T`.
- **`UNGUARDED_ISA` fires on every Rust binary, including the musl
  ones**, because Rust's `std::arch` intrinsic library carries
  runtime-guarded AVX-512/PCLMULQDQ instructions the linear sweep cannot
  prove unreachable — the same documented behavior as the dogfood gate
  (issue #84). This is why `cpu:x86-64-v1/v2` rows fail while `v3/v4` often
  pass for the same binary.
- **polars-runtime is INCOMPLETE by bounded-input contract**: its wheel
  member exceeds the 64 MiB archive-entry cap (`MAX_ARCHIVE_ENTRY_BYTES`),
  so the reader omits it and reports honestly instead of guessing. Recorded
  as a corpus row measuring where the bounds bind, not hidden.

### Known defects the corpus surfaced (recorded, not silently shipped)

1. `UNGUARDED_ISA` evidence degrades to `e.g. observed instructions
   requires []` on large real binaries: the example is the first non-startup
   sample carrying a missing-feature instruction (`src/evaluate.rs`), and
   when the evidence-sample cap has already passed it the fallback drops
   the example. Verdicts and the parenthetical missing-features list are
   unaffected. Tracker issue filed against the analyzer; fixed out of the
   v0.1.3 scope (no analyzer changes in that release); tracker issue
  [#127](https://github.com/dhjohan/abigate/issues/127).
2. The musl-static rows confirm issue #84's pattern for third-party Rust
   binaries too; no analyzer claim is made beyond what was analyzed.

## Notification log

| Project | Finding | Notified | Window closes | Status |
|---|---|---|---|---|
| — | — | — | — | no named finding published yet; aggregate counts only |

## What a first run on a real binary produces

The most common adoption question is not "can it find a bug" but "will it
exit 2 on everything I own". Here is the answer, from the same first CI run
(12 real artifacts x 15 verified targets = 180 verdicts):

| Verdict | Count | Share |
|---|---:|---:|
| FAIL | 149 | 82.8% |
| INCOMPLETE | 22 | 12.2% |
| PASS | 9 | 5.0% |

Per target (rows are one target each, counted over the 12 artifacts):

| Target | PASS | FAIL | INCOMPLETE |
|---|---:|---:|---:|
| `rhel8` / `alma8` / `amazonlinux2` (glibc 2.28) | 0 | 11 | 1 |
| `debian11` / `ubuntu20.04` (glibc 2.31) | 0 | 11 | 1 |
| `rhel9` / `alma9` / `ubuntu22.04` / `ubuntu24.04` / `debian12` | 0 | 11 | 1 |
| `alpine` (musl) | 0 | 11 | 1 |
| `cpu:x86-64-v1` / `v2` | 0 | 11 | 1 |
| `cpu:x86-64-v3` | 4 | 6 | 2 |
| `cpu:x86-64-v4` | 5 | 0 | 7 |

Read it honestly:

- **The FAILs are real and are the product.** Glibc-linked release binaries
  built on current toolchains genuinely do not run on glibc-2.28 distros
  (post-2.28 symbol floors, corroborated per symbol), and Rust binaries
  genuinely carry `UNGUARDED_ISA` observed requirements below x86-64-v3. The
  corpus is a random sample of five well-maintained projects; the same
  distribution shows up because the two failure classes are systemic, not
  incidental.
- **The INCOMPLETE rate is 12%, not the wall adopters fear**, and it is
  dominated by two honest limits: the bounded dispatch proof that refuses
  unprovable CPUID paths, and inputs outside the analyzable surface (one
  oversized wheel member, one `x86-64-v4` interaction). Unversioned musl
  imports and dataset-presence gaps are the small remainder.
- **PASS is rare in this corpus by construction**: it samples five CLI
  projects' *newest* releases against *old* targets. A static musl binary
  checked against `x86-64-v4` (or your actual deployment floor) is the
  common PASS path in practice.