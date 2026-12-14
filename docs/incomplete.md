# Reading an INCOMPLETE

`INCOMPLETE` is abigate's answer when it cannot prove that an artifact is
compatible with a target. It is not a soft pass, it never rounds up to `PASS`,
and in the default strict mode it exits `2`, so a pipeline cannot merge it into
green by accident. This page explains how to read one and how to adopt the gate
without weakening that rule.

If `INCOMPLETE` is caused by a bug rather than an honest limit, use the
[INCOMPLETE issue form](https://github.com/dhjohan/abigate/issues/new?template=incomplete_report.yml).
A false `PASS` is a security issue: see [SECURITY.md](../SECURITY.md).

## Start with what was proven

Every report says what the analysis actually did before it lists what it could
not decide.

- The **scorecard root cause** names the first reason a target is incomplete,
  for example a symbol missing from the availability dataset.
- The **findings** list every class (`AnalysisLimit`, `UnknownDispatch`,
  `ResourceLimit`, ...), with a stable rule ID, severity, and evidence.
- The **coverage** lines are the scope of the analysis: executable bytes,
  decoded bytes, uncovered bytes, unknown instructions, recovered functions,
  unresolved indirect edges, and the archive, image, or dependency notes.

Read those three in order. A target can be `INCOMPLETE` while every decoded
byte was decoded cleanly; the unknown is the point, not a parser failure.

## Find the cause

| Report says | Meaning | Usual next step |
|---|---|---|
| `AnalysisLimit` (`abigate.analysis-limit`) | The analysis stopped short: undecodable bytes, a capped section or function, an unsupported version namespace, or a symbol outside the cited upstream inventories. | Check the evidence text; narrow the artifact if a cap was hit; report a symbol-coverage gap. |
| `ResourceLimit` (`abigate.resource-limit`) | A deterministic cap or the `--deadline-seconds` budget ran out. | Narrow the input, or raise the deadline when the artifact is genuinely large. |
| `UnknownDispatch` (`abigate.unknown-dispatch`) | A CPUID/XGETBV/IFUNC idiom was found, and guarded execution could not be proven. | Audit the site, then use a scoped acknowledgment; otherwise keep the `INCOMPLETE`. |
| `UnresolvedDependency` (`abigate.unresolved-dependency`) | A package's `DT_NEEDED` is not present in the artifact, cannot be resolved through its runpath, and is not part of the target's modeled runtime. | Ship the dependency in the package, check the runpath layout, or pick a target whose runtime provides it. |
| `UnsupportedRunpathToken` (`abigate.unsupported-runpath-token`) | The runpath uses a token abigate cannot expand on this architecture. | Use a supported `$ORIGIN`, `$LIB`, or `${PLATFORM}` layout. |
| `UnsupportedInput` (`abigate.unsupported-input`) | The input is outside the supported analysis: a non-x86 ELF (AArch64 is v0.3 scope), an unknown container layout, or similar. | Check the honest-limits section; AArch64 artifacts are `INCOMPLETE` by design today. |
| A provisional target | The target profile's ABI numbers are not yet verified against a recorded source, so the evaluator refuses to trust them. | Pick a verified target, or wait for the profile to be verified. `python scripts/verify_dataset_provenance.py` lists verified and provisional profiles. |
| Unversioned musl imports | Musl does not carry the versioned-symbol model glibc does; some presence questions stay unanswered. | Read the evidence; this is a structural limit, not a pass. |

`SAFE_DISPATCHED` and `BUNDLED_DEPENDENCY` are informational. They explain what
the analysis found and never change a verdict.

## Three ways to adopt the gate

### 1. Visibility first: `--allow-incomplete`

```sh
abigate check ./dist/myapp.tar.gz --target rhel8 --allow-incomplete
```

The report still says `INCOMPLETE` and lists every finding; only the exit code
becomes `0`. Malformed input and configuration errors still exit `2`, so this
cannot turn a broken artifact into a pass. Use it while you work through the
list, not as a permanent setting.

### 2. Audit one dispatch site: `[[acknowledged_incomplete]]`

Dispatch is the main reason portable binaries (anything using `memchr`,
OpenSSL, or Rust std) come back `INCOMPLETE`. If you audited that specific
guard, acknowledge exactly that site:

```toml
[[acknowledged_incomplete]]
id = "ack-cpuid-dispatch"
rule = "abigate.unknown-dispatch"
object = "app/bin/app.elf"
function = "resolver"          # optional, narrows further
reason = "CPUID dispatch is guarded by an audited runtime check"
```

The finding stays in the report with `acknowledged` set, the verdict stays
`INCOMPLETE`, and only that site's exit-`2` gate is suppressed. Every other
unknown still exits `2`. `object` matches the normalized member path, and `**`
spans segments.

### 3. Waive a concrete violation, never an uncertainty

Waivers exist for real violations you have decided to accept, not for unknowns:

```toml
[[waiver]]
id = "w-isoc23-native"
rule = "abigate.missing-symbol-version"
object = "app/bin/app.elf"
symbol = "__isoc23_strtol@GLIBC_2.38"
reason = "RHEL 8 backport of __isoc23_strtol is present in the base image"
```

Only these classes are waivable: `declared-isa-unsupported`,
`startup-isa-unsupported`, `unguarded-isa`, `missing-symbol-version`,
`glibc-private-symbol`, `linkage-policy-violation`, and `package-tag-mismatch`.
`analysis-limit`, `resource-limit`, and `unsupported-input` can never be
waived, and `unknown-dispatch` can only be acknowledged. This is what keeps
`INCOMPLETE` meaningful. A waived violation stays visible in the report and the
target is shown as `PASS_WITH_WAIVERS`.

Add `--strict-waivers` in CI so a waiver or acknowledgment that no longer
matches a finding becomes an exit-`2` error instead of silently rotting.

## Reading the coverage line

```text
coverage: executable 10 B; decoded 10 B; uncovered 0 B; unknown instructions 0; functions 0; unresolved indirect edges 0
coverage: note: ... DT_NEEDED libhelper.so.1 resolved to bundled member via $ORIGIN (app/lib/libhelper.so.1)
```

- **executable / decoded / uncovered** — how much executable section data was
  found and decoded. Uncovered bytes are not automatically unknowns; the notes
  say how they were handled.
- **unknown instructions** — bytes the decoder or the CPU mapping did not
  recognize. Any nonzero count is treated as an unknown, never as a pass.
- **functions recovered / total** — `.eh_frame` or symbol-table recovery.
  Zero recovered functions on a stripped binary is normal and noted.
- **unresolved indirect edges** — indirect control flow the conservative
  analysis did not follow. These can block dispatch proofs.
- **archive entries / ELF objects, image layers / files / whiteouts** — the
  structural coverage of the package or image, with per-object and per-layer
  notes.

## When `INCOMPLETE` is the wrong answer

- A real incompatibility reported as `PASS`: that is security-relevant, use
  [SECURITY.md](../SECURITY.md).
- An `INCOMPLETE` you believe is wrong, or an analysis limit that blocks a
  real release: use the [INCOMPLETE issue form](https://github.com/dhjohan/abigate/issues/new?template=incomplete_report.yml)
  with the command and the JSON report.
