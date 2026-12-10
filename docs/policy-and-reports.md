# Phase 9 — Policy files, waivers, and machine-readable reports

Phase 9 adds release-gate policy on top of the Phase 8 analysis engine: a
`.abigate.toml` configuration file, narrow waivers and scoped
acknowledgments, and SARIF 2.1.0 / self-contained HTML report output.

Nothing about the analysis itself changes: Phase 9 decides *how findings are
interpreted and reported*, never whether an instruction or symbol was actually
found. The core invariants still hold — no silent unknowns, deterministic
output, evidence-backed findings, and narrow waivers only.

## Policy files

`abigate check ...` discovers `.abigate.toml` in the **current working
directory only** (never a parent directory, so a monorepo or CI runner cannot
silently inherit an unrelated policy). `--policy <path>` loads an explicit
file instead, `--no-policy` disables discovery entirely, and combining the two
is a configuration error. A discovered or explicit file that is unreadable,
over the 64 KiB policy bound, not UTF-8, or invalid is a **controlled exit-2
error**, never silently ignored.

```toml
targets = ["rhel8-x86_64"]      # default targets; --target replaces, never appends
allow_incomplete = false        # CLI flag adds to this opt-in; it cannot subtract
require_static = false          # same precedence
format = "json"                 # optional default for --format

[[waiver]]
id = "w-isoc23-native"          # unique across waivers and acknowledgments
rule = "abigate.missing-symbol-version"   # a stable rule ID from the report
object = "wheelpkg/_native.so"  # required discriminator
symbol = "__isoc23_strtol@GLIBC_2.38"     # second discriminator for symbol rules
reason = "RHEL 8 backport of __isoc23_strtol is present in our base image"
```

Precedence, exactly: CLI `--target` **replaces** policy targets (not append);
`--cpu` and `--format` likewise. `--allow-incomplete` and `--require-static`
are opt-ins that the policy can also set; either source enables them.

The report echoes what was loaded for auditability, and CI logs are
tamper-evident because the policy digest is recorded:

```json
"policy": {
  "path": ".abigate.toml",
  "sha256": "5ccc3960…",
  "allow_incomplete": false,
  "require_static": false,
  "waivers":     {"total": 3, "applied": 3, "unused": []},
  "acknowledgments": {"total": 1, "applied": 1}
}
```

Unmatched entries are **reported**, not dropped: they appear in `unused` and a
human-output line. `--strict-waivers` turns any unused waiver or
acknowledgment into an exit-2 configuration error, for repositories that want
policy files to track the artifact exactly.

## Waivers

A waiver suppresses exactly one finding class for one precisely identified
site. Blanket suppression is impossible **by construction**, not by
convention: per-class required discriminators are validated when the file is
parsed.

| Class | Rule ID | Waivable | Required keys |
|---|---|---|---|
| `DECLARED_ISA_UNSUPPORTED` | `abigate.declared-isa-unsupported` | yes | `object` + `feature` |
| `STARTUP_ISA_UNSUPPORTED` | `abigate.startup-isa-unsupported` | yes | `object` + `feature` |
| `UNGUARDED_ISA` | `abigate.unguarded-isa` | yes | `object` + `feature` |
| `MISSING_SYMBOL_VERSION` | `abigate.missing-symbol-version` | yes | `object` + `symbol` |
| `GLIBC_PRIVATE_SYMBOL` | `abigate.glibc-private-symbol` | yes | `object` + `symbol` |
| `LINKAGE_POLICY_VIOLATION` | `abigate.linkage-policy-violation` | yes | `object` |
| `PACKAGE_TAG_MISMATCH` | `abigate.package-tag-mismatch` | yes | `object` |
| `UNKNOWN_DISPATCH` | `abigate.unknown-dispatch` | no | acknowledge only |
| `UNRESOLVED_DEPENDENCY` | `abigate.unresolved-dependency` | no | — |
| `UNSUPPORTED_RUNPATH_TOKEN` | `abigate.unsupported-runpath-token` | no | — |
| `ANALYSIS_LIMIT` | `abigate.analysis-limit` | no | — |
| `RESOURCE_LIMIT` | `abigate.resource-limit` | no | — |
| `UNSUPPORTED_INPUT` | `abigate.unsupported-input` | no | — |
| `SAFE_DISPATCHED` | `abigate.safe-dispatched` | n/a (info) | — |
| `BUNDLED_DEPENDENCY` | `abigate.bundled-dependency` | n/a (info) | — |

Notes that matter when writing waivers:

- **Uncertainty is never waivable.** `ANALYSIS_LIMIT`, `RESOURCE_LIMIT`, and
  `UNSUPPORTED_INPUT` describe *unknowns*; a config file can never turn one
  into a pass.
- **A raw ELF's unresolved `DT_NEEDED` is `ANALYSIS_LIMIT`**, while a
  *package's* unresolved `DT_NEEDED` is `UNRESOLVED_DEPENDENCY` (see
  `src/evaluate.rs`); waiver authors must not assume one rule covers both.
- `GLIBC_PRIVATE` has its own rule (`abigate.glibc-private-symbol`) rather
  than folding into `MISSING_SYMBOL_VERSION`.
- `symbol` is the bare symbol for unversioned requirements and
  `symbol@VERSION` (or `symbol@GLIBC_2.38` in the raw spelling) for versioned
  ones.
- `object` matches the normalized member path (`wheelpkg/_native.so`,
  `pkg-1.0.dist-info/WHEEL`, `package.json`, or an image's surviving
  final-filesystem path) — never a layer digest, which changes on every
  rebuild. `artifact` additionally restricts to one input file.
- Path patterns accept `*` (within one segment) and `**` (across segments);
  bare `*`-only patterns are rejected unless `symbol` or `feature` is also
  named. Backslashes are normalized to `/`, so patterns authored on Linux
  match Windows-spelled paths.
- `targets` restricts a waiver to the named targets. When a finding affects
  several targets, the report keeps one waived group per applied waiver plus
  an unwaived group for the remaining targets, so a waiver reviewed for one
  distro never suppresses another distro's verdict. The human and HTML
  findings rows name each split group's targets for exactly this case; every
  other row is unchanged.
- Every waiver needs a non-empty `reason`, so a policy file is
  self-documenting in PR review.
- A waiver naming a target that was not resolved for this run is an
  exit-2 configuration error.

Applied waivers keep the finding **visible**: it stays in `findings` with its
`waiver` id, the target verdict is recomputed as if the violation were absent,
and the human scorecard shows `PASS_WITH_WAIVERS`.

## Scoped acknowledgments

Real-world portable binaries (anything using `memchr`, OpenSSL, Rust std, or
similar) emit `UNKNOWN_DISPATCH` — an honest `INCOMPLETE`, exit `2`. Making
that class waivable would let a config file suppress uncertainty; making CI
pass `--allow-incomplete` globally would blind it to *every* analysis limit.
The middle ground is a scoped acknowledgment:

```toml
[[acknowledged_incomplete]]
id = "ack-cpuid-dispatch"
rule = "abigate.unknown-dispatch"   # the only rule this block accepts
object = "**/cpuid_dispatch.elf"    # required, with optional `function`
reason = "CPUID dispatch idiom audited; guarded at runtime by the verified check"
```

Behavior: the finding stays in the report with `acknowledged` set, the report
verdict stays `INCOMPLETE` — never a synthetic PASS — and only the exit-2
gate for that exact site is suppressed. Any *other* `UNKNOWN_DISPATCH`,
`ANALYSIS_LIMIT`, or `RESOURCE_LIMIT` still exits `2`. No other class can be
acknowledged.

## The TOML subset

The parser is two layers. The **grammar layer** accepts everyday TOML 1.0 —
tables, `[[arrays of tables]]`, inline tables, dotted keys, all four string
forms with escapes and line-ending backslashes, multi-line arrays with
comments, booleans, and signed decimal integers. The **schema layer** maps the
parsed tree into the policy shape and rejects unknown keys.

 Constructs outside the documented subset are rejected, each with a diagnostic
naming the boundary and the supported spelling (line and column included):

| Construct | Message excerpt |
|---|---|
| `1.5`, `inf`, `nan` | `floats are outside the supported TOML subset; quote as a string if you mean text` |
| `0xff`, `0o755`, `0b101` | `non-decimal integers (…) are outside the supported TOML subset` |
| `2027-06-01`, `07:32:00` | `unquoted TOML datetimes (…) are outside the supported subset; quote as "2027-06-01"` |
| table re-opening | `table [x] is re-opened; define each table once` |
| duplicate key | `duplicate key "…"` |
| unknown policy key | `unknown policy key "…"; expected one of targets, allow_incomplete, …` |
| unknown waiver key | `unknown waiver key "…"; expected one of id, rule, reason, …` |
| blanket waiver | `waiver … for rule … requires both "object" and "feature" to stay narrow` |
| bare `*` object pattern | `object pattern * matches every path; add a symbol or feature so the waiver stays narrow` |
| uncertain rule | `waiver …: rule … cannot be waived; only concrete compatibility violations are waivable` |
| waiver of a non-dispatch rule via `[[acknowledged_incomplete]]` | `only abigate.unknown-dispatch can be acknowledged; …` |

`scripts/check_policy_parity.py` (part of `python scripts/check.py`) proves the
subset is a *true* TOML subset rather than a divergent dialect: every accepted
`fixtures/phase9/*.toml` policy must parse to the same structure under the Rust
parser and under Python's `tomllib` plus the policy schema mapping, and every
rejected policy fixture must be rejected. The gate distinguishes
grammar-level rejects (both parsers reject) from policy-schema rejects (valid
TOML, invalid policy) and needs Python 3.11+ for `tomllib`, failing loudly
when it is missing. The parser is hand-rolled on purpose: the runtime
dependency graph stays pure Rust, so `Cargo.toml` is unchanged and MSRV 1.88
is unaffected.

## SARIF output

`--sarif <path>` writes a SARIF 2.1.0 document (`src/sarif.rs`) with the
semantics the frozen output contract requires:

- one `run` per invocation; `tool.driver` names abigate and the tool version;
- stable rule IDs from the finding classes, one `rules[]` entry per distinct
  rule present, each with a short description;
- results in the report's sorted order, with the waiver/acknowledgment state
  in `properties`;
- level mapping: violation → `error`, waived violation → `warning`, warning →
  `warning`, waived or acknowledged warning → `note`, info → `note`;
- locations: artifact-relative object URI plus `region.byteOffset` when the
  finding has a file offset, plus `logicalLocations` for the object and, when
  present, the image layer;
- `run.properties` carries the schema, tool, and dataset versions, the display
  verdict, the policy path and SHA-256, and the exit code.

Directory creation and controlled-error behavior match `--json`; a missing
`--sarif` writes nothing.

## HTML output

`--html <path>` writes a self-contained HTML document (`src/html.rs`):

- one file, one inline `<style>` block, no JavaScript, no external CSS, fonts,
  images, or network requests of any kind, and full HTML escaping of every
  interpolated value in both text and attribute positions (a unit test proves
  a `<script>` payload cannot survive into the page);
- sections mirror the human report's information: header with tool and dataset
  versions plus the policy digest and echo, the scorecard with the same CPU /
  runtime / status (`PASS_WITH_WAIVERS` included) / root-cause semantics, the
  findings table with rule, class, severity, artifact, object, layer,
  evidence, requirement summary, and waiver or acknowledgment id, the same
  coverage counters, and the waiver/acknowledgment accounting;
- deterministic — the report is finalized exactly like the JSON path, and no
  timestamp is emitted, so two runs over the same input are byte-identical;
- suitable for upload as a CI artifact.

## Fixtures and tests

`fixtures/phase9/` holds the committed policy corpus the parity gate and
`tests/phase9.rs` consume: accepted policies (waived wheel, acknowledged
dispatch, strict-mode unused entry, policy format default, a discovery
directory, an evaluation-time bad target) and the invalid corpus under
`invalid/` (datetimes, unknown keys, blanket waivers, uncertain rules, unknown
rule IDs, duplicate keys, empty reasons, mis-scoped acknowledgments, a bad
format, and a malformed discovered policy).

`tests/phase9.rs` covers discovery and CWD-only search, fail-closed malformed
policy handling, explicit `--policy` replacement and `--no-policy` conflict,
policy-supplied defaults and CLI precedence, waived findings exiting zero
while remaining visible (including `PASS_WITH_WAIVERS`), acknowledgments
exiting zero with an `INCOMPLETE` verdict, the same policy without the
acknowledgment still exiting `2`, unused-entry reporting and `--strict-waivers`,
the invalid corpus as controlled errors, SARIF structure, levels, locations,
determinism, and side-channel writing, and HTML self-containment, escaping,
findings/verdict parity with JSON, determinism, and side-channel writing.

## Exit gate

```sh
python scripts/check.py
```

Representative CLI checks:

```sh
abigate check fixtures/phase7/wheelpkg_lie-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl
# FAIL, exit 1 (no policy)

cd fixtures/phase9/discovered
abigate check ../../../fixtures/phase7/wheelpkg_lie-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl
# PASS, exit 0: policy discovered, all three violations waived and still listed

abigate check fixtures/phase5/cpuid_dispatch.elf --target rhel8 --policy fixtures/phase9/cpuid_reviewed.toml
# exit 0 while the report says INCOMPLETE: the dispatch site is acknowledged

abigate check fixtures/phase7/wheelpkg_lie-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl --target rhel8 --sarif out.sarif --html out.html
# exit 1; both side-channel files are written next to the stdout report
```

## Not implemented yet in Phase 9

- A wall-clock analysis deadline (still a Phase 10 release gate; deterministic
  resource caps are unchanged).
- Provenance verification for provisional target-dataset values.
- Real compiler-produced release binaries as qualification fixtures.