# Output and CLI Contract — Frozen for Phase 0

## CLI shape

```sh
abigate check <artifact>... \
  --target <target>... \
  [--cpu <cpu-baseline>] \
  [--policy <path>] \
  [--format human|json] \
  [--json <path>] \
  [--sarif <path>] \
  [--html <path>] \
  [--allow-incomplete]
```

Rules:

- `--target` is required unless `.abigate.toml` supplies defaults.
- `--target` accepts OS profiles and CPU-only profiles.
- `--cpu` overrides the CPU baseline for OS targets; it does not change their ABI profile.
- Unknown targets, invalid policy, missing files, and unsupported required formats are errors.
- Human output goes to stdout; diagnostics go to stderr. Machine-readable output must be the only content on its selected stdout/stream.

## Artifact and object paths

One input is either a single native object or an archive package (tar, tar.gz,
tar.zst, zip — detected by magic bytes, never by filename). For packages the
report keeps full provenance:

- `artifacts[]` has one row for the package itself (`format` is the archive
  format, `source` is the command-line path) and one row per ELF object inside
  it (`logical_path` is the member path, `source` is the package path).
- `findings[].artifact_path` names the input; `findings[].object_path` names
  the ELF object inside it, or the artifact path for single-object inputs.
- `coverage` adds optional `archive_entries` and `archive_elf_objects`.

A package with no ELF object reports `INCOMPLETE`; a member that cannot be
parsed is a controlled exit-`2` error naming the member.

Additive in Phase 8 for container images (`docker-image`, `oci-image`):
`findings[].layer` names the layer an object survives in
(`sha256:<digest> [2/3]`, `l1/layer.tar [1/1]`, or `<repo-tag> :: <layer>` in
multi-image archives), and `coverage` adds optional `image_layers`,
`image_files`, and `image_whiteouts` describing the resolved final filesystem.
Object paths inside an image are final-filesystem paths, so members removed by
whiteouts never appear.

## Exit codes

| Exit code | Meaning |
|---:|---|
| `0` | `PASS`, or explicitly allowed `INCOMPLETE`/waived findings. |
| `1` | At least one unwaived compatibility violation; overall verdict `FAIL`. |
| `2` | Invalid input/configuration, unsupported required input, malformed data, resource limit, or strict `INCOMPLETE`. |

Precedence when multiple conditions exist:

1. Invalid invocation/input/configuration → `2`.
2. Any unwaived violation → `1`.
3. Strict incomplete analysis → `2`.
4. Otherwise → `0`.

`--allow-incomplete` changes condition 3 to `0`, but the report must still contain `INCOMPLETE` coverage and warnings.

## Human scorecard

Default human output is a compact table with one row per target:

```text
Target        CPU required / baseline   Runtime required / provided   Status       Root cause
rhel8-x86_64  x86-64-v3 > v1            GLIBC_2.38 > 2.28             FAIL         libc.so.6: symbol@GLIBC_2.38
cpu:x86-64-v2 x86-64-v3 > v2            -                             FAIL         .text+0x14280: vpbroadcastb
```

Statuses are `PASS`, `FAIL`, `INCOMPLETE`, and `PASS_WITH_WAIVERS`. Guarded instructions may be summarized as informational evidence, for example `observed x86-64-v3; effective baseline x86-64-v1`.

## JSON contract

Top-level JSON object:

```json
{
  "schema_version": "abigate.report/0.1.0-alpha.1",
  "tool_version": "0.1.0-alpha.1",
  "dataset_version": "2026-11-28.1",
  "policy": {"path": ".abigate.toml", "allow_incomplete": false, "require_static": false},
  "targets": [],
  "artifacts": [],
  "findings": [],
  "coverage": {},
  "verdict": "PASS"
}
```

Rules:

- `schema_version` is frozen separately from tool version.
- `policy.require_static` echoes the `--require-static` CLI flag (additive field introduced with the Phase 2 static-policy flag).
- All arrays are deterministically sorted by stable keys.
- No wall-clock timestamp is emitted by default.
- `findings[].targets` lists every affected target; findings are not duplicated per target.
- Exception: a target-scoped waiver splits one finding into a waived group per applied waiver plus one unwaived group, so a waiver can never suppress a target it does not name. Each group lists only its own targets.
- Human and HTML finding rows restate `targets` only for such split findings; a report without a split keeps its existing row format byte-for-byte.
- Waived findings remain in `findings` with `waiver` populated.
- JSON must be UTF-8 and stable across repeated runs.

## SARIF contract

- Emit SARIF 2.1.0.
- One `run` per invocation.
- Stable rule IDs from `Finding.class`.
- Locations must use artifact-relative URI plus physical location where possible.
- Include tool, schema, and dataset versions in `run.properties`.
- Waived findings use result level `warning` or `note`; violations use `error`; incomplete analysis uses `warning` unless converted to an error by policy.

## HTML contract

- One self-contained HTML file.
- No external JavaScript, CSS, fonts, images, or network requests.
- Same verdicts and findings as JSON.
- Suitable for upload as a CI artifact.

## Determinism requirements

Given identical bytes, policy, CLI flags, tool build, and dataset:

- Finding order is stable.
- JSON serialization is byte-stable.
- Verdict and exit code are stable.
- Hashing/deduplication must not depend on filesystem iteration order.
