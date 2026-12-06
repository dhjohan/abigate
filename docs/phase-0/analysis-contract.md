# Analysis Contract — Frozen for Phase 0

## Purpose

abigate statically inspects a release artifact and reports whether it can run on explicit Linux CPU/runtime targets. It must never execute, load, emulate, or otherwise run the artifact as part of analysis.

## Core invariants

1. **Explicit targets.** A verdict is always relative to one or more requested targets. abigate must not infer a target from the machine that happens to run the command.
2. **Evidence-backed findings.** Every non-pass finding must identify the artifact path, native object, location, requirement, and reason.
3. **No silent unknowns.** Unsupported formats, architectures, functions, instructions, dispatch idioms, or dependencies produce `INCOMPLETE`, never a silent `PASS`.
4. **Deterministic output.** Same input, policy, tool version, and dataset produce the same ordered findings and verdicts. Do not include wall-clock timestamps in deterministic output.
5. **Untrusted input.** All archive, ELF, image, and package data is untrusted. Parsing must be bounded by explicit resource limits and must not panic on malformed input.
6. **Magic over filename.** Native objects are discovered by ELF magic, not by trusting extensions such as `.so` or `.node`.
7. **Provenance over convenience.** A finding inside an archive, wheel, or image must retain the full logical path, including image/layer information where applicable.
8. **Narrow waivers only.** A waiver can suppress a precisely matched finding, but the finding remains visible as waived. Blanket “ignore ISA” waivers are not allowed.

## Verdicts

| Verdict | Meaning |
|---|---|
| `PASS` | Analysis completed for all in-scope objects and found no unwaived compatibility violation. |
| `FAIL` | At least one concrete, unwaived compatibility violation was found. |
| `INCOMPLETE` | Analysis could not establish safety: unsupported input/construct, insufficient coverage, unresolved dependency, malformed data, resource limit, or timeout. |
| `PASS_WITH_WAIVERS` | Display form of `PASS` when one or more findings were explicitly waived. |

An artifact with both a known violation and unknown coverage is `FAIL`; the unknown coverage is still reported.

## CPU requirement model

CPU analysis must keep these values separate:

- **Declared requirement:** GNU properties, wheel variant declarations, and similar package metadata.
- **Observed requirement:** all decoded instructions, including optimized implementations selected by dispatch.
- **Effective unguarded requirement:** instructions not proven safe by a recognized dispatch guard or startup policy.

Store architecture requirements as feature sets, not only as a single level string. Derive display levels such as `x86-64-v3` from the feature set. Do not collapse unrelated CPU features into a level without preserving the underlying set.

A small, explicitly enumerated set of CPU features imposes no requirement and is therefore neither mapped to a level feature nor reported as `ANALYSIS_LIMIT`: features present on every x86-64 CPU, and features that iced-x86 reports only for instructions that are documented NOPs on CPUs lacking them (currently `CET_IBT`, via `endbr64`/`endbr32`; see the `NO_REQUIREMENT_FEATURES` addendum in `docs/phase-0/dependency-decisions.md`). This is a reasoned classification, not a silent drop, so it does not weaken the "No silent unknowns" invariant (3): any CPU feature outside the curated mapping *and* outside that enumerated set still forces `INCOMPLETE`. It is a compatibility statement only and carries no security claim.

## Finding classes

Use stable machine-readable classes, initially:

- `DECLARED_ISA_UNSUPPORTED`
- `MISSING_SYMBOL_VERSION`
- `STARTUP_ISA_UNSUPPORTED`
- `UNGUARDED_ISA`
- `SAFE_DISPATCHED` — informational evidence, not a violation.
- `UNKNOWN_DISPATCH`
- `LINKAGE_POLICY_VIOLATION`
- `PACKAGE_TAG_MISMATCH`
- `UNSUPPORTED_INPUT`
- `ANALYSIS_LIMIT`
- `RESOURCE_LIMIT`

`STARTUP_ISA_UNSUPPORTED` is reserved for unsupported instructions reachable from entry/initialization code. An unsupported instruction in an ordinary function is `UNGUARDED_ISA`; abigate must not claim that it certainly executes.

## Safety wording

Static analysis cannot prove universal runtime safety. Reports must say:

- “incompatible with target” for concrete loader/ABI/ISA requirements;
- “may fault if executed” for unguarded instructions outside proven startup paths;
- “safe dispatched” only for recognized and proven dispatch patterns;
- “analysis incomplete” when coverage or proof is insufficient.

Do not use “certain SIGILL” for arbitrary unguarded functions.

## Core data shapes

These shapes define the semantics; Phase 1 turns them into Rust types.

```text
TargetProfile {
  id: string,                 // e.g. "rhel8-x86_64", "cpu:x86-64-v2"
  architecture: string,       // "x86_64" | "aarch64" | ...
  cpu: CpuBaseline,
  abi: AbiBaseline,
  dataset_version: string,
  provenance: string
}

CpuBaseline {
  id: string,                 // "x86-64-v1", "x86-64-v3", ...
  features: set<string>
}

AbiBaseline {
  kind: "glibc" | "musl" | "unknown",
  provided_symbol_versions: map<soname, map<namespace, set<version>>>,
  maximum_versions: map<namespace, version>   // display/summary only
}

Artifact {
  logical_path: string,       // archive/container path
  source: string,             // input file, image, layer digest
  format: string,             // raw-elf, tar, wheel, docker-image, oci-image
  bytes: bounded-stream
}

ElfFacts {
  architecture: string,
  elf_kind: string,
  interpreter: Option<string>,
  needed: [string],
  runpaths: [string],
  declared_isa: CpuRequirement,
  symbol_requirements: [SymbolRequirement],
  executable_regions: [Region],
  function_index: FunctionIndex,
  coverage: AnalysisCoverage
}

SymbolRequirement {
  soname: string,
  namespace: string,          // GLIBC, GLIBCXX, CXXABI, ...
  symbol: string,
  version: string
}

Finding {
  id: stable-rule-id,
  class: FindingClass,
  severity: "violation" | "warning" | "info",
  artifact_path: string,
  object_path: string,
  location: { file_offset, virtual_address, symbol_or_function, section },
  evidence: string,
  requirement: Requirement,
  targets: [target-id],
  waiver: Option<waiver-id>
}

AnalysisCoverage {
  executable_bytes: u64,
  decoded_bytes: u64,
  functions_recovered: u32,
  functions_total_estimate: Option<u32>,
  unresolved_indirect_edges: u32,
  unknown_instructions: u32,
  notes: [string]
}

Report {
  schema_version: "abigate.report/0.1.0-alpha.1",
  tool_version: string,
  dataset_version: string,
  targets: [TargetVerdict],
  artifacts: [ArtifactSummary],
  findings: [Finding],
  coverage: AnalysisCoverage,
  verdict: Verdict
}
```

## What is explicitly not guaranteed

- Full C/C++ ABI compatibility beyond the evaluated versioned symbol sets.
- Full manylinux certification.
- Python C-API or Node ABI compatibility.
- Kernel/syscall compatibility.
- Whole-program reachability or proof that every instruction will or will not execute.
- Compatibility with arbitrary CPU features outside the curated instruction mapping.
