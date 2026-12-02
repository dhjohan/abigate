# Feature map

External capability matrix plus current-state internal ownership. Phase history lives in `docs/phase-*/README.md`; living status lives in `WORKFLOW_STATE.md`.

## Capability matrix

The current external surface is the `check` command for raw x86-64 ELF artifacts. In a local checkout, substitute `cargo run --` for `abigate`. Phase 0 describes future options such as `--policy`, `--sarif`, and `--html`; they are not current capabilities and are listed under “Not implemented yet”.

| Feature | How Users/Callers Reach It | What Proves It Works |
|---|---|---|
| Raw-ELF compatibility verdict | `abigate check <raw-elf> --target <target>` | Report contains one `PASS`, `FAIL`, or `INCOMPLETE` verdict per target; exit is `0` for pass, `1` for unwaived violation, `2` for strict incomplete/invalid input. |
| Human and JSON reporting | `abigate check <raw-elf> --target <target> --format human` or `--format json` | Human stdout contains per-target status and root causes; JSON stdout is valid JSON with `targets`, `artifacts`, `findings`, `coverage`, and `verdict`. |
| Deterministic output | Run the same `--format json` command twice | The two JSON outputs are byte-identical; target/artifact findings are sorted and deduplicated. |
| Persisted JSON report | `abigate check <raw-elf> --target <target> --json report.json` | `report.json` exists, parses as JSON, and matches JSON stdout ignoring the stdout trailing newline. |
| Multiple artifacts and targets | `abigate check <artifact-a> <artifact-b> --target <target-a>,<target-b>` | Every artifact and resolved target appears in the report; each finding lists every affected target ID. |
| ABI loader and glibc symbol compatibility | `abigate check <dynamic-elf> --target <os-target>` | glibc/musl loader mismatch produces `LINKAGE_POLICY_VIOLATION`; missing symbol versions produce `MISSING_SYMBOL_VERSION`; `GLIBC_PRIVATE` is handled separately. |
| Declared CPU ISA requirement | `abigate check <gnu-property-elf> --target <cpu-or-os-target>` | Declared-level mismatch produces `DECLARED_ISA_UNSUPPORTED` with required features and the target baseline. |
| Observed CPU ISA requirement | `abigate check <x86-64-elf> --target <target>` | Unsupported instructions outside startup paths produce `UNGUARDED_ISA` with instruction-level evidence and the "may fault if executed" wording. |
| Startup-path classification | `abigate check <elf-with-entry-init_array-init-or-eh_frame> --target <target>` | Startup-reachable unsupported instructions produce `STARTUP_ISA_UNSUPPORTED`; ordinary functions do not get this stronger class. |
| Conservative dispatch reporting | `abigate check <elf-with-cpuid-xgetbv-or-ifunc> --target <target>` | CPUID/XGETBV or IFUNC dispatch idioms produce `UNKNOWN_DISPATCH`; no unproven `SAFE_DISPATCHED` verdict is emitted. |
| Static-linkage policy | `abigate check <elf> --target <target> --require-static` | A dynamically linked raw ELF produces `LINKAGE_POLICY_VIOLATION` and exit `1`; a static ELF can still pass. |
| CPU baseline override | `abigate check <elf> --target <os-target> --cpu x86-64-v3` | The OS target report shows `x86-64-v3` and verdicts reflect that baseline; CPU-only targets keep their own baseline and ignore `--cpu`. |
| Unsupported input and incomplete analysis | `abigate check <non-elf-or-unsupported-architecture> --target <target>` | Verdict is `INCOMPLETE`; unsupported constructs appear as `UNSUPPORTED_INPUT` or `ANALYSIS_LIMIT`; strict exit is `2`, or `0` with `--allow-incomplete`. |
| Malformed, missing, or oversize input | `abigate check <missing-or-malformed-artifact> --target <target>` | stdout has no report, stderr contains a controlled diagnostic, exit is `2`, and `--allow-incomplete` does not turn malformed data into a pass. |
| CLI diagnostics | Invalid command, missing artifact, unknown target, or invalid `--format` | stdout has no report, stderr contains usage/diagnostic output, and exit code is `2`. |

These conditions are illustrative of observable proof. Automated proof lives in the test files listed below.

## Runtime verification examples

- `cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8` expects `PASS`, exit `0`.
- `cargo run -- check fixtures/phase2/dynamic_glibc_2_38.elf --target rhel8,ubuntu24.04` expects `FAIL` for RHEL 8 and `PASS` for Ubuntu 24.04; overall exit `1`.
- `cargo run -- check fixtures/phase2/not_elf.bin --target rhel8` expects `INCOMPLETE`, strict exit `2`; `--allow-incomplete` makes the same case exit `0`.
- `cargo run -- check fixtures/phase2/dynamic_glibc_2_28.elf --target rhel8 --require-static` expects `LINKAGE_POLICY_VIOLATION` and exit `1`.
- `cargo run -- check fixtures/phase2/truncated.elf --target rhel8 --allow-incomplete` expects a controlled malformed-ELF error and exit `2`.

## Module ownership and boundaries

- `src/main.rs` process entry only.
- `src/lib.rs` crate root and public module surface.
- `src/analyze.rs` artifact-analysis orchestration: parse, inspect, then scan when supported.
- `src/cli.rs` CLI parsing, artifact validation, report emission, exit-code mapping.
- `src/report.rs` human-readable report rendering.
- `src/input.rs` bounded file input, magic-byte classification, scan caps, controlled oversized/missing/malformed reads.
- `src/error.rs` controlled `AppError` values and exit codes.
- `src/elf.rs` ELF parsing plus ABI, linkage, imports, IFUNC, and declared-ISA facts.
- `src/scan.rs` bounded instruction scanning, function/startup classification, call edges, dispatch evidence.
- `src/cpu.rs` curated x86-64 CPUID feature mapping and level model.
- `src/ehframe.rs` `.eh_frame` FDE recovery with caps and controlled malformed-input handling.
- `src/evaluate.rs` policy evaluation, findings, per-target verdicts, coverage.
- `src/model.rs` report, finding, requirement, location, and coverage contracts.
- `src/targets.rs` embedded target dataset schema, validation, lookup, and resolution.
- `scripts/check.py` unified verification gate.
- `tests/`, `fixtures/`, `data/targets/`, and `spikes/` are test, fixture, dataset, and dependency-proof support.

Boundaries:

- `analyze.rs` orchestrates the current artifact pipeline. It is the only caller that sequences parse, inspect, and scan.
- `elf.rs` does not invoke instruction scanning; it returns facts and the caller decides whether to scan.
- `evaluate.rs` consumes contracts and analyzed artifacts; it does not parse artifacts itself.
- `cli.rs` and `report.rs` are interface/output layers; they do not implement analysis.
- `model.rs` and `targets.rs` are shared contracts/data and must not import feature internals.
- Feature modules may use `error.rs` and bounded input contracts, but must not orchestrate other feature modules.

## Contracts

- `docs/phase-0/analysis-contract.md` authoritative analysis semantics.
- `docs/phase-0/output-contract.md` authoritative CLI/output/JSON contract, including not-yet-implemented future outputs.
- `docs/phase-0/target-model.md` authoritative target model.

## Domain-sensitive rules

- Keep `Verdict`, `FindingClass`, and report schema stable unless a contract change is documented.
- Findings must include artifact path, object path, evidence, requirement when applicable, and affected target IDs.
- Waived findings remain visible; waivers must be narrow and auditable.
- CPU analysis must distinguish declared, observed, and effective unguarded requirements.
- Ordinary unguarded instructions are reported as "may fault if executed"; only startup-reachable unsupported instructions get the stronger wording.
- Handle `GLIBC_PRIVATE` separately from normal `GLIBC` version lookup.
- Do not evaluate musl targets with glibc symbol-version sets.
- Avoid `unwrap`/`expect` on untrusted input paths; return `AppError` with exit code 2.
- Keep stdout clean: human output or JSON only; diagnostics go to stderr.

## Tests and verification coverage

- `tests/cli.rs`: CLI exit codes, output formats, JSON file output, target deduplication, and byte-identical JSON.
- `tests/phase2.rs`: raw-ELF ABI, loader and versioned-symbol checks, unsupported architecture, bounded/malformed input, and `--require-static`.
- `tests/phase3.rs`: observed instruction requirements, CPUID mapping, and scan limits.
- `tests/phase4.rs`: function recovery, startup classification, and malformed unwind data.
- `tests/phase5.rs`: call edges, transitive startup reachability, and conservative dispatch findings.
- `fixtures/phase2/` raw ELF fixtures.
- `fixtures/phase3/` linear-scan fixtures.
- `fixtures/phase4/` recovery/startup fixtures.
- `fixtures/phase5/` call-edge and dispatch fixtures.
- Regenerate fixtures with the committed `python fixtures/phaseN/make_elf_fixtures.py` scripts; commit generated `.elf` files that tests depend on.

## Not implemented yet

- tar/gz/zst/zip archives and `$ORIGIN` bundled dependency resolution
- Python wheels and Node native packages
- Docker/OCI images
- `.abigate.toml` policy files and waivers
- SARIF/HTML reports
- proven `SAFE_DISPATCHED` guard recognition
- AArch64 and Go `.gopclntab`
