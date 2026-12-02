# Feature map

Current-state ownership map. Phase history lives in `docs/phase-*/README.md`; living status lives in `WORKFLOW_STATE.md`.

## Module ownership

- `src/main.rs` process entry only.
- `src/lib.rs` crate root and public module surface.
- `src/analyze.rs` artifact-analysis orchestration: parse, inspect, then scan when supported.
- `src/cli.rs` CLI parsing, artifact validation, report emission, exit-code mapping.
- `src/report.rs` human-readable report rendering.
- `src/input.rs` bounded file input, magic-byte classification, scan caps.
- `src/error.rs` controlled `AppError` values and exit codes.
- `src/elf.rs` ELF parsing plus ABI, linkage, imports, IFUNC, and declared-ISA facts.
- `src/scan.rs` bounded instruction scanning, function/startup classification, call edges, dispatch evidence.
- `src/cpu.rs` curated x86-64 CPUID feature mapping and level model.
- `src/ehframe.rs` `.eh_frame` FDE recovery with caps and controlled malformed-input handling.
- `src/evaluate.rs` policy evaluation, findings, per-target verdicts, coverage.
- `src/model.rs` report, finding, requirement, location, and coverage contracts.
- `src/targets.rs` embedded target dataset schema, validation, lookup, and resolution.
- `scripts/check.py` unified verification gate.
- `tests/` CLI and phase integration tests.
- `fixtures/` synthetic fixtures and generators.
- `data/targets/` generated target dataset and generator.
- `spikes/` Phase 0 dependency proofs only.

## Boundaries

- `analyze.rs` orchestrates the current artifact pipeline. It is the only caller that sequences parse, inspect, and scan.
- `elf.rs` does not invoke instruction scanning; it returns facts and the caller decides whether to scan.
- `evaluate.rs` consumes contracts and analyzed artifacts; it does not parse artifacts itself.
- `cli.rs` and `report.rs` are interface/output layers; they do not implement analysis.
- `model.rs` and `targets.rs` are shared contracts/data and must not import feature internals.
- Feature modules may use `error.rs` and bounded input contracts, but must not orchestrate other feature modules.

## Contracts

- `docs/phase-0/analysis-contract.md` authoritative analysis semantics.
- `docs/phase-0/output-contract.md` authoritative CLI/output/JSON contract.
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

## Tests and fixtures

- `tests/cli.rs` generic CLI, exit codes, output formats, and determinism.
- `tests/phase2.rs` raw-ELF ABI, linkage, loader, and versioned symbol checks.
- `tests/phase3.rs` observed instruction requirements and scan limits.
- `tests/phase4.rs` function recovery, startup classification, and malformed input handling.
- `tests/phase5.rs` call edges, transitive startup reachability, and conservative dispatch findings.
- `fixtures/phase2/` raw ELF fixtures.
- `fixtures/phase3/` linear-scan fixtures.
- `fixtures/phase4/` recovery/startup fixtures.
- `fixtures/phase5/` call-edge and dispatch fixtures.
- Regenerate fixtures with the committed `python fixtures/phaseN/make_elf_fixtures.py` scripts; commit generated `.elf` files that tests depend on.

## Runtime verification examples

- `cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8` expects `PASS`, exit `0`.
- `cargo run -- check fixtures/phase2/dynamic_glibc_2_38.elf --target rhel8,ubuntu24.04` expects `FAIL` for RHEL 8 and `PASS` for Ubuntu 24.04; overall exit `1`.
- `cargo run -- check fixtures/phase2/not_elf.bin --target rhel8` expects `INCOMPLETE`, strict exit `2`.

## Not implemented yet

- tar/gz/zst/zip archives and `$ORIGIN` bundled dependency resolution
- Python wheels and Node native packages
- Docker/OCI images
- `.abigate.toml` policy files and waivers
- SARIF/HTML reports
- proven `SAFE_DISPATCHED` guard recognition
- AArch64 and Go `.gopclntab`
