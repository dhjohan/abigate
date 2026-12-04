# AGENTS.md
Instructions for coding agents working on **abigate**.

## Purpose

abigate is a static pre-release compatibility gate for Linux artifacts. It never executes, loads, or emulates an artifact. It reports evidence-backed `PASS` / `FAIL` / `INCOMPLETE` verdicts for explicit architecture + CPU + OS/ABI targets.

## Core invariants

- No silent unknowns: unsupported input or constructs produce `INCOMPLETE`, never a silent `PASS`.
- Deterministic output for the same input, policy, tool version, and dataset.
- Untrusted input is parsed under explicit bounds; malformed input is a controlled error.
- Magic bytes, not filenames, identify native objects.
- Runtime dependencies stay pure Rust; `scripts/check.py` audits this.
- Report compatibility evidence and uncertainty; never claim universal runtime safety.

## Repository map

- `src/analyze.rs` orchestrates; `src/cli.rs` and `src/report.rs` are interface and rendering.
- `src/elf.rs`, `src/scan.rs`, `src/cpu.rs`, `src/ehframe.rs`, `src/archive.rs`, `src/package.rs`, `src/image.rs`, `src/deps.rs`, and `src/evaluate.rs` inspect, decode, resolve, and evaluate.
- `src/model.rs`, `src/targets.rs`, `src/input.rs`, and `src/error.rs` are contracts, bounded input, and typed errors.
- `scripts/`, `tests/`, `fixtures/`, and `data/targets/` are support and test data.
- Full boundaries, ownership, capability matrix, and phase-specific runtime suites: `docs/feature-map.md`.
- Authoritative contracts: `docs/phase-0/analysis-contract.md`, `docs/phase-0/output-contract.md`, `docs/phase-0/target-model.md`.

## Commands

Run before any PR:

```sh
python scripts/check.py
```

Runtime verification uses the compiled CLI integration tests; use `cargo test --test cli` for fast checks and `docs/feature-map.md` for phase suites. Scheduled regression reporting lives in `.github/workflows/nightly.yml`.

Runtime smoke:

```sh
cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8
```

Expected: `PASS`, exit code `0`.

## Engineering standards

- Branch before changing work; follow `docs/git-workflow.md`; keep one logical change per PR; track status in `WORKFLOW_STATE.md`.
- Fix root causes; add no suppressions or timing workarounds; put rationale in docs or commit messages, not new code comments.
- Run the runtime command in addition to static checks; record exit code and representative output.
- Do not duplicate runtime verification already covered by compiled CLI integration tests.
