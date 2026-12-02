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

## Repository map and boundaries

- `src/analyze.rs` orchestrates artifact analysis.
- `src/cli.rs` and `src/report.rs` are interface and rendering.
- `src/elf.rs`, `src/scan.rs`, `src/cpu.rs`, and `src/ehframe.rs` inspect and decode artifacts.
- `src/evaluate.rs` applies target policy and builds verdicts.
- `src/model.rs` and `src/targets.rs` are shared contracts and dataset types.
- `src/input.rs` and `src/error.rs` are bounded input and controlled errors.
- `scripts/`, `tests/`, `fixtures/`, and `data/targets/` are support and test data.

Boundary summary: orchestration calls feature modules; feature modules do not orchestrate each other. Shared contracts do not import feature internals. External capability matrix and internal ownership map: `docs/feature-map.md`.

Authoritative contracts:

- `docs/phase-0/analysis-contract.md`
- `docs/phase-0/output-contract.md`
- `docs/phase-0/target-model.md`

## Commands

Run before any PR:

```sh
python scripts/check.py
```

Runtime verification runs the existing compiled CLI integration tests. The current phase-specific suite list lives in `docs/feature-map.md`. Use the main CLI suite for fast checks:

```sh
cargo test --test cli
```

Do not add a separate runtime harness for capabilities already covered by these tests.

Runtime smoke:

```sh
cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8
```

Expected: `PASS`, exit code `0`.

## Engineering standards

- Treat code as memory: do not copy hacks or questionable patterns.
- Clean adjacent debt when a change touches the same area.
- Fix root causes; do not add suppressions or timing workarounds.
- Rationale belongs in docs or commit messages, not new code comments.
- Promote recurring corrections into deterministic checks instead of adding prose.
- Static checks do not finish a task: also run the runtime command and record exit code and representative output.

## Workflow

- Branch before changing work; keep one logical change per PR.
- Follow `docs/git-workflow.md`.
- Track phase status and release gates in `WORKFLOW_STATE.md`.
