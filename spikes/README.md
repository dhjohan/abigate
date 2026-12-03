# Spikes

This directory contains throwaway Phase 0 dependency proofs. It is intentionally not part of the production application and must not become a required runtime dependency.

- `dependency-spike`: proves `object`, `gimli`, `iced-x86`, and `ruzstd` can perform the core parsing tasks.

The spike lockfile is committed so this proof stays reproducible. `scripts/check.py` runs its formatting, smoke run, and tests with `--locked`.

Run from the repository root:

```sh
cargo run --locked --manifest-path spikes/dependency-spike/Cargo.toml
cargo test --locked --manifest-path spikes/dependency-spike/Cargo.toml
```
