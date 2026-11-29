# Spikes

This directory contains throwaway Phase 0 dependency proofs. It is intentionally not part of the production application and must not become a required runtime dependency.

- `dependency-spike`: proves `object`, `gimli`, `iced-x86`, and `ruzstd` can perform the core parsing tasks.

Run from the repository root:

```sh
cargo run --manifest-path spikes/dependency-spike/Cargo.toml
cargo test --manifest-path spikes/dependency-spike/Cargo.toml
```
