# Phase 0 — Contracts and Dependency Spikes

Phase 0 deliberately does **not** implement the production analyzer. It freezes the semantic and output contracts that later phases must preserve, and proves that the selected Rust dependencies can perform the four highest-risk tasks:

1. Parse a Linux ELF with `object`.
2. Recover function ranges from stripped-style `.eh_frame` with `gimli`.
3. Decode x86-64 instructions and obtain CPUID feature requirements with `iced-x86`.
4. Decompress zstd streams in pure Rust with `ruzstd`.

## Deliverables

- [Analysis contract](analysis-contract.md)
- [Output and CLI contract](output-contract.md)
- [Target model](target-model.md)
- [Fixture strategy](fixture-strategy.md)
- [Dependency decisions](dependency-decisions.md)
- Runnable spike: `spikes/dependency-spike`

## Phase 0 exit gate

```sh
cargo fmt --manifest-path spikes/dependency-spike/Cargo.toml -- --check
cargo run --manifest-path spikes/dependency-spike/Cargo.toml
cargo test --manifest-path spikes/dependency-spike/Cargo.toml
cargo tree --manifest-path spikes/dependency-spike/Cargo.toml --prefix none -e normal,build
```

All commands must succeed without introducing a C dependency.

## Verified result

Verified locally with Rust `1.100.1` on Windows x86-64:

- `cargo run` and `cargo test` pass.
- `cargo fmt --check` passes.
- `object 0.41.0` parses the synthetic x86-64 ELF and exposes `.text` / `.eh_frame`.
- `gimli 0.34.0` recovers one FDE range covering the synthetic `.text`.
- `iced-x86 1.22.0` decodes three instructions and detects AVX2 on `vpbroadcastd ymm0, xmm0`.
- `ruzstd 0.9.1` round-trips 4096 bytes through a zstd frame.
- The dependency tree contains only `gimli`, `stable_deref_trait`, `iced-x86`, `lazy_static`, `object`, `memchr`, `ruzstd`, and `twox-hash`; no `cc`, `zstd-sys`, or C build dependency is present.
