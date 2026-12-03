# Dependency Decisions — Phase 0

## Selected stack

| Purpose | Crate | Configuration | Reason |
|---|---|---|---|
| ELF/object parsing | `object` 0.41 | `default-features = false`, `features = ["read", "elf", "std"]` | Pure-Rust object reader. Compression support is intentionally disabled so no C compression dependency is pulled in; abigate will decompress streams itself. |
| `.eh_frame` parsing | `gimli` 0.34 | `default-features = false`, `features = ["read", "endian-reader", "std"]` | Pure-Rust DWARF/CFI reader used for stripped function recovery. |
| x86-64 decode/features | `iced-x86` 1.22 | `default-features = false`, `features = ["std", "decoder", "instr_info"]` | Pure-Rust decoder with CPUID feature metadata. Capstone is explicitly rejected. The `intel` formatter feature was dropped after Phase 4: evidence uses `Code` debug names, never `IntelFormatter`. |
| zstd decompression | `ruzstd` 0.9 | default decoder | Pure-Rust zstd decoder. The normal `zstd` crate binds to C by default, so it is rejected for this product contract. |
| gzip/deflate decompression | `flate2` 1 | `default-features = false`, `features = ["rust_backend"]` | Pure-Rust `miniz_oxide` backend; the C `zlib` backend is disabled so no system `libz` is linked. Added for Phase 6 archive support. |

## Explicitly rejected

- `capstone` and other C disassembler bindings.
- `zstd`/`zstd-safe`/`zstd-sys` in their default C-binding configuration.
- Any runtime requirement on Docker, Python, Node, `objdump`, `readelf`, or other external binaries.

## Proof

Run:

```sh
cargo run --manifest-path spikes/dependency-spike/Cargo.toml
cargo test --manifest-path spikes/dependency-spike/Cargo.toml
cargo tree --manifest-path spikes/dependency-spike/Cargo.toml
```

The first two commands must pass. `cargo tree` must be reviewed for `cc`, `zstd-sys`, `libc` as a native build dependency, or other C build dependencies.

## Verified lockfile result

Verified with Rust `1.100.1` on 2026-11-28:

```text
abigate-dependency-spike v0.0.0
gimli v0.34.0
stable_deref_trait v1.2.1
iced-x86 v1.22.0
lazy_static v1.5.1
object v0.41.0
memchr v2.8.3
ruzstd v0.9.1
twox-hash v2.1.5
```

`cargo run`, `cargo test`, and `cargo fmt --check` all pass. The spike output confirms:

```text
object: parsed ... as x86-64
object: sections = .shstrtab, .text, .eh_frame
gimli: recovered 1 FDE range(s): [0..7]
iced-x86: decoded 3 instructions; AVX2 detected
ruzstd: 4096 bytes -> 90 compressed bytes -> 4096 bytes
```

## Known risks

- `ruzstd` is slower than the C zstd implementation. That is acceptable for correctness-first v0.1; Phase 10 must benchmark it against real archives before any performance claim.
- `iced-x86` feature metadata must be mapped into abigate’s own curated x86-64 level model. `cpuid_features()` alone is not sufficient for final verdicts.
- `gimli` only proves that `.eh_frame` can be parsed; Phase 4 must prove that the recovered ranges are useful for real stripped binaries.
