# Phase 12: bounded direct-branch dispatch-guard proof

Status: **implemented**. `src/dispatch.rs` proves a narrow subset of runtime CPU
dispatch and `src/evaluate.rs` reports the proven sites as informational
`SAFE_DISPATCHED`. Every other dispatch site keeps the Phase 5
`UNKNOWN_DISPATCH` finding, and every unguarded use of a feature keeps its
`UNGUARDED_ISA` violation.

## What this phase is

Phase 5 reports every CPUID/XGETBV or IFUNC dispatch idiom as
`UNKNOWN_DISPATCH`: honest, but it forces ordinary runtime dispatch code into
`INCOMPLETE`, which is why abigate cannot clear its own release binary
(`docs/phase-11/plan.md` issue #84). Phase 12 proves the subset of dispatch
where a conditional branch on a CPUID or XGETBV result gates every
requirement-bearing instruction of a recovered function.

A proof is a statement about *reachability under a predicate*, never about
safety on a target. It says: on a CPU lacking feature F, these instructions
cannot be reached, because the only way into them is a branch that tested F.
It does not say the artifact is safe, correct, or universally runnable.

## The proof contract

A proof requires all of the following. Failing any one of them returns no
proof, and the site keeps its `UNKNOWN_DISPATCH` finding.

1. **Recovered function boundaries.** The function range comes from a
   `.eh_frame` FDE or the symbol table (`FunctionRecovery::EhFrame`,
   `Symtab`, or `SymtabFallback`). An object with no usable ranges has no
   functions, so there is nothing to prove.
2. **A fully decodable function.** Every byte of the function decodes as an
   instruction under the guard caps. One invalid byte, one indirect branch or
   indirect call, or one undecodable stream refuses the proof.
3. **Direct control flow only.** The block graph is built from direct
   conditional and unconditional branches. Branch targets must land on decoded
   instruction boundaries.
4. **No unresolved indirect edge anywhere in the object.** An indirect call
   whose target is unknown could enter the guarded region, so a single
   unresolved indirect edge refuses every proof in that object.
5. **A recognized predicate.** The conditional branch is gated by one of the
   recognized encodings over a CPUID or XGETBV result:
   - `bt reg, imm` then `jb`/`jae` (the carry branches `bt` defines);
   - `test reg, imm` with a single-bit mask, then `je`/`jne`;
   - `and reg, imm; cmp reg, imm` (or `test`/`cmp`) then `je`/`jne`;
   - `shr reg, imm; test reg, 1` then `je`/`jne`.
   Only the branch edge on which the tested bit is provably set counts: the
   pass polarity is derived from the flag each encoding sets and from the
   branch mnemonic, inverted when the register was inverted with `not`, and
   a multi-bit mask without the `not`/`cmp` equality shape proves nothing.
   After a `not`, the `and`/`cmp` inequality edge proves the original bits
   were set only for a single-bit mask (the inequality means *some* inverted
   bit cleared, which for several bits proves nothing about all of them), and
   only through `and`, which applied the mask before comparing. The tested
   register must trace back through `mov`/`xchg` propagation to a CPUID
   output register, or to the `EAX` low half after `xgetbv` (the `EDX` high
   half carries no low XCR0 state bits), with every intervening write
   modeled: propagation preserves which architectural output produced the
   value, never relabels it as the destination register's output, and any
   other write to the register — including a write to any alias of its
   parent register, high-byte registers included — a call, or a
   partial-register write breaks the trace. Any write to `EAX`/`ECX`
   invalidates a remembered leaf/subleaf immediate. The leaf, subleaf and
   output register must be in the curated table, and **every** set bit of the
   mask must map to a dataset feature; a bit outside the table or outside
   the tested operand's width proves nothing.
6. **A feature set that covers the use.** Every requirement-bearing
   instruction — an instruction whose mapped features are outside the
   x86-64-v1 baseline — must be reachable only through a subset of the
   predicates whose conjunction proves exactly that instruction's features.
   The proven set is the CPU capabilities of the conjunction, closed over
   implication, filtered by the OS-state requirements of those features.
7. **OS state for the AVX feature family.** `avx`, `avx2`, `fma`, `f16c` need
   `XCR0[2:1]`; the AVX-512 family needs `XCR0[7:5]` as well. The conjunction
   must include an `xgetbv` predicate that proves those bits. A
   CPUID-only AVX2 check proves nothing, because the OS may not have enabled
   the YMM state.
8. **No alternate entry.** A guarded block must not contain the start of
   another recovered function anywhere inside it, and must not be the target
   (at any address inside it, not only its first instruction) of a direct
   call from outside the guarded region.
9. **Startup paths are never proven.** A function in the startup set —
   `_start`, `_init`, `.init`, `.init_array`, or startup-reachable through a
   direct call edge — is skipped, so a startup-reachable guard keeps the
   stronger `STARTUP_ISA_UNSUPPORTED` finding.
10. **Bounded work.** The function is at most `MAX_GUARD_BYTES` (64 KiB) and
    `MAX_GUARD_INSTRUCTIONS` (4096) instructions, the block count is at most
    `MAX_GUARD_BLOCKS` (512), a predicate may sit at most
    `MAX_PREDICATE_WINDOW` (24) instructions before its branch, at most
    `MAX_GUARD_PREDICATES` (3) predicates may be conjoined, and the hypothesis
    search is capped at `MAX_GUARD_HYPOTHESES` (256). A scan that stopped for
    a deadline, a byte budget, a function cap, a call-edge cap, an
    `.eh_frame` error, or duplicate function ranges refuses every proof.

## What is deliberately not proven

| Case | Why |
|---|---|
| IFUNC resolvers | Symbol names only; no resolver body analysis. |
| Global-memory dispatch (`__cpu_model`, a cached flag array) | Requires alias/value analysis of data sections; a load is not a recognized predicate. |
| Interprocedural dispatch | The predicate and the use are in different functions; only one function is analyzed per proof. |
| Indirect dispatch | Refused at decode; the target is unknown. |
| Startup-reachable guards | A startup fault is the stronger violation; a proof must not downgrade it. |
| AArch64, Go `.gopclntab` | Out of scope; the x86-64 curated table is the whole predicate vocabulary. |
| Unrecovered, truncated, capped, or deadline-exhausted functions | Incomplete analysis cannot produce a proof. |
| A guard that does not cover every requirement-bearing use | A partial guard proves nothing about the whole object. |

## How a proof is reported

`evaluate_dispatch` emits `FindingClass::SafeDispatched` with
`Severity::Info`, so the verdict is unchanged by construction:
`Report::compute_verdict` ignores `Info`, and `build_target_verdicts` maps it
to no state change. The finding carries the predicate text, the guarded address
ranges, the proven feature set, and the proving function, and the finding's
`Location.symbol_or_function` names that function.

The same site then stops emitting `UNKNOWN_DISPATCH`. Nothing else changes:
`UNKNOWN_DISPATCH` for unproven sites, `UNGUARDED_ISA` for unguarded uses,
`STARTUP_ISA_UNSUPPORTED` for startup uses, and the exit-code contract are all
untouched. A proof also never suppresses a finding for a different instruction:
`evaluate_observed_isa` removes a feature from its requirement only when every
function containing that feature has a proof covering it, no startup use of it
exists, and no use of it exists outside a recovered function range
(`InstructionScan.linear_region_features`).

`SAFE_DISPATCHED` is neither waivable nor acknowledgeable. A waiver suppresses
a violation; an acknowledgment accepts a specific unknown site. An
informational proof has nothing to suppress or accept.

## Fixtures and tests

`fixtures/phase12/make_elf_fixtures.py` generates the corpus from
`fixtures/elfgen.py`, so every function range comes from a real `.eh_frame` FDE
and symbol table. The generator is registered in `scripts/check.py`'s
`FIXTURE_GENERATORS`, so the reproducibility gate re-derives every byte.

Positive objects, each of which must pass a lacking target with only
informational evidence: `guard_cpuid_avx2` (canonical
capability/OS-state/feature chain), `guard_bt_avx2` (the `bt`/`jnc` shape),
`guard_avx512` (the four XCR0 state bits), `guard_bmi2` and
`guard_shift_bmi2` (capability only, no OS state required),
`guard_extended_lzcnt` (the `0x8000_0001` leaf), `guard_multi_use_avx2` (three
guarded uses), `guard_with_baseline_neighbour` (a guarded dispatcher beside
an ordinary baseline function), `guard_mov_provenance` (the leaf-7 result
moved to another register and tested there), and `guard_xgetbv_mov` (the
`xgetbv` low half moved before testing).

Negative objects, each of which must keep the unproven finding and never report
`SAFE_DISPATCHED`: `guard_missing_os_state` (no OS-state predicate),
`guard_wrong_leaf` (the bit test is on a leaf where that register carries no
meaning), `guard_uncurated_bit` (a bit with no curated feature),
`guard_feature_mismatch` (the predicate proves AVX2 but the body needs
AVX-512), `guard_global_memory` (a load from a CPU-model word),
`guard_indirect_jump` (indirect flow inside the region),
`guard_alternate_entry` (the guarded block is also a call target),
`guard_unrecovered` (no `.eh_frame` and no symbol table), `guard_startup`
(startup-reachable through `.init_array`), `guard_wrong_polarity` (the body
sits on the bit-clear edge of the branch), `guard_bt_wrong_branch` (`bt`
followed by a ZF branch), `guard_clobbered_register` (the tested register is
overwritten after CPUID), `guard_mid_block_entry` (a call from elsewhere
lands inside the guarded block, past its first instruction),
`guard_mov_provenance_wrong` (a different CPUID output moved into the tested
register), `guard_high_byte_clobber` (a write to `BH` clobbers the tested
`EBX`), `guard_inverted_multibit_cmp` (an inverted two-bit `and`/`cmp`
inequality, which proves any bit rather than both), and
`guard_xgetbv_high_half` (the OS-state test reads the `EDX` high half).
`guard_unguarded_use` proves its guarded function while an unguarded sibling
keeps the violation.

`tests/phase12.rs` is the compiled-CLI suite for both directions, including
`SARIF`/`HTML` rendering and byte-identical repeated runs.

The real-toolchain companion is
`fixtures/phase10/qualification/sources/dispatch_guard_avx2.c`, built by
`fixtures/phase10/qualification/build.sh` into
`guarded_dispatch_nonstartup.elf`. It keeps the guard in a function `_start`
never calls, which is the shape this phase can prove, and its expectations
(`guarded_dispatch_nonstartup_v2`, `guarded_dispatch_nonstartup_v3`) assert
startup unreachability and violation freedom rather than a specific verdict.

## Measurement

The dogfood gate is unchanged. abigate still reports `exit 1` on its own binary
because Rust's `std::arch` intrinsic library carries runtime-guarded AVX-512
and PCLMULQDQ instructions, and a musl-static artifact carries unresolved
indirect edges that refuse every proof by rule 4. Issue #84 remains open; what
changed is that a dispatch artifact with direct branches, no unresolved
indirect edges, and a complete guard is now provable instead of stuck in
`INCOMPLETE`.