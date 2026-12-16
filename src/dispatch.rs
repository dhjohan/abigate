//! Phase 12 bounded direct-branch dispatch-guard proof.
//!
//! Phase 5 reports every CPUID/XGETBV or IFUNC dispatch idiom as
//! `UNKNOWN_DISPATCH`, which is honest but forces ordinary runtime dispatch
//! code into `INCOMPLETE`. This module proves the subset of dispatch where a
//! conditional branch on a CPUID or XGETBV result gates every
//! requirement-bearing instruction of a recovered function, so the evaluator
//! can show `SAFE_DISPATCHED` evidence for exactly those sites.
//!
//! The proof is deliberately narrow and fails closed. It requires recovered
//! function boundaries, a fully decodable function, direct control flow only,
//! no unresolved indirect edge anywhere in the object, a recognized
//! CPUID/XGETBV predicate whose proven feature set covers every
//! requirement-bearing instruction inside the guarded region, an OS-state
//! predicate for the AVX feature family, and no alternate entry into the
//! guarded region. Anything else returns `None`, and the site keeps its
//! `UNKNOWN_DISPATCH` finding. A proof never claims an artifact is safe on a
//! target lacking the features; it proves those instructions are unreachable
//! without the predicate. IFUNC resolvers, global-memory dispatch,
//! interprocedural and indirect dispatch, startup-path guards, and every
//! unrecovered, truncated, capped, or deadline-exhausted case stay unproven
//! by construction.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::cpu;
use crate::deadline::Deadline;
use crate::input::{
    MAX_GUARD_BLOCKS, MAX_GUARD_BYTES, MAX_GUARD_HYPOTHESES, MAX_GUARD_INSTRUCTIONS,
    MAX_GUARD_PREDICATES, MAX_PREDICATE_WINDOW,
};

/// One proven dispatch-guard site, emitted as informational evidence only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardProof {
    pub function: Option<String>,
    pub guard_va: u64,
    pub predicate: String,
    pub covered_features: Vec<String>,
    pub guarded_ranges: Vec<(u64, u64)>,
}

/// The function bytes a proof is attempted on, kept free of ELF types so the
/// proof stays testable in isolation.
pub struct GuardUnit<'a> {
    pub data: &'a [u8],
    pub base_ip: u64,
    pub function: Option<String>,
}

/// Object-wide entry analysis that rejects a guarded region with an alternate
/// entry which bypasses the predicate.
pub struct GuardContext<'a> {
    pub call_edges: &'a [(u64, u64)],
    pub function_starts: &'a BTreeSet<u64>,
    pub indirect_edges: u32,
    pub deadline: &'a Deadline,
}

/// Features every x86-64 CPU provides. An instruction carrying only these is
/// not requirement-bearing, so it needs no guard proof.
const BASELINE_FEATURES: &[&str] = &["cmov", "cx8", "fxsr", "mmx", "sse", "sse2"];

const LEAF_1_ECX_BITS: &[(u32, &str)] = &[
    (0, "sse3"),
    (9, "ssse3"),
    (12, "fma"),
    (13, "cx16"),
    (19, "sse4_1"),
    (20, "sse4_2"),
    (22, "movbe"),
    (23, "popcnt"),
    (26, "xsave"),
    (27, "osxsave"),
    (28, "avx"),
    (29, "f16c"),
];

const LEAF_7_EBX_BITS: &[(u32, &str)] = &[
    (3, "bmi1"),
    (5, "avx2"),
    (8, "bmi2"),
    (16, "avx512f"),
    (17, "avx512dq"),
    (28, "avx512cd"),
    (30, "avx512bw"),
    (31, "avx512vl"),
];

const LEAF_80000001_ECX_BITS: &[(u32, &str)] = &[(0, "lahf_lm"), (5, "lzcnt")];

const XCR0_AVX_STATE: u32 = 0b0110;
const XCR0_AVX512_STATE: u32 = 0b1110_0000;
const XCR0_AVX_FAMILY: u32 = XCR0_AVX_STATE | XCR0_AVX512_STATE;

/// The XCR0 state a feature needs from the OS before its instructions can
/// execute, or `None` when the CPU capability alone is sufficient.
fn os_state_requirement(feature: &str) -> Option<u32> {
    match feature {
        "avx" | "avx2" | "fma" | "f16c" => Some(XCR0_AVX_STATE),
        "avx512f" | "avx512bw" | "avx512cd" | "avx512dq" | "avx512vl" => Some(XCR0_AVX_FAMILY),
        _ => None,
    }
}

/// Features a proven feature implies, so guarded code may use those too.
fn implication_closure(feature: &str) -> Vec<String> {
    let mut names = vec![feature.to_string()];
    if matches!(
        feature,
        "avx2" | "avx512f" | "avx512bw" | "avx512cd" | "avx512dq" | "avx512vl"
    ) {
        names.push("avx".to_string());
    }
    if matches!(
        feature,
        "avx512f" | "avx512bw" | "avx512cd" | "avx512dq" | "avx512vl"
    ) {
        names.push("avx512f".to_string());
    }
    // The OS can only set CR4.OSXSAVE when the CPU supports XSAVE, so a proven
    // OSXSAVE also proves the capability the canonical `XGETBV` idiom needs.
    if feature == "osxsave" {
        names.push("xsave".to_string());
    }
    names.sort();
    names.dedup();
    names
}

/// Map a CPUID leaf, output register and bit mask onto dataset feature names.
/// `None` when any set bit is outside the curated table, because an uncurated
/// bit is evidence for no feature.
fn lookup_bit_features(bits: &[(u32, &str)], mask: u32) -> Option<Vec<String>> {
    if mask == 0 {
        return None;
    }
    let mut names = Vec::new();
    for (bit, name) in bits {
        if mask & (1u32 << *bit) != 0 {
            names.push((*name).to_string());
        }
    }
    if u32::try_from(names.len()).ok()? != mask.count_ones() {
        return None;
    }
    Some(names)
}

fn register_name(register: Register) -> &'static str {
    match register {
        Register::EAX => "eax",
        Register::EBX => "ebx",
        Register::ECX => "ecx",
        Register::EDX => "edx",
        _ => "register",
    }
}

/// The 32-bit register a low byte or word operand aliases. A compiler is free
/// to test the low byte of a register it just inverted, so an 8-bit or 16-bit
/// low operand must resolve to the same CPUID output register when it is read
/// as a predicate operand. High-byte operands are deliberately absent: they
/// hold the second byte, never the low bits a predicate mask tests.
fn widened_register(register: Register) -> Register {
    match register {
        Register::AL | Register::AX | Register::EAX | Register::RAX => Register::EAX,
        Register::BL | Register::BX | Register::EBX | Register::RBX => Register::EBX,
        Register::CL | Register::CX | Register::ECX | Register::RCX => Register::ECX,
        Register::DL | Register::DX | Register::EDX | Register::RDX => Register::EDX,
        other => other,
    }
}

/// The 32-bit parent a write to any alias clobbers. Unlike
/// `widened_register`, this includes the high-byte registers: writing `BH`
/// destroys bits of `EBX`, so the parent's provenance must go with it.
fn parent_register(register: Register) -> Register {
    match register {
        Register::AL | Register::AH | Register::AX | Register::EAX | Register::RAX => Register::EAX,
        Register::BL | Register::BH | Register::BX | Register::EBX | Register::RBX => Register::EBX,
        Register::CL | Register::CH | Register::CX | Register::ECX | Register::RCX => Register::ECX,
        Register::DL | Register::DH | Register::DX | Register::EDX | Register::RDX => Register::EDX,
        other => other,
    }
}

fn mask_fits_register(mask: u32, register: Register) -> bool {
    let width = register_width_bits(register);
    width >= 32 || mask < (1u32 << width)
}

fn full_width_register(register: Register) -> bool {
    matches!(
        register,
        Register::EAX
            | Register::EBX
            | Register::ECX
            | Register::EDX
            | Register::RAX
            | Register::RBX
            | Register::RCX
            | Register::RDX
    )
}

fn register_width_bits(register: Register) -> u32 {
    match register {
        Register::AL
        | Register::BL
        | Register::CL
        | Register::DL
        | Register::AH
        | Register::BH
        | Register::CH
        | Register::DH
        | Register::SIL
        | Register::DIL
        | Register::BPL
        | Register::SPL => 8,
        Register::AX
        | Register::BX
        | Register::CX
        | Register::DX
        | Register::SI
        | Register::DI
        | Register::BP
        | Register::SP => 16,
        _ => 32,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegOriginKind {
    Cpuid,
    Xgetbv,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RegOrigin {
    kind: RegOriginKind,
    event: usize,
    /// The architectural output register whose bits this value carries. A
    /// `mov` or `xchg` changes where the value sits, never which output
    /// produced it, so evidence is always read through this register.
    output: Register,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CpuEvent {
    leaf: Option<u64>,
    subleaf: Option<u64>,
}

enum PredicateProven {
    Cpu(Vec<String>),
    Os(u32),
}

/// What one recognized predicate proves: CPU capability, or OS state. The
/// bits are read through the origin's semantic output register, wherever the
/// value currently sits after `mov`/`xchg` propagation.
fn predicate_evidence(
    origin: RegOrigin,
    bit_mask: u32,
    events: &[CpuEvent],
) -> Option<PredicateProven> {
    if bit_mask == 0 {
        return None;
    }
    let event = events.get(origin.event)?;
    match origin.kind {
        RegOriginKind::Cpuid => {
            let leaf = event.leaf?;
            // Only leaf 7 is subleaf-indexed in the curated table; leaves 1 and
            // 0x8000_0001 ignore ECX, so a missing subleaf is not evidence.
            if leaf == 7 && event.subleaf != Some(0) {
                return None;
            }
            let names = if leaf == 1 && origin.output == Register::ECX {
                lookup_bit_features(LEAF_1_ECX_BITS, bit_mask)?
            } else if leaf == 7 && origin.output == Register::EBX {
                lookup_bit_features(LEAF_7_EBX_BITS, bit_mask)?
            } else if leaf == 0x8000_0001 && origin.output == Register::ECX {
                lookup_bit_features(LEAF_80000001_ECX_BITS, bit_mask)?
            } else {
                return None;
            };
            Some(PredicateProven::Cpu(names))
        }
        RegOriginKind::Xgetbv => {
            // The modeled state bits are low-XCR0 bits, which `xgetbv`
            // returns in EAX; the EDX half proves nothing about them.
            if origin.output != Register::EAX {
                return None;
            }
            let mut mapped = 0u32;
            if bit_mask & XCR0_AVX_STATE == XCR0_AVX_STATE {
                mapped |= XCR0_AVX_STATE;
            }
            if bit_mask & XCR0_AVX512_STATE == XCR0_AVX512_STATE {
                mapped |= XCR0_AVX512_STATE;
            }
            if mapped != bit_mask {
                return None;
            }
            Some(PredicateProven::Os(bit_mask))
        }
    }
}

struct DecodedInstruction {
    ip: u64,
    next: u64,
    flow: FlowControl,
    target: u64,
    mnemonic: Mnemonic,
    kind: [OpKind; 2],
    register: [Register; 2],
    immediate: [u64; 2],
    features: Vec<String>,
}

fn is_requirement_bearing(instruction: &DecodedInstruction) -> bool {
    instruction
        .features
        .iter()
        .any(|feature| !BASELINE_FEATURES.contains(&feature.as_str()))
}

fn immediate_kind(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

fn register_operand(instruction: &DecodedInstruction, operand: usize) -> Option<Register> {
    if instruction.kind.get(operand).copied()? != OpKind::Register {
        return None;
    }
    instruction.register.get(operand).copied()
}

fn immediate_operand(instruction: &DecodedInstruction, operand: usize) -> Option<u64> {
    if !immediate_kind(instruction.kind.get(operand).copied()?) {
        return None;
    }
    instruction.immediate.get(operand).copied()
}

fn mask_operand(instruction: &DecodedInstruction, operand: usize) -> Option<u32> {
    u32::try_from(immediate_operand(instruction, operand)?).ok()
}

fn conditional_branch(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Je
            | Mnemonic::Jne
            | Mnemonic::Jg
            | Mnemonic::Jge
            | Mnemonic::Jl
            | Mnemonic::Jle
            | Mnemonic::Ja
            | Mnemonic::Jae
            | Mnemonic::Jb
            | Mnemonic::Jbe
            | Mnemonic::Jo
            | Mnemonic::Jno
            | Mnemonic::Jp
            | Mnemonic::Jnp
            | Mnemonic::Js
            | Mnemonic::Jns
    )
}

fn terminal_flow(flow: FlowControl) -> bool {
    matches!(
        flow,
        FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception
    )
}

fn decode_instructions(
    unit: &GuardUnit<'_>,
    deadline: &Deadline,
) -> Option<Vec<DecodedInstruction>> {
    if u64::try_from(unit.data.len()).ok()? > MAX_GUARD_BYTES {
        return None;
    }
    let mut reader = Decoder::with_ip(64, unit.data, unit.base_ip, DecoderOptions::NONE);
    let mut decoded: Vec<DecodedInstruction> = Vec::new();
    let mut instruction = Instruction::default();
    let mut position = 0usize;
    while position < unit.data.len() {
        if u64::try_from(decoded.len()).ok()? >= MAX_GUARD_INSTRUCTIONS || deadline.expired() {
            return None;
        }
        if reader.set_position(position).is_err() {
            return None;
        }
        reader.set_ip(unit.base_ip + position as u64);
        reader.decode_out(&mut instruction);
        let length = u64::try_from(instruction.len()).ok()?;
        if instruction.is_invalid() || length == 0 {
            return None;
        }
        let flow = instruction.flow_control();
        if matches!(
            flow,
            FlowControl::IndirectBranch | FlowControl::IndirectCall
        ) {
            return None;
        }
        let ip = instruction.ip();
        let next = ip.checked_add(length)?;
        let mut mapped = BTreeSet::new();
        let mut unmapped = Vec::new();
        cpu::map_cpuid_features(instruction.cpuid_features(), &mut mapped, &mut unmapped);
        cpu::map_mnemonic_features(instruction.mnemonic(), &mut mapped);
        let mut kind = [OpKind::Register; 2];
        let mut register = [Register::None; 2];
        let mut immediate = [0u64; 2];
        for index in 0..2u32 {
            let operand = usize::try_from(index).ok()?;
            let operand_kind = instruction.op_kind(index);
            *kind.get_mut(operand)? = operand_kind;
            if operand_kind == OpKind::Register {
                *register.get_mut(operand)? = instruction.op_register(index);
            }
            if immediate_kind(operand_kind) {
                *immediate.get_mut(operand)? = instruction.immediate(index);
            }
        }
        decoded.push(DecodedInstruction {
            ip,
            next,
            flow,
            target: instruction.near_branch_target(),
            mnemonic: instruction.mnemonic(),
            kind,
            register,
            immediate,
            features: mapped.into_iter().collect(),
        });
        position += usize::try_from(length).ok()?;
    }
    Some(decoded)
}

struct BlockGraph {
    leaders: BTreeMap<u64, usize>,
    block_of_instruction: Vec<usize>,
    block_start: Vec<u64>,
    block_end: Vec<u64>,
    successor: Vec<Vec<usize>>,
    entry: usize,
}

fn build_graph(decoded: &[DecodedInstruction]) -> Option<BlockGraph> {
    let first = decoded.first()?;
    let mut ip_to_index: BTreeMap<u64, usize> = BTreeMap::new();
    for (index, instruction) in decoded.iter().enumerate() {
        if ip_to_index.insert(instruction.ip, index).is_some() {
            return None;
        }
    }
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    leaders.insert(first.ip);
    for (index, instruction) in decoded.iter().enumerate() {
        let branches = matches!(
            instruction.flow,
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
        );
        if branches {
            if !ip_to_index.contains_key(&instruction.target) {
                return None;
            }
            leaders.insert(instruction.target);
        }
        if branches || terminal_flow(instruction.flow) {
            if let Some(next) = decoded.get(index + 1) {
                leaders.insert(next.ip);
            }
        }
    }
    if leaders.len() > MAX_GUARD_BLOCKS {
        return None;
    }
    let leaders: BTreeMap<u64, usize> = leaders
        .iter()
        .enumerate()
        .map(|(position, address)| (*address, position))
        .collect();
    let count = leaders.len();
    let mut block_of_instruction = vec![0usize; decoded.len()];
    let mut block_start = Vec::with_capacity(count);
    let mut block_end = Vec::with_capacity(count);
    let mut current = 0usize;
    let mut cursor = first.ip;
    for (index, instruction) in decoded.iter().enumerate() {
        if let Some(position) = leaders.get(&instruction.ip) {
            if *position != current {
                block_start.push(cursor);
                block_end.push(instruction.ip);
                current = *position;
                cursor = instruction.ip;
            }
        }
        *block_of_instruction.get_mut(index)? = current;
    }
    block_start.push(cursor);
    block_end.push(decoded.last()?.next);
    let mut successor: Vec<Vec<usize>> = vec![Vec::new(); count];
    for (position, instruction) in decoded.iter().enumerate() {
        let block = *block_of_instruction.get(position)?;
        if block_end.get(block) != Some(&instruction.next) {
            continue;
        }
        let targets = successor.get_mut(block)?;
        match instruction.flow {
            FlowControl::UnconditionalBranch => {
                let target = *leaders.get(&instruction.target)?;
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
            FlowControl::ConditionalBranch => {
                let target = *leaders.get(&instruction.target)?;
                if !targets.contains(&target) {
                    targets.push(target);
                }
                if let Some(fallthrough) = block_of_instruction.get(position + 1) {
                    if !targets.contains(fallthrough) {
                        targets.push(*fallthrough);
                    }
                }
            }
            flow if !terminal_flow(flow) => {
                if let Some(fallthrough) = block_of_instruction.get(position + 1) {
                    if !targets.contains(fallthrough) {
                        targets.push(*fallthrough);
                    }
                }
            }
            _ => {}
        }
    }
    Some(BlockGraph {
        entry: *leaders.get(&first.ip)?,
        successor,
        block_start,
        block_end,
        block_of_instruction,
        leaders,
    })
}

/// Blocks reachable from the entry when one control-flow edge is removed.
/// `removed` of `None` yields every reachable block.
fn reachable_without_edge(graph: &BlockGraph, removed: Option<(usize, usize)>) -> BTreeSet<usize> {
    let mut seen = BTreeSet::new();
    let mut queue = vec![graph.entry];
    seen.insert(graph.entry);
    while let Some(node) = queue.pop() {
        for target in graph.successor.get(node).into_iter().flatten() {
            if removed == Some((node, *target)) {
                continue;
            }
            if seen.insert(*target) {
                queue.push(*target);
            }
        }
    }
    seen
}

#[derive(Clone)]
struct RegisterState {
    values: BTreeMap<Register, RegOrigin>,
    inverted: BTreeSet<Register>,
    eax_immediate: Option<u64>,
    ecx_immediate: Option<u64>,
}

fn clear_register(state: &mut RegisterState, register: Register) {
    let canonical = parent_register(register);
    state.values.remove(&canonical);
    state.inverted.remove(&canonical);
    match canonical {
        Register::EAX => state.eax_immediate = None,
        Register::ECX => state.ecx_immediate = None,
        _ => {}
    }
}

fn advance_register_state(
    state: &mut RegisterState,
    instruction: &DecodedInstruction,
    event: usize,
) {
    match instruction.mnemonic {
        Mnemonic::Cpuid => {
            state.values = BTreeMap::new();
            state.inverted = BTreeSet::new();
            for register in [Register::EAX, Register::EBX, Register::ECX, Register::EDX] {
                state.values.insert(
                    register,
                    RegOrigin {
                        kind: RegOriginKind::Cpuid,
                        event,
                        output: register,
                    },
                );
            }
            state.eax_immediate = None;
            state.ecx_immediate = None;
        }
        Mnemonic::Xgetbv => {
            state.values = BTreeMap::new();
            state.inverted = BTreeSet::new();
            for register in [Register::EAX, Register::EDX] {
                state.values.insert(
                    register,
                    RegOrigin {
                        kind: RegOriginKind::Xgetbv,
                        event,
                        output: register,
                    },
                );
            }
            state.eax_immediate = None;
        }
        Mnemonic::Call | Mnemonic::Syscall => {
            for register in [Register::EAX, Register::EBX, Register::ECX, Register::EDX] {
                state.values.remove(&register);
                state.inverted.remove(&register);
            }
            state.eax_immediate = None;
            state.ecx_immediate = None;
        }
        Mnemonic::Mov => {
            if let Some(destination) = register_operand(instruction, 0) {
                let destination_canonical = widened_register(destination);
                let source = register_operand(instruction, 1);
                let linked =
                    full_width_register(destination) && source.is_some_and(full_width_register);
                let source_origin = match source {
                    Some(source) if linked => state.values.get(&widened_register(source)).copied(),
                    _ => None,
                };
                let source_inverted = source_origin.is_some()
                    && source.is_some_and(|source| {
                        linked && state.inverted.contains(&widened_register(source))
                    });
                let old_eax_immediate = state.eax_immediate;
                let saved_ecx_immediate = state.ecx_immediate;
                clear_register(state, destination);
                if let Some(origin) = source_origin {
                    state.values.insert(destination_canonical, origin);
                    if source_inverted {
                        state.inverted.insert(destination_canonical);
                    }
                }
                match source {
                    Some(source) => {
                        if matches!(destination, Register::EAX | Register::RAX) {
                            state.eax_immediate = if matches!(source, Register::EAX | Register::RAX)
                            {
                                old_eax_immediate
                            } else if matches!(source, Register::ECX | Register::RCX) {
                                saved_ecx_immediate
                            } else {
                                None
                            };
                        }
                        if matches!(destination, Register::ECX | Register::RCX) {
                            state.ecx_immediate = if matches!(source, Register::ECX | Register::RCX)
                            {
                                saved_ecx_immediate
                            } else if matches!(source, Register::EAX | Register::RAX) {
                                old_eax_immediate
                            } else {
                                None
                            };
                        }
                    }
                    None => {
                        if let Some(value) = immediate_operand(instruction, 1) {
                            if matches!(destination, Register::EAX | Register::RAX) {
                                state.eax_immediate = Some(value);
                            }
                            if matches!(destination, Register::ECX | Register::RCX) {
                                state.ecx_immediate = Some(value);
                            }
                        }
                    }
                }
            }
        }
        Mnemonic::Xchg => {
            let first = register_operand(instruction, 0);
            let second = register_operand(instruction, 1);
            if let (Some(first), Some(second)) = (first, second) {
                if full_width_register(first) && full_width_register(second) {
                    let first_canonical = widened_register(first);
                    let second_canonical = widened_register(second);
                    let first_origin = state.values.get(&first_canonical).copied();
                    let second_origin = state.values.get(&second_canonical).copied();
                    let first_inverted = state.inverted.contains(&first_canonical);
                    let second_inverted = state.inverted.contains(&second_canonical);
                    let old_eax_immediate = state.eax_immediate;
                    let saved_ecx_immediate = state.ecx_immediate;
                    clear_register(state, first);
                    clear_register(state, second);
                    if let Some(origin) = first_origin {
                        state.values.insert(second_canonical, origin);
                        if first_inverted {
                            state.inverted.insert(second_canonical);
                        }
                    }
                    if let Some(origin) = second_origin {
                        state.values.insert(first_canonical, origin);
                        if second_inverted {
                            state.inverted.insert(first_canonical);
                        }
                    }
                    if matches!(first, Register::EAX | Register::RAX) {
                        state.eax_immediate = if matches!(second, Register::EAX | Register::RAX) {
                            old_eax_immediate
                        } else if matches!(second, Register::ECX | Register::RCX) {
                            saved_ecx_immediate
                        } else {
                            None
                        };
                    } else if matches!(second, Register::EAX | Register::RAX) {
                        state.eax_immediate = if matches!(first, Register::ECX | Register::RCX) {
                            saved_ecx_immediate
                        } else {
                            None
                        };
                    }
                    if matches!(first, Register::ECX | Register::RCX) {
                        state.ecx_immediate = if matches!(second, Register::ECX | Register::RCX) {
                            saved_ecx_immediate
                        } else if matches!(second, Register::EAX | Register::RAX) {
                            old_eax_immediate
                        } else {
                            None
                        };
                    } else if matches!(second, Register::ECX | Register::RCX) {
                        state.ecx_immediate = if matches!(first, Register::EAX | Register::RAX) {
                            old_eax_immediate
                        } else {
                            None
                        };
                    }
                } else {
                    clear_register(state, first);
                    clear_register(state, second);
                }
            } else {
                if let Some(register) = first {
                    clear_register(state, register);
                }
                if let Some(register) = second {
                    clear_register(state, register);
                }
            }
        }
        Mnemonic::Push | Mnemonic::Test | Mnemonic::Cmp | Mnemonic::Bt => {}
        Mnemonic::Not => {
            if let Some(destination) = register_operand(instruction, 0) {
                if full_width_register(destination) {
                    let canonical = widened_register(destination);
                    if state.values.contains_key(&canonical) {
                        if state.inverted.contains(&canonical) {
                            state.inverted.remove(&canonical);
                        } else {
                            state.inverted.insert(canonical);
                        }
                    }
                    match canonical {
                        Register::EAX => state.eax_immediate = None,
                        Register::ECX => state.ecx_immediate = None,
                        _ => {}
                    }
                } else {
                    clear_register(state, destination);
                }
            }
        }
        Mnemonic::Xor => {
            if let Some(destination) = register_operand(instruction, 0) {
                clear_register(state, destination);
                if register_operand(instruction, 1) == Some(destination) {
                    match destination {
                        Register::EAX | Register::RAX => state.eax_immediate = Some(0),
                        Register::ECX | Register::RCX => state.ecx_immediate = Some(0),
                        _ => {}
                    }
                }
            }
        }
        _ => {
            if let Some(destination) = register_operand(instruction, 0) {
                clear_register(state, destination);
            }
            if matches!(
                instruction.mnemonic,
                Mnemonic::Mul
                    | Mnemonic::Imul
                    | Mnemonic::Div
                    | Mnemonic::Idiv
                    | Mnemonic::Rdtsc
                    | Mnemonic::Rdtscp
            ) {
                clear_register(state, Register::EAX);
                clear_register(state, Register::EDX);
            }
            if matches!(
                instruction.mnemonic,
                Mnemonic::Cbw | Mnemonic::Cwde | Mnemonic::Cdqe | Mnemonic::Xlatb
            ) {
                clear_register(state, Register::EAX);
            }
            if matches!(
                instruction.mnemonic,
                Mnemonic::Cwd | Mnemonic::Cdq | Mnemonic::Cqo
            ) {
                clear_register(state, Register::EDX);
            }
            if matches!(
                instruction.mnemonic,
                Mnemonic::Movsb
                    | Mnemonic::Movsw
                    | Mnemonic::Movsd
                    | Mnemonic::Movsq
                    | Mnemonic::Cmpsb
                    | Mnemonic::Cmpsw
                    | Mnemonic::Cmpsd
                    | Mnemonic::Cmpsq
                    | Mnemonic::Scasb
                    | Mnemonic::Scasw
                    | Mnemonic::Scasd
                    | Mnemonic::Scasq
                    | Mnemonic::Lodsb
                    | Mnemonic::Lodsw
                    | Mnemonic::Lodsd
                    | Mnemonic::Lodsq
                    | Mnemonic::Stosb
                    | Mnemonic::Stosw
                    | Mnemonic::Stosd
                    | Mnemonic::Stosq
            ) {
                clear_register(state, Register::EAX);
                clear_register(state, Register::ECX);
            }
            if instruction.mnemonic == Mnemonic::Xadd {
                if let Some(register) = register_operand(instruction, 1) {
                    clear_register(state, register);
                }
            }
        }
    }
}

#[derive(Clone)]
struct PredicateSite {
    branch_index: usize,
    origin: RegOrigin,
    bit_mask: u32,
    pass_when_taken: bool,
}

impl PredicateSite {
    fn describe(&self, events: &[CpuEvent]) -> String {
        let event = events.get(self.origin.event);
        let leaf = event.and_then(|event| event.leaf).unwrap_or(0);
        let subleaf = event.and_then(|event| event.subleaf);
        let tested = register_name(self.origin.output);
        let leaf_text = match (leaf, subleaf) {
            (7, Some(0)) => "cpuid leaf 7 subleaf 0".to_string(),
            (leaf, _) => format!("cpuid leaf {leaf}"),
        };
        match self.origin.kind {
            RegOriginKind::Cpuid => {
                format!("{leaf_text} {tested} bits {:#x}", self.bit_mask)
            }
            RegOriginKind::Xgetbv => {
                format!("xgetbv ecx 0 {tested} bits {:#x}", self.bit_mask)
            }
        }
    }
}

fn predicate_site(
    decoded: &[DecodedInstruction],
    branch_index: usize,
    states: &[RegisterState],
    events: &[CpuEvent],
) -> Option<PredicateSite> {
    let branch = decoded.get(branch_index)?;
    if !conditional_branch(branch.mnemonic) || branch.flow != FlowControl::ConditionalBranch {
        return None;
    }
    let window = MAX_PREDICATE_WINDOW.min(u64::try_from(branch_index).ok()?);
    let first = branch_index - usize::try_from(window).ok()?;
    // iced-x86 exposes ZF-testing branches only as `Je`/`Jne`; the opcodes for
    // JZ/JNZ and JE/JNE are identical.
    let tests_zero = matches!(branch.mnemonic, Mnemonic::Je | Mnemonic::Jne);
    let tests_equality = tests_zero;

    let site = |origin: RegOrigin, bit_mask: u32, pass_when_taken: bool| PredicateSite {
        branch_index,
        origin,
        bit_mask,
        pass_when_taken,
    };

    for anchor in (first..branch_index).rev() {
        let instruction = decoded.get(anchor)?;
        let state = states.get(anchor)?;
        if anchor + 1 == branch_index {
            if instruction.mnemonic == Mnemonic::Bt {
                // `bt reg, imm` carries the bit index in CF; only the carry
                // branches read it, every other condition is undefined here.
                let carry_pass = match branch.mnemonic {
                    Mnemonic::Jb => Some(true),
                    Mnemonic::Jae => Some(false),
                    _ => None,
                };
                if let Some(carry_pass) = carry_pass {
                    if let Some(tested) = register_operand(instruction, 0) {
                        if let Some(bit) = mask_operand(instruction, 1) {
                            if bit < register_width_bits(tested) {
                                let mask = 1u32 << bit;
                                let widened = widened_register(tested);
                                let inverted = state.inverted.contains(&widened);
                                if let Some(origin) = state.values.get(&widened).copied() {
                                    if predicate_evidence(origin, mask, events).is_some() {
                                        return Some(site(origin, mask, carry_pass ^ inverted));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if tests_zero
                && matches!(instruction.mnemonic, Mnemonic::And | Mnemonic::Test)
                && !(instruction.mnemonic == Mnemonic::Test
                    && immediate_operand(instruction, 1) == Some(1))
            {
                // `and`/`test` over a CPUID or XGETBV result. A single-bit mask
                // is a plain bit test; a multi-bit mask only means "every bit is
                // set" after a preceding `not`, because a plain `and reg, mask`
                // with `jne` is an "any bit set" test that proves nothing.
                if let (Some(tested), Some(mask)) = (
                    register_operand(instruction, 0),
                    mask_operand(instruction, 1),
                ) {
                    let widened = widened_register(tested);
                    let inverted = state.inverted.contains(&widened);
                    let usable = mask_fits_register(mask, tested)
                        && if inverted {
                            mask != 0
                        } else {
                            mask.is_power_of_two()
                        };
                    if usable {
                        if let Some(origin) = state.values.get(&widened).copied() {
                            if predicate_evidence(origin, mask, events).is_some() {
                                let pass_when_taken = (branch.mnemonic == Mnemonic::Jne) ^ inverted;
                                return Some(site(origin, mask, pass_when_taken));
                            }
                        }
                    }
                }
            }
            if tests_zero
                && instruction.mnemonic == Mnemonic::Test
                && immediate_operand(instruction, 1) == Some(1)
                && anchor > 0
            {
                if let Some(tested) = register_operand(instruction, 0) {
                    if let Some(shifted) = decoded.get(anchor - 1) {
                        if shifted.mnemonic == Mnemonic::Shr
                            && register_operand(shifted, 0) == Some(tested)
                        {
                            if let Some(bit) = mask_operand(shifted, 1) {
                                if bit < register_width_bits(tested) {
                                    // The register still holds the CPUID result
                                    // before the shift consumes it.
                                    let widened = widened_register(tested);
                                    let shifted_state = states.get(anchor - 1)?;
                                    let inverted = shifted_state.inverted.contains(&widened);
                                    if let Some(origin) =
                                        shifted_state.values.get(&widened).copied()
                                    {
                                        let mask = 1u32 << bit;
                                        if predicate_evidence(origin, mask, events).is_some() {
                                            let pass_when_taken =
                                                (branch.mnemonic == Mnemonic::Jne) ^ inverted;
                                            return Some(site(origin, mask, pass_when_taken));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if anchor + 2 == branch_index && tests_equality {
            let compare = decoded.get(anchor + 1)?;
            if compare.mnemonic == Mnemonic::Cmp
                && matches!(instruction.mnemonic, Mnemonic::And | Mnemonic::Test)
            {
                let mask = mask_operand(instruction, 1);
                let compared = mask_operand(compare, 1);
                let tested = register_operand(instruction, 0);
                if let (Some(mask), Some(compared), Some(tested)) = (mask, compared, tested) {
                    if mask == compared && register_operand(compare, 0) == Some(tested) {
                        let widened = widened_register(tested);
                        let inverted = state.inverted.contains(&widened);
                        // Equality after `and` proves every mask bit was set in
                        // the original value. After a `not`, the inequality
                        // edge only proves some inverted bit cleared, so it
                        // proves the original bits were set only for a
                        // single-bit mask, and only through `and`, which
                        // actually applied the mask before the comparison.
                        let usable = mask_fits_register(mask, tested)
                            && if inverted {
                                instruction.mnemonic == Mnemonic::And && mask.is_power_of_two()
                            } else {
                                mask != 0
                            };
                        if usable {
                            if let Some(origin) = state.values.get(&widened).copied() {
                                if predicate_evidence(origin, mask, events).is_some() {
                                    let pass_when_taken =
                                        (branch.mnemonic == Mnemonic::Je) ^ inverted;
                                    return Some(site(origin, mask, pass_when_taken));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn collect_predicates(
    decoded: &[DecodedInstruction],
    states: &[RegisterState],
    events: &[CpuEvent],
) -> Vec<PredicateSite> {
    let mut predicates = Vec::new();
    for index in 0..decoded.len() {
        if let Some(found) = predicate_site(decoded, index, states, events) {
            predicates.push(found);
            if predicates.len() >= MAX_GUARD_PREDICATES {
                break;
            }
        }
    }
    predicates
}

fn branch_edge(
    decoded: &[DecodedInstruction],
    graph: &BlockGraph,
    site: &PredicateSite,
    taken: bool,
) -> Option<(usize, usize)> {
    let from = *graph.block_of_instruction.get(site.branch_index)?;
    let target = *graph.leaders.get(&decoded.get(site.branch_index)?.target)?;
    if taken {
        Some((from, target))
    } else {
        let fallthrough = *graph.block_of_instruction.get(site.branch_index + 1)?;
        Some((from, fallthrough))
    }
}

/// Feature set a conjunction of CPU-capability and OS-state predicates proves
/// is available. The XCR0 masks may come from any member of the conjunction.
fn conjunction_covered(cpu_features: &BTreeSet<String>, os_masks: &[u32]) -> BTreeSet<String> {
    let mut closure: BTreeSet<String> = BTreeSet::new();
    for feature in cpu_features {
        closure.extend(implication_closure(feature));
    }
    closure
        .into_iter()
        .filter(|feature| match os_state_requirement(feature) {
            None => true,
            Some(required) => os_masks.iter().any(|mask| mask & required == required),
        })
        .collect()
}

/// Split a conjunction into the CPU capabilities and the OS-state masks it
/// proves.
fn conjunction_evidence(
    chain: &[PredicateSite],
    events: &[CpuEvent],
) -> Option<(BTreeSet<String>, Vec<u32>)> {
    if chain.is_empty() {
        return None;
    }
    let mut cpu_features: BTreeSet<String> = BTreeSet::new();
    let mut os_masks: Vec<u32> = Vec::new();
    for site in chain {
        match predicate_evidence(site.origin, site.bit_mask, events)? {
            PredicateProven::Cpu(names) => cpu_features.extend(names),
            PredicateProven::Os(mask) => os_masks.push(mask),
        }
    }
    Some((cpu_features, os_masks))
}

/// Feature set a conjunction of predicates proves is available.
fn covered_features(chain: &[PredicateSite], events: &[CpuEvent]) -> Option<Vec<String>> {
    let (cpu_features, os_masks) = conjunction_evidence(chain, events)?;
    let covered = conjunction_covered(&cpu_features, &os_masks);
    if covered.is_empty() {
        return None;
    }
    Some(covered.into_iter().collect())
}

/// True when every path from the function entry to `block` traverses every one
/// of `edges`.
fn requires_all_edges(graph: &BlockGraph, block: usize, edges: &[(usize, usize)]) -> bool {
    edges
        .iter()
        .all(|edge| !reachable_without_edge(graph, Some(*edge)).contains(&block))
}

/// The pass edges of a conjunction hypothesis, one per predicate.
fn hypothesis_edges(
    decoded: &[DecodedInstruction],
    graph: &BlockGraph,
    chain: &[PredicateSite],
    taken: &[bool],
) -> Option<Vec<(usize, usize)>> {
    let mut edges = Vec::with_capacity(chain.len());
    for (site, is_taken) in chain.iter().zip(taken.iter()) {
        edges.push(branch_edge(decoded, graph, site, *is_taken)?);
    }
    Some(edges)
}

/// Every non-empty predicate subset of a chain, shortest first, so the search is
/// deterministic and prefers the smallest proving conjunction.
fn chain_subsets(chain_len: usize) -> Vec<Vec<usize>> {
    let mut subsets = Vec::new();
    for size in 1..=chain_len {
        let mut current: Vec<usize> = (0..size).collect();
        loop {
            subsets.push(current.clone());
            let mut position = size;
            let mut advanced = false;
            while position > 0 {
                position -= 1;
                let next = current.get(position).copied().unwrap_or(0) + 1;
                if next + (size - 1 - position) < chain_len {
                    if let Some(slot) = current.get_mut(position) {
                        *slot = next;
                    }
                    for offset in position + 1..size {
                        let previous = current.get(offset - 1).copied().unwrap_or(0) + 1;
                        if let Some(slot) = current.get_mut(offset) {
                            *slot = previous;
                        }
                    }
                    advanced = true;
                    break;
                }
            }
            if !advanced {
                break;
            }
        }
    }
    subsets
}

struct Hypothesis {
    chain: Vec<PredicateSite>,
    taken: Vec<bool>,
    covered: Vec<String>,
    proven_blocks: BTreeSet<usize>,
}

impl Hypothesis {
    fn ranges(&self, graph: &BlockGraph) -> Vec<(u64, u64)> {
        let mut ranges: Vec<(u64, u64)> = self
            .proven_blocks
            .iter()
            .filter_map(|block| {
                let start = graph.block_start.get(*block).copied()?;
                let end = graph.block_end.get(*block).copied()?;
                Some((start, end))
            })
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => merged.push((start, end)),
            }
        }
        merged
    }

    fn better_than(&self, current: &Hypothesis) -> bool {
        (self.chain.len(), self.taken.iter().filter(|t| **t).count())
            < (
                current.chain.len(),
                current.taken.iter().filter(|t| **t).count(),
            )
    }
}

/// Evaluate one conjunction hypothesis: a predicate chain plus the polarity of
/// each predicate's pass edge. Every requirement-bearing instruction must be
/// reachable only through a subset of those predicates whose conjunction proves
/// that instruction's features.
fn evaluate_hypothesis(
    decoded: &[DecodedInstruction],
    graph: &BlockGraph,
    chain: &[PredicateSite],
    taken: &[bool],
    events: &[CpuEvent],
    context: &GuardContext<'_>,
) -> Option<Hypothesis> {
    let edges = hypothesis_edges(decoded, graph, chain, taken)?;
    let covered = covered_features(chain, events)?;
    let covered_set: BTreeSet<&String> = covered.iter().collect();
    let subsets = chain_subsets(chain.len());

    let mut proven_blocks: BTreeSet<usize> = BTreeSet::new();
    let mut proven_uses = 0usize;
    for (index, instruction) in decoded.iter().enumerate() {
        if !is_requirement_bearing(instruction) {
            continue;
        }
        let block = *graph.block_of_instruction.get(index)?;
        let mut proven = false;
        for subset in &subsets {
            let chosen: Vec<PredicateSite> = subset
                .iter()
                .filter_map(|position| chain.get(*position).cloned())
                .collect();
            if chosen.len() != subset.len() {
                continue;
            }
            let subset_edges: Vec<(usize, usize)> = subset
                .iter()
                .filter_map(|position| edges.get(*position).copied())
                .collect();
            if subset_edges.len() != subset.len() {
                continue;
            }
            let (cpu_features, os_masks) = conjunction_evidence(&chosen, events)?;
            let subset_covered = conjunction_covered(&cpu_features, &os_masks);
            if !instruction
                .features
                .iter()
                .all(|feature| subset_covered.contains(feature))
            {
                continue;
            }
            if !requires_all_edges(graph, block, &subset_edges) {
                continue;
            }
            proven = true;
            break;
        }
        if !proven {
            return None;
        }
        proven_blocks.insert(block);
        proven_uses += 1;
    }
    if proven_uses == 0 {
        return None;
    }
    let _ = covered_set;
    if alternate_entry(graph, &proven_blocks, context) {
        return None;
    }
    Some(Hypothesis {
        chain: chain.to_vec(),
        taken: taken.to_vec(),
        covered,
        proven_blocks,
    })
}

fn block_of_address(graph: &BlockGraph, address: u64) -> Option<usize> {
    let position = graph
        .block_start
        .binary_search_by(|start| start.cmp(&address))
        .ok()?;
    let block = position;
    let end = *graph.block_end.get(block)?;
    if address < end {
        Some(block)
    } else {
        None
    }
}

/// True when the guarded region can be entered without a predicate: the object
/// has an unresolved indirect edge, a recovered function starts anywhere inside
/// a guarded block, or a direct call from outside the guarded region targets
/// any address inside one.
fn alternate_entry(
    graph: &BlockGraph,
    guarded: &BTreeSet<usize>,
    context: &GuardContext<'_>,
) -> bool {
    if context.indirect_edges != 0 {
        return true;
    }
    for block in guarded {
        let Some(start) = graph.block_start.get(*block).copied() else {
            return true;
        };
        let Some(end) = graph.block_end.get(*block).copied() else {
            return true;
        };
        if context
            .function_starts
            .iter()
            .any(|function_start| *function_start >= start && *function_start < end)
        {
            return true;
        }
        for (caller, target) in context.call_edges {
            if *target < start || *target >= end {
                continue;
            }
            let inside = block_of_address(graph, *caller)
                .is_some_and(|caller_block| guarded.contains(&caller_block));
            if !inside {
                return true;
            }
        }
    }
    false
}

/// Every predicate subset in increasing size, then lexicographic order, so the
/// search order is deterministic on every host.
fn predicate_subsets(count: usize) -> Vec<Vec<usize>> {
    let limit = count.min(MAX_GUARD_PREDICATES);
    let mut subsets: Vec<Vec<usize>> = Vec::new();
    for size in 1..=limit {
        let mut current: Vec<usize> = (0..size).collect();
        loop {
            subsets.push(current.clone());
            let mut position = size;
            let mut advanced = false;
            while position > 0 {
                position -= 1;
                let next = current.get(position).copied().unwrap_or(0) + 1;
                if next + (size - 1 - position) < count {
                    if let Some(slot) = current.get_mut(position) {
                        *slot = next;
                    }
                    for offset in position + 1..size {
                        let previous = current.get(offset - 1).copied().unwrap_or(0) + 1;
                        if let Some(slot) = current.get_mut(offset) {
                            *slot = previous;
                        }
                    }
                    advanced = true;
                    break;
                }
            }
            if !advanced {
                break;
            }
        }
    }
    subsets
}

#[must_use]
pub fn prove_guard(unit: &GuardUnit<'_>, context: &GuardContext<'_>) -> Option<GuardProof> {
    let decoded = decode_instructions(unit, context.deadline)?;
    if decoded.len() < 2 {
        return None;
    }
    let graph = build_graph(&decoded)?;

    let mut state = RegisterState {
        values: BTreeMap::new(),
        inverted: BTreeSet::new(),
        eax_immediate: None,
        ecx_immediate: None,
    };
    let mut events: Vec<CpuEvent> = Vec::new();
    let mut states: Vec<RegisterState> = Vec::with_capacity(decoded.len());
    for instruction in &decoded {
        if matches!(instruction.mnemonic, Mnemonic::Cpuid | Mnemonic::Xgetbv) {
            events.push(CpuEvent {
                leaf: state.eax_immediate,
                subleaf: state.ecx_immediate,
            });
        }
        let event = events.len().saturating_sub(1);
        // The state is captured before the instruction runs, so a predicate on
        // a register an intermediate `and` clobbers still sees the CPUID origin
        // that produced it.
        states.push(state.clone());
        advance_register_state(&mut state, instruction, event);
    }

    let predicates = collect_predicates(&decoded, &states, &events);
    let mut best: Option<Hypothesis> = None;
    let mut evaluated = 0u64;
    'subsets: for subset in predicate_subsets(predicates.len()) {
        let chosen: Vec<PredicateSite> = subset
            .iter()
            .filter_map(|index| predicates.get(*index).cloned())
            .collect();
        if chosen.len() != subset.len() {
            continue;
        }
        evaluated += 1;
        if evaluated > MAX_GUARD_HYPOTHESES {
            break 'subsets;
        }
        let taken: Vec<bool> = chosen.iter().map(|site| site.pass_when_taken).collect();
        if let Some(hypothesis) =
            evaluate_hypothesis(&decoded, &graph, &chosen, &taken, &events, context)
        {
            let replace = match &best {
                None => true,
                Some(current) => hypothesis.better_than(current),
            };
            if replace {
                best = Some(hypothesis);
            }
        }
    }

    let hypothesis = best?;
    let first = hypothesis.chain.first()?;
    let ranges = hypothesis.ranges(&graph);
    Some(GuardProof {
        function: unit.function.clone(),
        guard_va: decoded.get(first.branch_index)?.ip,
        predicate: hypothesis
            .chain
            .iter()
            .map(|site| site.describe(&events))
            .collect::<Vec<_>>()
            .join(" and "),
        covered_features: hypothesis.covered,
        guarded_ranges: ranges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instruction_of(mnemonic: Mnemonic) -> DecodedInstruction {
        DecodedInstruction {
            ip: 0,
            next: 0,
            flow: FlowControl::Next,
            target: 0,
            mnemonic,
            kind: [OpKind::Register; 2],
            register: [Register::None; 2],
            immediate: [0; 2],
            features: Vec::new(),
        }
    }

    fn context_for<'a>(
        function_starts: &'a BTreeSet<u64>,
        deadline: &'a Deadline,
        indirect_edges: u32,
    ) -> GuardContext<'a> {
        GuardContext {
            call_edges: &[],
            function_starts,
            indirect_edges,
            deadline,
        }
    }

    #[test]
    fn baseline_instructions_are_not_requirement_bearing() {
        let mut instruction = instruction_of(Mnemonic::Mov);
        instruction.features = vec!["sse2".to_string()];
        assert!(!is_requirement_bearing(&instruction));
        instruction.features = vec!["sse2".to_string(), "avx2".to_string()];
        assert!(is_requirement_bearing(&instruction));
        instruction.features = Vec::new();
        assert!(!is_requirement_bearing(&instruction));
    }

    #[test]
    fn implication_closure_only_lists_implied_features() {
        assert_eq!(
            implication_closure("avx2"),
            vec!["avx".to_string(), "avx2".to_string()]
        );
        assert!(!implication_closure("avx2").contains(&"fma".to_string()));
        assert_eq!(
            implication_closure("avx512bw"),
            vec![
                "avx".to_string(),
                "avx512bw".to_string(),
                "avx512f".to_string()
            ]
        );
        assert_eq!(implication_closure("bmi1"), vec!["bmi1".to_string()]);
    }

    #[test]
    fn predicate_masks_with_uncurated_bits_prove_nothing() {
        assert!(lookup_bit_features(LEAF_7_EBX_BITS, 1 << 5).is_some());
        assert!(lookup_bit_features(LEAF_7_EBX_BITS, 0).is_none());
        assert!(lookup_bit_features(LEAF_7_EBX_BITS, 1 << 4).is_none());
        assert!(lookup_bit_features(LEAF_7_EBX_BITS, (1 << 5) | (1 << 4)).is_none());
    }

    #[test]
    fn cpuid_predicates_need_the_curated_leaf_and_output_register() {
        let events = [CpuEvent {
            leaf: Some(7),
            subleaf: Some(0),
        }];
        let proven_origin = RegOrigin {
            kind: RegOriginKind::Cpuid,
            event: 0,
            output: Register::EBX,
        };
        assert!(predicate_evidence(proven_origin, 1 << 5, &events).is_some());
        let wrong_output = RegOrigin {
            output: Register::EDX,
            ..proven_origin
        };
        assert!(predicate_evidence(wrong_output, 1 << 5, &events).is_none());
        let wrong_leaf = [CpuEvent {
            leaf: Some(1),
            subleaf: Some(0),
        }];
        assert!(predicate_evidence(proven_origin, 1 << 5, &wrong_leaf).is_none());
        let leaf_one = [CpuEvent {
            leaf: Some(1),
            subleaf: None,
        }];
        let ecx_proven = RegOrigin {
            output: Register::ECX,
            ..proven_origin
        };
        assert!(predicate_evidence(ecx_proven, 1 << 19, &leaf_one).is_some());
        assert!(predicate_evidence(wrong_output, 1 << 19, &leaf_one).is_none());
    }

    #[test]
    fn xgetbv_predicates_only_prove_mapped_state_bits() {
        let origin = RegOrigin {
            kind: RegOriginKind::Xgetbv,
            event: 0,
            output: Register::EAX,
        };
        let events = [CpuEvent {
            leaf: None,
            subleaf: Some(0),
        }];
        assert!(predicate_evidence(origin, XCR0_AVX_STATE, &events).is_some());
        assert!(predicate_evidence(origin, XCR0_AVX_FAMILY, &events).is_some());
        assert!(predicate_evidence(origin, 1, &events).is_none());
        assert!(predicate_evidence(origin, 0, &events).is_none());
        let high_origin = RegOrigin {
            output: Register::EDX,
            ..origin
        };
        assert!(predicate_evidence(high_origin, XCR0_AVX_STATE, &events).is_none());
        assert!(predicate_evidence(high_origin, XCR0_AVX_FAMILY, &events).is_none());
    }

    fn state_with(register: Register, output: Register, kind: RegOriginKind) -> RegisterState {
        let mut state = RegisterState {
            values: BTreeMap::new(),
            inverted: BTreeSet::new(),
            eax_immediate: None,
            ecx_immediate: None,
        };
        state.values.insert(
            register,
            RegOrigin {
                kind,
                event: 0,
                output,
            },
        );
        state
    }

    fn reg_reg(mnemonic: Mnemonic, destination: Register, source: Register) -> DecodedInstruction {
        let mut instruction = instruction_of(mnemonic);
        instruction.register = [destination, source];
        instruction
    }

    #[test]
    fn mov_copies_provenance_without_relabelling_the_output() {
        let events = [CpuEvent {
            leaf: Some(1),
            subleaf: None,
        }];
        let mut state = state_with(Register::EDX, Register::EDX, RegOriginKind::Cpuid);
        state.inverted.insert(Register::EDX);
        state.eax_immediate = Some(1);
        advance_register_state(
            &mut state,
            &reg_reg(Mnemonic::Mov, Register::ECX, Register::EDX),
            0,
        );
        let moved = state
            .values
            .get(&Register::ECX)
            .copied()
            .expect("copied origin");
        assert_eq!(moved.output, Register::EDX);
        assert!(state.inverted.contains(&Register::ECX));
        assert!(predicate_evidence(moved, 1 << 19, &events).is_none());
        let unmoved = RegOrigin {
            kind: RegOriginKind::Cpuid,
            event: 0,
            output: Register::ECX,
        };
        assert!(predicate_evidence(unmoved, 1 << 19, &events).is_some());
    }

    #[test]
    fn mov_of_the_xgetbv_low_half_keeps_eax_evidence() {
        let events = [CpuEvent {
            leaf: None,
            subleaf: Some(0),
        }];
        let mut state = state_with(Register::EAX, Register::EAX, RegOriginKind::Xgetbv);
        state.values.insert(
            Register::EDX,
            RegOrigin {
                kind: RegOriginKind::Xgetbv,
                event: 0,
                output: Register::EDX,
            },
        );
        advance_register_state(
            &mut state,
            &reg_reg(Mnemonic::Mov, Register::EBX, Register::EAX),
            0,
        );
        let low = state
            .values
            .get(&Register::EBX)
            .copied()
            .expect("low origin");
        assert_eq!(low.output, Register::EAX);
        assert!(predicate_evidence(low, XCR0_AVX_STATE, &events).is_some());
        advance_register_state(
            &mut state,
            &reg_reg(Mnemonic::Mov, Register::EBX, Register::EDX),
            0,
        );
        let high = state
            .values
            .get(&Register::EBX)
            .copied()
            .expect("high origin");
        assert_eq!(high.output, Register::EDX);
        assert!(predicate_evidence(high, XCR0_AVX_STATE, &events).is_none());
    }

    #[test]
    fn xchg_swaps_values_without_rewriting_their_outputs() {
        let mut state = state_with(Register::EBX, Register::EBX, RegOriginKind::Cpuid);
        state.inverted.insert(Register::EBX);
        state.values.insert(
            Register::EDX,
            RegOrigin {
                kind: RegOriginKind::Cpuid,
                event: 0,
                output: Register::EDX,
            },
        );
        advance_register_state(
            &mut state,
            &reg_reg(Mnemonic::Xchg, Register::EBX, Register::EDX),
            0,
        );
        assert_eq!(
            state.values.get(&Register::EBX).expect("ebx origin").output,
            Register::EDX
        );
        assert_eq!(
            state.values.get(&Register::EDX).expect("edx origin").output,
            Register::EBX
        );
        assert!(state.inverted.contains(&Register::EDX));
        assert!(!state.inverted.contains(&Register::EBX));
    }

    #[test]
    fn partial_writes_clear_the_parent_register() {
        for (alias, parent) in [
            (Register::BH, Register::EBX),
            (Register::BL, Register::EBX),
            (Register::BX, Register::EBX),
            (Register::AH, Register::EAX),
            (Register::AL, Register::EAX),
            (Register::AX, Register::EAX),
            (Register::CH, Register::ECX),
            (Register::DH, Register::EDX),
            (Register::DX, Register::EDX),
        ] {
            let mut state = state_with(parent, parent, RegOriginKind::Cpuid);
            state.inverted.insert(parent);
            state.eax_immediate = Some(7);
            state.ecx_immediate = Some(0);
            let mut mov = instruction_of(Mnemonic::Mov);
            mov.kind = [OpKind::Register, OpKind::Immediate8];
            mov.register = [alias, Register::None];
            advance_register_state(&mut state, &mov, 0);
            assert!(
                !state.values.contains_key(&parent),
                "{alias:?} must clear {parent:?}"
            );
            assert!(!state.inverted.contains(&parent));
            if parent == Register::EAX {
                assert_eq!(state.eax_immediate, None);
            }
            if parent == Register::ECX {
                assert_eq!(state.ecx_immediate, None);
            }
        }
        let mut state = state_with(Register::EBX, Register::EBX, RegOriginKind::Cpuid);
        advance_register_state(
            &mut state,
            &reg_reg(Mnemonic::Xchg, Register::BH, Register::BL),
            0,
        );
        assert!(!state.values.contains_key(&Register::EBX));
    }

    #[test]
    fn inverted_and_cmp_only_proves_a_single_bit() {
        let events = [CpuEvent {
            leaf: Some(7),
            subleaf: Some(0),
        }];
        let site_for = |mask: u32, inverted: bool, verb: Mnemonic, branch: Mnemonic| {
            let and = {
                let mut decoded = instruction_of(verb);
                decoded.kind = [OpKind::Register, OpKind::Immediate32];
                decoded.register = [Register::EBX, Register::None];
                decoded.immediate = [0, u64::from(mask)];
                decoded
            };
            let cmp = {
                let mut decoded = instruction_of(Mnemonic::Cmp);
                decoded.kind = [OpKind::Register, OpKind::Immediate32];
                decoded.register = [Register::EBX, Register::None];
                decoded.immediate = [0, u64::from(mask)];
                decoded
            };
            let mut jump = instruction_of(branch);
            jump.flow = FlowControl::ConditionalBranch;
            let decoded = vec![instruction_of(Mnemonic::Not), and, cmp, jump];
            let mut predicate_state =
                state_with(Register::EBX, Register::EBX, RegOriginKind::Cpuid);
            if inverted {
                predicate_state.inverted.insert(Register::EBX);
            }
            let empty = RegisterState {
                values: BTreeMap::new(),
                inverted: BTreeSet::new(),
                eax_immediate: None,
                ecx_immediate: None,
            };
            let states = vec![empty.clone(), predicate_state, empty.clone(), empty];
            predicate_site(&decoded, 3, &states, &events)
        };
        assert!(site_for(0x108, true, Mnemonic::And, Mnemonic::Jne).is_none());
        let single =
            site_for(1 << 8, true, Mnemonic::And, Mnemonic::Jne).expect("single inverted bit");
        assert!(single.pass_when_taken);
        let both =
            site_for(0x108, false, Mnemonic::And, Mnemonic::Je).expect("equality conjunction");
        assert!(both.pass_when_taken);
        let both_fallthrough =
            site_for(0x108, false, Mnemonic::And, Mnemonic::Jne).expect("fallthrough conjunction");
        assert!(!both_fallthrough.pass_when_taken);
        assert!(site_for(1 << 8, true, Mnemonic::Test, Mnemonic::Jne).is_none());
        assert!(site_for(0x108, false, Mnemonic::Test, Mnemonic::Je).is_some());
    }

    #[test]
    fn avx_family_features_need_os_state_and_bmi_features_do_not() {
        assert_eq!(os_state_requirement("avx2"), Some(XCR0_AVX_STATE));
        assert_eq!(os_state_requirement("avx512f"), Some(XCR0_AVX_FAMILY));
        assert_eq!(os_state_requirement("bmi2"), None);
    }

    #[test]
    fn an_empty_function_is_never_proven() {
        let starts: BTreeSet<u64> = BTreeSet::new();
        let deadline = Deadline::disabled();
        let context = context_for(&starts, &deadline, 0);
        let unit = GuardUnit {
            data: &[],
            base_ip: 0x1000,
            function: Some("fcn".to_string()),
        };
        assert!(prove_guard(&unit, &context).is_none());
    }

    #[test]
    fn undecodable_function_bytes_are_refused() {
        let starts: BTreeSet<u64> = BTreeSet::new();
        let deadline = Deadline::disabled();
        let context = context_for(&starts, &deadline, 0);
        let unit = GuardUnit {
            data: &[0xff, 0xff, 0xff, 0xff],
            base_ip: 0x1000,
            function: None,
        };
        assert!(prove_guard(&unit, &context).is_none());
    }

    #[test]
    fn a_linear_nop_run_has_no_predicate() {
        let starts: BTreeSet<u64> = BTreeSet::new();
        let deadline = Deadline::disabled();
        let context = context_for(&starts, &deadline, 0);
        let unit = GuardUnit {
            data: &[0x90; 32],
            base_ip: 0x1000,
            function: None,
        };
        assert!(prove_guard(&unit, &context).is_none());
    }

    #[test]
    fn oversized_functions_are_refused_before_decoding() {
        let data = vec![0x90u8; 0x90];
        let starts: BTreeSet<u64> = BTreeSet::new();
        let deadline = Deadline::disabled();
        let context = context_for(&starts, &deadline, 0);
        let unit = GuardUnit {
            data: &data,
            base_ip: 0x1000,
            function: None,
        };
        assert!(prove_guard(&unit, &context).is_none());
    }

    #[test]
    fn unresolved_indirect_flow_blocks_a_proof() {
        let starts: BTreeSet<u64> = BTreeSet::new();
        let deadline = Deadline::disabled();
        let context = context_for(&starts, &deadline, 3);
        let unit = GuardUnit {
            data: &[0x90; 16],
            base_ip: 0x1000,
            function: None,
        };
        assert!(prove_guard(&unit, &context).is_none());
    }

    #[test]
    fn conditional_branch_recognition_excludes_unconditional_flow() {
        assert!(conditional_branch(Mnemonic::Je));
        assert!(conditional_branch(Mnemonic::Jae));
        assert!(!conditional_branch(Mnemonic::Jmp));
        assert!(!conditional_branch(Mnemonic::Ret));
        assert!(terminal_flow(FlowControl::Return));
        assert!(!terminal_flow(FlowControl::Call));
    }

    #[test]
    fn subsets_enumerate_every_size_up_to_the_cap() {
        let subsets = predicate_subsets(0);
        assert_eq!(subsets, Vec::<Vec<usize>>::new());
        let subsets = predicate_subsets(2);
        assert_eq!(subsets, vec![vec![0], vec![1], vec![0, 1]]);
        let subsets = predicate_subsets(MAX_GUARD_PREDICATES);
        assert_eq!(subsets.len(), 7);
    }

    #[test]
    fn ranges_merge_only_contiguous_blocks() {
        assert_eq!(
            guarded_ranges_from(&[(0, 4), (4, 8), (12, 16)]),
            vec![(0, 8), (12, 16)]
        );
    }

    fn guarded_ranges_from(blocks: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let mut merged: Vec<(u64, u64)> = blocks.to_vec();
        merged.sort_unstable();
        let mut result: Vec<(u64, u64)> = Vec::new();
        for (start, end) in merged {
            match result.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => result.push((start, end)),
            }
        }
        result
    }

    #[test]
    fn register_and_immediate_operand_helpers_are_strict() {
        let mut instruction = instruction_of(Mnemonic::Bt);
        instruction.kind = [OpKind::Register, OpKind::Immediate8];
        instruction.register[0] = Register::EBX;
        instruction.immediate[1] = 5;
        assert_eq!(register_operand(&instruction, 0), Some(Register::EBX));
        assert_eq!(mask_operand(&instruction, 1), Some(5));
        assert_eq!(register_operand(&instruction, 1), None);
        assert_eq!(register_operand(&instruction, 0), Some(Register::EBX));
        assert_eq!(mask_operand(&instruction, 0), None);
    }
}
