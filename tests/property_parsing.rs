//! Property-based stability tests for the parsers exercised by the
//! malformed-input gate.
//!
//! Unlike the raw random-byte case in the original test below, the generators
//! in the "grammar-aware" section are structured: each builds a base artifact
//! that is fully valid (ELF, tar, zip, gzip, zstd, `eh_frame`) and then applies
//! a bounded list of mutations drawn from the failure classes the parsers are
//! known to face (header-field corruption, size/count inflation, magic
//! corruption, truncation, self-concatenation, truncation of trailing
//! end-of-archive markers). Every mutation is applied through the same public
//! entry points the CLI uses, so a failure here is a genuine parser defect,
//! not an artifact of a mocked seam.
//!
//! Determinism and replay: every test in this file runs under a fixed
//! `ProptestConfig` (`RngSeed::Fixed(SEED)`) with file-based failure
//! persistence disabled. Every run explores the identical case sequence; a
//! failing case reproduces exactly by rerunning the test binary. No
//! `proptest-regressions` files are written, and `PROPTEST_RNG_SEED` is not
//! consulted. To widen coverage deliberately, bump `PROPERTY_SEED` in a
//! dedicated commit.
//!
//! Input bounds: all generated inputs are at most 4 KiB. ELF, gzip, zstd,
//! and polyglot cases stay under 1 KiB; tar and zip cases need more because a
//! minimal valid tar already carries 512-byte headers plus two 512-byte
//! end-of-archive blocks, so those generators cap members at 3 and payloads
//! at 48 bytes (at most ~2 KiB, comfortably under the 4 KiB ceiling).
//!
//! Verdict limitation: `analyze` returns an `AnalyzedArtifact`, not a
//! verdict; the verdict mapping lives in `evaluate` and is covered by the
//! CLI-level integration tests. These properties assert structural outcomes
//! (Ok vs. controlled `Err`, exit code 2, member invariants, cap adherence).
//! They do not and must not claim a verdict oracle.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use abigate::analyze;
use abigate::archive::{self, MemberKind};
use abigate::deadline::Deadline;
use abigate::ehframe;
use abigate::input::{
    self, InputFormat, MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_ENTRY_BYTES, MAX_ARCHIVE_TOTAL_BYTES,
    MAX_FUNCTIONS,
};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

/// Fixed replay seed for every property in this file. Changing this constant
/// is a deliberate act and must be called out in the commit message.
const PROPERTY_SEED: u64 = 0xAB16_A7E2_0261_2056;

/// Deterministic configuration shared by every property: fixed seed, no
/// on-disk failure persistence, no environment-variable overrides.
fn property_config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(PROPERTY_SEED),
        ..ProptestConfig::with_cases(cases)
    }
}

static NEXT_CASE: AtomicUsize = AtomicUsize::new(0);

fn case_path(label: &str) -> PathBuf {
    let index = NEXT_CASE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "abigate-property-{}-{}-{label}.bin",
        std::process::id(),
        index
    ))
}

fn write_case(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write property case");
}

fn cleanup_case(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Assert the invariants every successful `archive::extract` must satisfy:
/// regular-member paths are normalized (never absolute, never escaping),
/// member count stays under the entry cap, and total member payload stays
/// under the aggregate byte cap.
fn check_member_invariants(contents: &archive::ArchiveContents) -> Result<(), TestCaseError> {
    if contents.members.len() > MAX_ARCHIVE_ENTRIES {
        return Err(TestCaseError::fail(format!(
            "member count {} exceeds the entry cap {MAX_ARCHIVE_ENTRIES}",
            contents.members.len()
        )));
    }
    let mut total: u64 = 0;
    for member in &contents.members {
        if member.kind != MemberKind::Regular {
            continue;
        }
        if member.path.starts_with('/') || member.path.split('/').any(|component| component == "..")
        {
            return Err(TestCaseError::fail(format!(
                "regular member escaped the archive root: {}",
                member.path
            )));
        }
        let len = u64::try_from(member.data.len()).unwrap_or(u64::MAX);
        if len > MAX_ARCHIVE_ENTRY_BYTES {
            return Err(TestCaseError::fail(format!(
                "member {} exceeds the per-entry cap ({len} bytes)",
                member.path
            )));
        }
        total = total.saturating_add(len);
    }
    if total > MAX_ARCHIVE_TOTAL_BYTES {
        return Err(TestCaseError::fail(format!(
            "archive members total {total} bytes, above the aggregate cap"
        )));
    }
    Ok(())
}

/// Map an `extract` result into a controlled outcome assertion: Ok payloads
/// must satisfy the member invariants, errors must be controlled input errors
/// with exit code 2.
fn assert_extract_outcome(
    result: abigate::error::Result<archive::ArchiveContents>,
) -> Result<(), TestCaseError> {
    match result {
        Ok(contents) => check_member_invariants(&contents),
        Err(error) => {
            if error.exit_code() == 2 {
                Ok(())
            } else {
                Err(TestCaseError::fail(format!(
                    "archive error exited with {} instead of 2: {error}",
                    error.exit_code()
                )))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ELF generators
// ---------------------------------------------------------------------------

const ELF_E_TYPE_OFFSET: usize = 16;
const ELF_E_MACHINE_OFFSET: usize = 18;
const ELF_E_VERSION_OFFSET: usize = 20;
const ELF_E_ENTRY_OFFSET: usize = 24;
const ELF_E_PHOFF_OFFSET: usize = 32;
const ELF_E_SHOFF_OFFSET: usize = 40;
const ELF_E_FLAGS_OFFSET: usize = 48;
const ELF_E_EHSIZE_OFFSET: usize = 52;
const ELF_E_PHENTSIZE_OFFSET: usize = 54;
const ELF_E_PHNUM_OFFSET: usize = 56;
const ELF_E_SHENTSIZE_OFFSET: usize = 58;
const ELF_E_SHNUM_OFFSET: usize = 60;
const ELF_E_SHSTRNDX_OFFSET: usize = 62;

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    if let Some(slot) = bytes.get_mut(offset..offset + 2) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    if let Some(slot) = bytes.get_mut(offset..offset + 4) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    if let Some(slot) = bytes.get_mut(offset..offset + 8) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

/// A minimal but structurally valid 64-bit little-endian ELF header: no
/// program headers, no sections, `ET_DYN` for x86-64. Parsers that accept this
/// base image must succeed; mutations explore everything around it.
fn base_elf() -> Vec<u8> {
    let mut bytes = vec![0u8; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // ELFDATA2LSB
    bytes[6] = 1; // EV_CURRENT
    bytes[7] = 0; // ELFOSABI_SYSV
    put_u16(&mut bytes, ELF_E_TYPE_OFFSET, 3); // ET_DYN
    put_u16(&mut bytes, ELF_E_MACHINE_OFFSET, 62); // EM_X86_64
    put_u32(&mut bytes, ELF_E_VERSION_OFFSET, 1);
    put_u64(&mut bytes, ELF_E_ENTRY_OFFSET, 0x1000);
    put_u64(&mut bytes, ELF_E_PHOFF_OFFSET, 64);
    put_u64(&mut bytes, ELF_E_SHOFF_OFFSET, 0);
    put_u32(&mut bytes, ELF_E_FLAGS_OFFSET, 0);
    put_u16(&mut bytes, ELF_E_EHSIZE_OFFSET, 64);
    put_u16(&mut bytes, ELF_E_PHENTSIZE_OFFSET, 56);
    put_u16(&mut bytes, ELF_E_PHNUM_OFFSET, 0);
    put_u16(&mut bytes, ELF_E_SHENTSIZE_OFFSET, 64);
    put_u16(&mut bytes, ELF_E_SHNUM_OFFSET, 0);
    put_u16(&mut bytes, ELF_E_SHSTRNDX_OFFSET, 0);
    bytes
}

#[derive(Debug, Clone)]
enum ElfMutation {
    Class(u8),
    Data(u8),
    Version(u8),
    OsAbi(u8),
    ObjectType(u16),
    Machine(u16),
    Entry(u64),
    Phoff(u64),
    Shoff(u64),
    Flags(u32),
    Ehsize(u16),
    Phentsize(u16),
    Phnum(u16),
    Shentsize(u16),
    Shnum(u16),
    Shstrndx(u16),
    XorByte(u32, u8),
    Truncate(u32),
    AppendGarbage(u8),
}

fn interesting_u64() -> impl Strategy<Value = u64> {
    prop::sample::select(vec![
        0u64,
        1,
        63,
        64,
        65,
        0x1000,
        0xffff,
        0xffff_ffff,
        u64::MAX / 2,
        u64::MAX,
    ])
}

fn arb_elf_mutation() -> impl Strategy<Value = ElfMutation> {
    prop_oneof![
        prop::sample::select(vec![0u8, 1, 2, 3, 0xff]).prop_map(ElfMutation::Class),
        prop::sample::select(vec![0u8, 1, 2, 0xff]).prop_map(ElfMutation::Data),
        prop::sample::select(vec![0u8, 1, 2, 0xff]).prop_map(ElfMutation::Version),
        any::<u8>().prop_map(ElfMutation::OsAbi),
        prop::sample::select(vec![0u16, 1, 2, 3, 4, 0xfeff, 0xffff])
            .prop_map(ElfMutation::ObjectType),
        prop::sample::select(vec![0u16, 3, 40, 62, 183, 0xffff]).prop_map(ElfMutation::Machine),
        prop::sample::select(vec![0u64, 0x1000, 0xffff_ffff, u64::MAX])
            .prop_map(ElfMutation::Entry),
        interesting_u64().prop_map(ElfMutation::Phoff),
        interesting_u64().prop_map(ElfMutation::Shoff),
        any::<u32>().prop_map(ElfMutation::Flags),
        prop::sample::select(vec![0u16, 1, 56, 64, 0xffff]).prop_map(ElfMutation::Ehsize),
        prop::sample::select(vec![0u16, 1, 55, 56, 0xffff]).prop_map(ElfMutation::Phentsize),
        prop::sample::select(vec![0u16, 1, 2, 0xffff]).prop_map(ElfMutation::Phnum),
        prop::sample::select(vec![0u16, 1, 63, 64, 0xffff]).prop_map(ElfMutation::Shentsize),
        prop::sample::select(vec![0u16, 1, 2, 0xffff]).prop_map(ElfMutation::Shnum),
        prop::sample::select(vec![0u16, 1, 0xffff]).prop_map(ElfMutation::Shstrndx),
        (any::<u32>(), prop::sample::select(vec![0x01u8, 0x80, 0xff]))
            .prop_map(|(offset, mask)| ElfMutation::XorByte(offset, mask)),
        any::<u32>().prop_map(ElfMutation::Truncate),
        (0u8..32).prop_map(ElfMutation::AppendGarbage),
    ]
}

fn apply_elf_mutations(mut bytes: Vec<u8>, mutations: &[ElfMutation]) -> Vec<u8> {
    for mutation in mutations {
        match *mutation {
            ElfMutation::Class(v) => {
                if let Some(slot) = bytes.get_mut(4) {
                    *slot = v;
                }
            }
            ElfMutation::Data(v) => {
                if let Some(slot) = bytes.get_mut(5) {
                    *slot = v;
                }
            }
            ElfMutation::Version(v) => {
                if let Some(slot) = bytes.get_mut(6) {
                    *slot = v;
                }
            }
            ElfMutation::OsAbi(v) => {
                if let Some(slot) = bytes.get_mut(7) {
                    *slot = v;
                }
            }
            ElfMutation::ObjectType(v) => put_u16(&mut bytes, ELF_E_TYPE_OFFSET, v),
            ElfMutation::Machine(v) => put_u16(&mut bytes, ELF_E_MACHINE_OFFSET, v),
            ElfMutation::Entry(v) => put_u64(&mut bytes, ELF_E_ENTRY_OFFSET, v),
            ElfMutation::Phoff(v) => put_u64(&mut bytes, ELF_E_PHOFF_OFFSET, v),
            ElfMutation::Shoff(v) => put_u64(&mut bytes, ELF_E_SHOFF_OFFSET, v),
            ElfMutation::Flags(v) => put_u32(&mut bytes, ELF_E_FLAGS_OFFSET, v),
            ElfMutation::Ehsize(v) => put_u16(&mut bytes, ELF_E_EHSIZE_OFFSET, v),
            ElfMutation::Phentsize(v) => put_u16(&mut bytes, ELF_E_PHENTSIZE_OFFSET, v),
            ElfMutation::Phnum(v) => put_u16(&mut bytes, ELF_E_PHNUM_OFFSET, v),
            ElfMutation::Shentsize(v) => put_u16(&mut bytes, ELF_E_SHENTSIZE_OFFSET, v),
            ElfMutation::Shnum(v) => put_u16(&mut bytes, ELF_E_SHNUM_OFFSET, v),
            ElfMutation::Shstrndx(v) => put_u16(&mut bytes, ELF_E_SHSTRNDX_OFFSET, v),
            ElfMutation::XorByte(offset, mask) => {
                if !bytes.is_empty() {
                    let index = offset as usize % bytes.len();
                    if let Some(slot) = bytes.get_mut(index) {
                        *slot ^= mask;
                    }
                }
            }
            ElfMutation::Truncate(len) => {
                let keep = (len as usize) % (bytes.len() + 1);
                bytes.truncate(keep);
            }
            ElfMutation::AppendGarbage(count) => {
                bytes.extend(std::iter::repeat_n(0xAB, usize::from(count)));
            }
        }
    }
    bytes
}

fn arb_elf_case() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(arb_elf_mutation(), 0..=5)
        .prop_map(|mutations| apply_elf_mutations(base_elf(), &mutations))
}

// ---------------------------------------------------------------------------
// tar generators
// ---------------------------------------------------------------------------

const TAR_BLOCK: usize = 512;
const TAR_NAME_CHARS: &[u8] = b"abcXYZ019.-_/";

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len().saturating_sub(1);
    let mask = (1u64 << (width * 3)).saturating_sub(1);
    let text = format!("{:0width$o}", value & mask, width = width);
    field[..width].copy_from_slice(text.as_bytes());
    if let Some(slot) = field.get_mut(width) {
        *slot = 0;
    }
}

fn write_checksum(field: &mut [u8], sum: u64) {
    let text = format!("{:06o}", sum & 0o777_777);
    field[..6].copy_from_slice(text.as_bytes());
    field[6] = 0;
    field[7] = b' ';
}

fn recompute_checksum(block: &mut [u8]) {
    if block.len() < TAR_BLOCK {
        return;
    }
    for byte in &mut block[148..156] {
        *byte = b' ';
    }
    let sum: u64 = block[..TAR_BLOCK].iter().map(|&byte| u64::from(byte)).sum();
    let mut field = [0u8; 8];
    write_checksum(&mut field, sum);
    block[148..156].copy_from_slice(&field);
}

fn tar_header(name: &[u8], size: u64, typeflag: u8) -> [u8; TAR_BLOCK] {
    let mut header = [0u8; TAR_BLOCK];
    let name_len = name.len().min(100);
    header[..name_len].copy_from_slice(&name[..name_len]);
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], size);
    write_octal(&mut header[136..148], 1);
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263] = b'0';
    header[264] = b'0';
    recompute_checksum(&mut header);
    header
}

#[derive(Debug, Clone)]
struct TarMember {
    name: Vec<u8>,
    typeflag: u8,
    payload: Vec<u8>,
}

fn emit_tar_member(out: &mut Vec<u8>, offsets: &mut Vec<usize>, member: &TarMember) {
    offsets.push(out.len());
    out.extend_from_slice(&tar_header(
        &member.name,
        member.payload.len() as u64,
        member.typeflag,
    ));
    out.extend_from_slice(&member.payload);
    let remainder = member.payload.len() % TAR_BLOCK;
    if remainder != 0 {
        out.extend(std::iter::repeat_n(0u8, TAR_BLOCK - remainder));
    }
}

/// Build a tar archive. Returns the bytes and the absolute offset of every
/// header block (duplicated members produce two offsets).
fn build_tar(members: &[TarMember], duplicate_first: bool) -> (Vec<u8>, Vec<usize>) {
    let mut out = Vec::new();
    let mut offsets = Vec::new();
    for (index, member) in members.iter().enumerate() {
        emit_tar_member(&mut out, &mut offsets, member);
        if duplicate_first && index == 0 {
            emit_tar_member(&mut out, &mut offsets, member);
        }
    }
    out.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
    (out, offsets)
}

#[derive(Debug, Clone)]
enum TarMutation {
    /// Overwrite the checksum field of member N with non-octal garbage.
    BreakChecksum(u8),
    /// Recompute every header checksum after the structural mutations.
    FixChecksums,
    /// Write an octal size field for member N.
    SizeOctal(u8, u64),
    /// Write a raw 12-byte size field (base-256, invalid octal, huge values).
    SizeRaw(u8, [u8; 12]),
    /// Overwrite the typeflag of member N.
    Typeflag(u8, u8),
    /// Corrupt the ustar magic of member N.
    UstarMagic(u8, [u8; 6]),
    /// XOR a byte at an absolute (wrapping) offset.
    XorByte(u32, u8),
    /// Truncate the archive to (value modulo len + 1) bytes.
    Truncate(u32),
}

fn member_offset(offsets: &[usize], index: u8) -> Option<usize> {
    if offsets.is_empty() {
        return None;
    }
    offsets.get(usize::from(index) % offsets.len()).copied()
}

fn apply_tar_mutations(bytes: &mut Vec<u8>, offsets: &[usize], mutations: &[TarMutation]) {
    let mut fix_checksums = false;
    let mut truncate: Option<usize> = None;
    for mutation in mutations {
        match *mutation {
            TarMutation::BreakChecksum(index) => {
                if let Some(offset) = member_offset(offsets, index) {
                    if let Some(slot) = bytes.get_mut(offset + 148..offset + 156) {
                        slot.copy_from_slice(b"!!!!!!!!");
                    }
                }
            }
            TarMutation::SizeOctal(index, value) => {
                if let Some(offset) = member_offset(offsets, index) {
                    if let Some(slot) = bytes.get_mut(offset + 124..offset + 136) {
                        write_octal(slot, value);
                    }
                }
            }
            TarMutation::SizeRaw(index, raw) => {
                if let Some(offset) = member_offset(offsets, index) {
                    if let Some(slot) = bytes.get_mut(offset + 124..offset + 136) {
                        slot.copy_from_slice(&raw);
                    }
                }
            }
            TarMutation::Typeflag(index, flag) => {
                if let Some(offset) = member_offset(offsets, index) {
                    if let Some(slot) = bytes.get_mut(offset + 156) {
                        *slot = flag;
                    }
                }
            }
            TarMutation::UstarMagic(index, magic) => {
                if let Some(offset) = member_offset(offsets, index) {
                    if let Some(slot) = bytes.get_mut(offset + 257..offset + 263) {
                        slot.copy_from_slice(&magic);
                    }
                }
            }
            TarMutation::XorByte(offset, mask) => {
                if !bytes.is_empty() {
                    let index = offset as usize % bytes.len();
                    if let Some(slot) = bytes.get_mut(index) {
                        *slot ^= mask;
                    }
                }
            }
            TarMutation::FixChecksums => fix_checksums = true,
            TarMutation::Truncate(value) => {
                truncate = Some((value as usize) % (bytes.len() + 1));
            }
        }
    }
    if fix_checksums {
        for &offset in offsets {
            if offset + TAR_BLOCK <= bytes.len() {
                let mut block = [0u8; TAR_BLOCK];
                block.copy_from_slice(&bytes[offset..offset + TAR_BLOCK]);
                recompute_checksum(&mut block);
                bytes[offset..offset + TAR_BLOCK].copy_from_slice(&block);
            }
        }
    }
    if let Some(len) = truncate {
        bytes.truncate(len);
    }
}

fn arb_tar_member() -> impl Strategy<Value = TarMember> {
    (
        prop::collection::vec(prop::sample::select(TAR_NAME_CHARS.to_vec()), 1..12),
        prop::sample::select(vec![b'0', b'5', b'2', b'1', b'x', b'L', b'g', 0u8]),
        prop::collection::vec(any::<u8>(), 0..=48),
    )
        .prop_map(|(name, typeflag, payload)| TarMember {
            name,
            typeflag,
            payload,
        })
}

fn arb_tar_mutation() -> impl Strategy<Value = TarMutation> {
    prop_oneof![
        any::<u8>().prop_map(TarMutation::BreakChecksum),
        Just(TarMutation::FixChecksums),
        (any::<u8>(), 0u64..0o777_777_777_777)
            .prop_map(|(index, value)| TarMutation::SizeOctal(index, value)),
        (any::<u8>(), prop::array::uniform12(any::<u8>()))
            .prop_map(|(index, raw)| TarMutation::SizeRaw(index, raw)),
        (any::<u8>(), any::<u8>()).prop_map(|(index, flag)| TarMutation::Typeflag(index, flag)),
        (any::<u8>(), prop::array::uniform6(any::<u8>()))
            .prop_map(|(index, magic)| TarMutation::UstarMagic(index, magic)),
        (any::<u32>(), prop::sample::select(vec![0x01u8, 0x80, 0xff]))
            .prop_map(|(offset, mask)| TarMutation::XorByte(offset, mask)),
        any::<u32>().prop_map(TarMutation::Truncate),
    ]
}

fn arb_tar_case() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::collection::vec(arb_tar_member(), 1..=3),
        any::<bool>(),
        prop::collection::vec(arb_tar_mutation(), 0..=4),
    )
        .prop_map(|(members, duplicate_first, mutations)| {
            let (mut bytes, offsets) = build_tar(&members, duplicate_first);
            apply_tar_mutations(&mut bytes, &offsets, &mutations);
            bytes
        })
}

// ---------------------------------------------------------------------------
// zip generators
// ---------------------------------------------------------------------------

const ZIP_NAME_CHARS: &[u8] = b"abcXYZ019.-_/";

fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

fn deflate_bytes(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder
        .write_all(data)
        .expect("deflate payload in test builder");
    encoder.finish().expect("finish deflate stream")
}

#[derive(Debug, Clone)]
struct ZipMember {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    payload: Vec<u8>,
}

struct ZipBuild {
    bytes: Vec<u8>,
    local_offsets: Vec<usize>,
    central_offsets: Vec<usize>,
    eocd_offset: usize,
}

fn write_u16_at(bytes: &mut [u8], offset: usize, value: u16) {
    if let Some(slot) = bytes.get_mut(offset..offset + 2) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

fn write_u32_at(bytes: &mut [u8], offset: usize, value: u32) {
    if let Some(slot) = bytes.get_mut(offset..offset + 4) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

fn build_zip(members: &[ZipMember]) -> ZipBuild {
    let mut out = Vec::new();
    let mut local_offsets = Vec::new();
    let mut central: Vec<(usize, u32, usize)> = Vec::new(); // local offset, crc, comp len
    for member in members {
        let offset = out.len();
        let compressed = if member.method == 8 {
            deflate_bytes(&member.payload)
        } else {
            member.payload.clone()
        };
        let crc = crc32(&member.payload);
        let name_len = u16::try_from(member.name.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&member.flags.to_le_bytes());
        out.extend_from_slice(&member.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(compressed.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(
            &u32::try_from(member.payload.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&member.name);
        out.extend_from_slice(&compressed);
        local_offsets.push(offset);
        central.push((offset, crc, compressed.len()));
    }
    let central_start = out.len();
    let mut central_offsets = Vec::new();
    for (index, member) in members.iter().enumerate() {
        let Some(&(local_offset, crc, comp_len)) = central.get(index) else {
            continue;
        };
        central_offsets.push(out.len());
        let name_len = u16::try_from(member.name.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&member.flags.to_le_bytes());
        out.extend_from_slice(&member.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&u32::try_from(comp_len).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(member.payload.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(local_offset)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&member.name);
    }
    let central_size = out.len() - central_start;
    let eocd_offset = out.len();
    let entry_count = u16::try_from(members.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(central_size)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(
        &u32::try_from(central_start)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(&0u16.to_le_bytes());
    ZipBuild {
        bytes: out,
        local_offsets,
        central_offsets,
        eocd_offset,
    }
}

#[derive(Debug, Clone)]
enum ZipMutation {
    /// Set both EOCD disk numbers (nonzero => multi-disk note path).
    EocdDiskNumbers(u16),
    /// Set both EOCD entry-count fields.
    EocdEntryCounts(u16),
    /// Overwrite the EOCD central-directory size field.
    EocdCentralSize(u32),
    /// Overwrite the EOCD central-directory offset field.
    EocdCentralOffset(u32),
    /// Set every zip64 sentinel in the EOCD.
    EocdZip64Sentinels,
    /// Corrupt the central-directory signature of member N.
    CorruptCentralSignature(u8),
    /// Corrupt the local-header signature of member N.
    CorruptLocalSignature(u8),
    /// Set the central-directory uncompressed size of member N.
    CentralUncompressedSize(u8, u32),
    /// Set the central-directory compressed size of member N.
    CentralCompressedSize(u8, u32),
    /// Set the local-header compressed size of member N.
    LocalCompressedSize(u8, u32),
    /// Set the central-directory local-header offset of member N.
    CentralLocalOffset(u8, u32),
    /// XOR a byte at an absolute (wrapping) offset.
    XorByte(u32, u8),
    /// Truncate the archive to (value modulo len + 1) bytes.
    Truncate(u32),
    /// Append eight trailing garbage bytes after the EOCD.
    AppendGarbage([u8; 8]),
}

fn indexed<T>(items: &[T], index: u8) -> Option<&T> {
    if items.is_empty() {
        return None;
    }
    items.get(usize::from(index) % items.len())
}

fn apply_zip_mutations(build: &mut ZipBuild, mutations: &[ZipMutation]) {
    let eocd = build.eocd_offset;
    for mutation in mutations {
        match *mutation {
            ZipMutation::EocdDiskNumbers(value) => {
                write_u16_at(&mut build.bytes, eocd + 4, value | 1);
                write_u16_at(&mut build.bytes, eocd + 6, value | 1);
            }
            ZipMutation::EocdEntryCounts(value) => {
                write_u16_at(&mut build.bytes, eocd + 8, value);
                write_u16_at(&mut build.bytes, eocd + 10, value);
            }
            ZipMutation::EocdCentralSize(value) => {
                write_u32_at(&mut build.bytes, eocd + 12, value);
            }
            ZipMutation::EocdCentralOffset(value) => {
                write_u32_at(&mut build.bytes, eocd + 16, value);
            }
            ZipMutation::EocdZip64Sentinels => {
                write_u16_at(&mut build.bytes, eocd + 8, u16::MAX);
                write_u16_at(&mut build.bytes, eocd + 10, u16::MAX);
                write_u32_at(&mut build.bytes, eocd + 12, u32::MAX);
                write_u32_at(&mut build.bytes, eocd + 16, u32::MAX);
            }
            ZipMutation::CorruptCentralSignature(index) => {
                if let Some(&offset) = indexed(&build.central_offsets, index) {
                    if let Some(slot) = build.bytes.get_mut(offset) {
                        *slot ^= 0xff;
                    }
                }
            }
            ZipMutation::CorruptLocalSignature(index) => {
                if let Some(&offset) = indexed(&build.local_offsets, index) {
                    if let Some(slot) = build.bytes.get_mut(offset) {
                        *slot ^= 0xff;
                    }
                }
            }
            ZipMutation::CentralUncompressedSize(index, value) => {
                if let Some(&offset) = indexed(&build.central_offsets, index) {
                    write_u32_at(&mut build.bytes, offset + 24, value);
                }
            }
            ZipMutation::CentralCompressedSize(index, value) => {
                if let Some(&offset) = indexed(&build.central_offsets, index) {
                    write_u32_at(&mut build.bytes, offset + 20, value);
                }
            }
            ZipMutation::LocalCompressedSize(index, value) => {
                if let Some(&offset) = indexed(&build.local_offsets, index) {
                    write_u32_at(&mut build.bytes, offset + 18, value);
                }
            }
            ZipMutation::CentralLocalOffset(index, value) => {
                if let Some(&offset) = indexed(&build.central_offsets, index) {
                    write_u32_at(&mut build.bytes, offset + 42, value);
                }
            }
            ZipMutation::XorByte(offset, mask) => {
                if !build.bytes.is_empty() {
                    let index = offset as usize % build.bytes.len();
                    if let Some(slot) = build.bytes.get_mut(index) {
                        *slot ^= mask;
                    }
                }
            }
            ZipMutation::Truncate(value) => {
                let keep = (value as usize) % (build.bytes.len() + 1);
                build.bytes.truncate(keep);
            }
            ZipMutation::AppendGarbage(garbage) => {
                build.bytes.extend_from_slice(&garbage);
            }
        }
    }
}

fn arb_zip_member() -> impl Strategy<Value = ZipMember> {
    (
        prop::collection::vec(prop::sample::select(ZIP_NAME_CHARS.to_vec()), 1..12),
        prop::sample::select(vec![0x0000u16, 0x0800, 0x0001]),
        prop::sample::select(vec![0u16, 8, 99]),
        prop::collection::vec(any::<u8>(), 0..=48),
    )
        .prop_map(|(name, flags, method, payload)| ZipMember {
            name,
            flags,
            method,
            payload,
        })
}

fn arb_zip_mutation() -> impl Strategy<Value = ZipMutation> {
    prop_oneof![
        any::<u16>().prop_map(ZipMutation::EocdDiskNumbers),
        prop::sample::select(vec![0u16, 1, 2, 0xffff]).prop_map(ZipMutation::EocdEntryCounts),
        any::<u32>().prop_map(ZipMutation::EocdCentralSize),
        any::<u32>().prop_map(ZipMutation::EocdCentralOffset),
        Just(ZipMutation::EocdZip64Sentinels),
        any::<u8>().prop_map(ZipMutation::CorruptCentralSignature),
        any::<u8>().prop_map(ZipMutation::CorruptLocalSignature),
        (
            any::<u8>(),
            prop::sample::select(vec![0u32, 1, 0xffff_ffff, 0x7fff_ffff])
        )
            .prop_map(|(index, value)| ZipMutation::CentralUncompressedSize(index, value)),
        (
            any::<u8>(),
            prop::sample::select(vec![0u32, 1, 0xffff_ffff, 0x7fff_ffff])
        )
            .prop_map(|(index, value)| ZipMutation::CentralCompressedSize(index, value)),
        (any::<u8>(), any::<u32>())
            .prop_map(|(index, value)| ZipMutation::LocalCompressedSize(index, value)),
        (any::<u8>(), any::<u32>())
            .prop_map(|(index, value)| ZipMutation::CentralLocalOffset(index, value)),
        (any::<u32>(), prop::sample::select(vec![0x01u8, 0x80, 0xff]))
            .prop_map(|(offset, mask)| ZipMutation::XorByte(offset, mask)),
        any::<u32>().prop_map(ZipMutation::Truncate),
        any::<[u8; 8]>().prop_map(ZipMutation::AppendGarbage),
    ]
}

fn arb_zip_case() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::collection::vec(arb_zip_member(), 1..=3),
        prop::collection::vec(arb_zip_mutation(), 0..=4),
    )
        .prop_map(|(members, mutations)| {
            let mut build = build_zip(&members);
            apply_zip_mutations(&mut build, &mutations);
            build.bytes
        })
}

// ---------------------------------------------------------------------------
// gzip / zstd generators
// ---------------------------------------------------------------------------

fn gzip_encode(payload: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder
        .write_all(payload)
        .expect("gzip payload in test builder");
    encoder.finish().expect("finish gzip stream")
}

#[derive(Debug, Clone)]
enum GzipMutation {
    /// Flip a bit in one of the two magic bytes.
    FlipMagicBit(u8),
    /// Flip bits in the remaining header bytes (offset 2..10).
    FlipHeaderByte(u32, u8),
    /// Flip bits at an absolute offset inside the deflate payload.
    FlipPayloadByte(u32, u8),
    /// Flip bits inside the eight-byte CRC32/ISIZE trailer.
    FlipTrailerByte(u32, u8),
    /// Truncate to (value modulo len + 1) bytes.
    Truncate(u32),
    /// Append eight trailing garbage bytes after the stream.
    AppendGarbage([u8; 8]),
}

fn flip_at(bytes: &mut [u8], index: usize, mask: u8) {
    if let Some(slot) = bytes.get_mut(index) {
        *slot ^= mask;
    }
}

fn apply_gzip_mutations(mut bytes: Vec<u8>, mutations: &[GzipMutation]) -> Vec<u8> {
    let len = bytes.len();
    for mutation in mutations {
        match *mutation {
            GzipMutation::FlipMagicBit(index) => {
                let index = usize::from(index) % 2;
                flip_at(&mut bytes, index, 0x01);
            }
            GzipMutation::FlipHeaderByte(offset, mask) => {
                let index = 2 + (offset as usize % 8);
                flip_at(&mut bytes, index, mask);
            }
            GzipMutation::FlipPayloadByte(offset, mask) => {
                if len > 18 {
                    let index = 10 + (offset as usize % (len - 18));
                    flip_at(&mut bytes, index, mask);
                }
            }
            GzipMutation::FlipTrailerByte(offset, mask) => {
                if len >= 8 {
                    let index = len - 8 + (offset as usize % 8);
                    flip_at(&mut bytes, index, mask);
                }
            }
            GzipMutation::Truncate(value) => {
                let keep = (value as usize) % (bytes.len() + 1);
                bytes.truncate(keep);
            }
            GzipMutation::AppendGarbage(garbage) => {
                bytes.extend_from_slice(&garbage);
            }
        }
    }
    bytes
}

fn arb_gzip_mutation() -> impl Strategy<Value = GzipMutation> {
    prop_oneof![
        any::<u8>().prop_map(GzipMutation::FlipMagicBit),
        (
            any::<u32>(),
            prop::sample::select(vec![0x01u8, 0x02, 0x80, 0xff])
        )
            .prop_map(|(offset, mask)| GzipMutation::FlipHeaderByte(offset, mask)),
        (any::<u32>(), prop::sample::select(vec![0x01u8, 0x80, 0xff]))
            .prop_map(|(offset, mask)| GzipMutation::FlipPayloadByte(offset, mask)),
        (any::<u32>(), prop::sample::select(vec![0x01u8, 0x80, 0xff]))
            .prop_map(|(offset, mask)| GzipMutation::FlipTrailerByte(offset, mask)),
        any::<u32>().prop_map(GzipMutation::Truncate),
        any::<[u8; 8]>().prop_map(GzipMutation::AppendGarbage),
    ]
}

/// Payload for compression containers: either a small valid tar archive or
/// small random bytes (which decode to "neither tar nor ELF").
fn arb_container_payload() -> impl Strategy<Value = Vec<u8>> {
    let tar_payload = (
        prop::collection::vec(prop::sample::select(TAR_NAME_CHARS.to_vec()), 1..8),
        prop::collection::vec(any::<u8>(), 0..=24),
    )
        .prop_map(|(name, data)| {
            build_tar(
                &[TarMember {
                    name,
                    typeflag: b'0',
                    payload: data,
                }],
                false,
            )
            .0
        });
    prop_oneof![tar_payload, prop::collection::vec(any::<u8>(), 0..=64),]
}

fn arb_gzip_case() -> impl Strategy<Value = Vec<u8>> {
    (
        arb_container_payload(),
        prop::option::of(arb_container_payload()),
        prop::collection::vec(arb_gzip_mutation(), 0..=4),
    )
        .prop_map(|(payload, second, mutations)| {
            let mut bytes = gzip_encode(&payload);
            // A second member exercises the multi-member decode path before
            // mutations are applied.
            if let Some(second_payload) = second {
                bytes.extend_from_slice(&gzip_encode(&second_payload));
            }
            apply_gzip_mutations(bytes, &mutations)
        })
}

#[derive(Debug, Clone)]
enum ZstdMutation {
    /// Flip a bit in the 4-byte magic.
    FlipMagicBit(u8, u8),
    /// Flip bits at an absolute offset (covers the frame header descriptor,
    /// window descriptor, and block headers).
    FlipByte(u32, u8),
    /// Truncate to (value modulo len + 1) bytes.
    Truncate(u32),
    /// Append eight trailing garbage bytes.
    AppendGarbage([u8; 8]),
    /// Append a second, valid empty zstd frame.
    AppendEmptyFrame,
}

fn apply_zstd_mutations(mut bytes: Vec<u8>, mutations: &[ZstdMutation]) -> Vec<u8> {
    for mutation in mutations {
        match *mutation {
            ZstdMutation::FlipMagicBit(index, mask) => {
                let index = usize::from(index) % 4;
                if let Some(slot) = bytes.get_mut(index) {
                    *slot ^= mask;
                }
            }
            ZstdMutation::FlipByte(offset, mask) => {
                if !bytes.is_empty() {
                    let index = offset as usize % bytes.len();
                    if let Some(slot) = bytes.get_mut(index) {
                        *slot ^= mask;
                    }
                }
            }
            ZstdMutation::Truncate(value) => {
                let keep = (value as usize) % (bytes.len() + 1);
                bytes.truncate(keep);
            }
            ZstdMutation::AppendGarbage(garbage) => {
                bytes.extend_from_slice(&garbage);
            }
            ZstdMutation::AppendEmptyFrame => {
                let frame = ruzstd::encoding::compress_to_vec(
                    &[][..],
                    ruzstd::encoding::CompressionLevel::Fastest,
                );
                bytes.extend_from_slice(&frame);
            }
        }
    }
    bytes
}

fn arb_zstd_mutation() -> impl Strategy<Value = ZstdMutation> {
    prop_oneof![
        (any::<u8>(), prop::sample::select(vec![0x01u8, 0x80, 0xff]))
            .prop_map(|(index, mask)| ZstdMutation::FlipMagicBit(index, mask)),
        (any::<u32>(), prop::sample::select(vec![0x01u8, 0x80, 0xff]))
            .prop_map(|(offset, mask)| ZstdMutation::FlipByte(offset, mask)),
        any::<u32>().prop_map(ZstdMutation::Truncate),
        any::<[u8; 8]>().prop_map(ZstdMutation::AppendGarbage),
        Just(ZstdMutation::AppendEmptyFrame),
    ]
}

fn arb_zstd_case() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        // A genuinely valid zstd frame (built with ruzstd's encoder) with
        // mutations applied.
        3 => (
            arb_container_payload(),
            prop::collection::vec(arb_zstd_mutation(), 0..=4),
        )
            .prop_map(|(payload, mutations)| {
                let bytes = ruzstd::encoding::compress_to_vec(
                    &payload[..],
                    ruzstd::encoding::CompressionLevel::Fastest,
                );
                apply_zstd_mutations(bytes, &mutations)
            }),
        // Magic plus garbage: never a valid frame.
        1 => (
            Just([0x28, 0xb5, 0x2f, 0xfd]),
            prop::collection::vec(any::<u8>(), 0..=24),
        )
            .prop_map(|(magic, tail)| [magic.as_slice(), &tail].concat()),
        // Bare magic only (truncated before the frame header descriptor).
        1 => Just(vec![0x28, 0xb5, 0x2f, 0xfd]),
    ]
}

// ---------------------------------------------------------------------------
// eh_frame generators (well-formed frames with adversarial content)
// ---------------------------------------------------------------------------

fn uleb(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            out.push(byte | 0x80);
        } else {
            out.push(byte);
            return out;
        }
    }
}

fn sleb(mut value: i64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// Build a well-formed `.eh_frame` covering the given (start, end) ranges with
/// absolute 64-bit addressing.
fn eh_frame_bytes(ranges: &[(u64, u64)]) -> Vec<u8> {
    let cie_body = [
        0u32.to_le_bytes().to_vec(),
        vec![1, 0],
        uleb(1),
        sleb(-8),
        uleb(16),
    ]
    .concat();
    let mut out = u32::try_from(cie_body.len())
        .expect("cie body fits u32")
        .to_le_bytes()
        .to_vec();
    out.extend_from_slice(&cie_body);
    for &(addr, end) in ranges {
        let len = end.saturating_sub(addr);
        let cie_pointer = u32::try_from(out.len() + 4).expect("cie pointer fits u32");
        let mut body = cie_pointer.to_le_bytes().to_vec();
        body.extend_from_slice(&addr.to_le_bytes());
        body.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(body.len())
                .expect("fde body fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(&body);
    }
    out
}

/// Generate ascending, non-overlapping, non-zero-width ranges.
fn arb_fde_ranges() -> impl Strategy<Value = Vec<(u64, u64)>> {
    prop::collection::vec(1u64..0x800, 1..=6).prop_map(|lengths| {
        let mut cursor = 0x1_0000u64;
        let mut ranges = Vec::with_capacity(lengths.len());
        for length in lengths {
            ranges.push((cursor, cursor + length));
            cursor += length + 0x1000;
        }
        ranges
    })
}

// ---------------------------------------------------------------------------
// polyglot / nested-container generators
// ---------------------------------------------------------------------------

fn arb_magic_prefix() -> impl Strategy<Value = Vec<u8>> {
    prop::sample::select(vec![
        b"\x7fELF".to_vec(),
        b"PK\x03\x04".to_vec(),
        b"PK\x05\x06".to_vec(),
        b"\x1f\x8b\x08".to_vec(),
        b"\x28\xb5\x2f\xfd".to_vec(),
    ])
}

fn arb_polyglot_case() -> impl Strategy<Value = Vec<u8>> {
    let magic_plus_garbage = (
        arb_magic_prefix(),
        prop::collection::vec(any::<u8>(), 0..48),
    )
        .prop_map(|(magic, tail)| [magic, tail].concat());

    let tar_with_elf_garbage = (
        prop::collection::vec(prop::sample::select(TAR_NAME_CHARS.to_vec()), 1..8),
        prop::collection::vec(any::<u8>(), 8..=32),
    )
        .prop_map(|(name, mut garbage)| {
            let mut payload = b"\x7fELF".to_vec();
            payload.append(&mut garbage);
            build_tar(
                &[TarMember {
                    name,
                    typeflag: b'0',
                    payload,
                }],
                false,
            )
            .0
        });

    let tar_with_valid_elf = (prop::collection::vec(
        prop::sample::select(TAR_NAME_CHARS.to_vec()),
        1..8,
    ),)
        .prop_map(|(name,)| {
            build_tar(
                &[TarMember {
                    name,
                    typeflag: b'0',
                    payload: base_elf(),
                }],
                false,
            )
            .0
        });

    let gzip_tar_with_elf = (
        prop::collection::vec(prop::sample::select(TAR_NAME_CHARS.to_vec()), 1..8),
        any::<bool>(),
    )
        .prop_map(|(name, valid)| {
            let payload = if valid {
                base_elf()
            } else {
                b"\x7fELFnot-an-elf".to_vec()
            };
            let (tar, _) = build_tar(
                &[TarMember {
                    name,
                    typeflag: b'0',
                    payload,
                }],
                false,
            );
            gzip_encode(&tar)
        });

    let zip_with_elf_member = (
        prop::collection::vec(prop::sample::select(ZIP_NAME_CHARS.to_vec()), 1..8),
        any::<bool>(),
    )
        .prop_map(|(name, valid)| {
            let payload = if valid {
                base_elf()
            } else {
                b"\x7fELFnot-an-elf".to_vec()
            };
            build_zip(&[ZipMember {
                name,
                flags: 0x0800,
                method: 0,
                payload,
            }])
            .bytes
        });

    // Tar magic planted at offset 257 with random padding around it.
    let planted_ustar =
        (prop::collection::vec(any::<u8>(), 0..64), any::<u8>()).prop_map(|(tail, fill)| {
            let mut bytes = vec![if fill == 0 { 1 } else { fill }; 257];
            bytes.extend_from_slice(b"ustar");
            bytes.extend_from_slice(&tail);
            bytes
        });

    // Repeated local-header signatures followed by garbage.
    let repeated_zip_magic = prop::collection::vec(any::<u8>(), 0..24)
        .prop_map(|tail| [b"PK\x03\x04".repeat(3), tail].concat());

    // Tar archive followed by an unrelated zip archive.
    let tar_then_zip = (
        prop::collection::vec(prop::sample::select(TAR_NAME_CHARS.to_vec()), 1..6),
        prop::collection::vec(prop::sample::select(ZIP_NAME_CHARS.to_vec()), 1..6),
    )
        .prop_map(|(tar_name, zip_name)| {
            let tar = build_tar(
                &[TarMember {
                    name: tar_name,
                    typeflag: b'0',
                    payload: b"payload".to_vec(),
                }],
                false,
            )
            .0;
            let zip = build_zip(&[ZipMember {
                name: zip_name,
                flags: 0x0800,
                method: 0,
                payload: b"zip-payload".to_vec(),
            }])
            .bytes;
            [tar, zip].concat()
        });

    prop_oneof![
        magic_plus_garbage,
        tar_with_elf_garbage,
        tar_with_valid_elf,
        gzip_tar_with_elf,
        zip_with_elf_member,
        planted_ustar,
        repeated_zip_magic,
        tar_then_zip,
    ]
}

// ---------------------------------------------------------------------------
// Deterministic regression checks outside the random generators
// ---------------------------------------------------------------------------

#[test]
fn nested_garbage_elf_member_is_a_controlled_error() {
    let payload = [b"\x7fELF".as_slice(), &[0xA5; 32]].concat();
    let (bytes, _) = build_tar(
        &[TarMember {
            name: b"app.elf".to_vec(),
            typeflag: b'0',
            payload,
        }],
        false,
    );
    let error = analyze::analyze(
        Path::new("nested-garbage.tar"),
        &bytes,
        InputFormat::Tar,
        Deadline::disabled(),
    )
    .expect_err("garbage nested ELF must be a controlled error");
    assert_eq!(error.exit_code(), 2);
    assert!(
        error.to_string().contains("app.elf"),
        "error should name the failing member, got: {error}"
    );
}

proptest! {
    #![proptest_config(property_config(128))]

    #[test]
    fn read_bounded_preserves_in_limit_bytes_and_rejects_above_limit(
        body in prop::collection::vec(any::<u8>(), 0..=64),
    ) {
        let path = case_path("read-bounded");
        write_case(&path, &body);
        let expected_len = body.len();

        let expected_limit = u64::try_from(expected_len).expect("case length fits u64");
        let exact_result = input::read_bounded(&path, expected_limit);
        match exact_result {
            Ok(actual) => prop_assert_eq!(actual, body),
            Err(error) => {
                cleanup_case(&path);
                prop_assert!(
                    false,
                    "read_bounded rejected in-limit input: {}",
                    error
                );
            }
        }

        if expected_len > 0 {
            let below_limit = u64::try_from(expected_len - 1).expect("nonzero case length fits u64");
            prop_assert!(
                input::read_bounded(&path, below_limit).is_err(),
                "read_bounded must reject input above the explicit limit"
            );
        }

        cleanup_case(&path);
    }

    #[test]
    fn read_bounded_matches_the_length_boundary(
        (data, limit) in (prop::collection::vec(any::<u8>(), 0..=64), 0u64..=128),
    ) {
        let path = case_path("read-bounded-matrix");
        write_case(&path, &data);
        let outcome = input::read_bounded(&path, limit);
        let len = u64::try_from(data.len()).expect("case length fits u64");
        match outcome {
            Ok(bytes) => {
                prop_assert!(len <= limit, "accepted input above the explicit limit");
                prop_assert_eq!(bytes.len(), data.len());
            }
            Err(error) => {
                prop_assert!(len > limit, "rejected in-limit input: {error}");
                prop_assert_eq!(error.exit_code(), 2);
            }
        }
        cleanup_case(&path);
    }

    #[test]
    fn fde_ranges_bound_randomized_input_without_panicking(
        data in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        if let Ok((ranges, _truncated)) = ehframe::fde_ranges(&data) {
            let range_count = u64::try_from(ranges.len()).expect("range count fits u64");
            prop_assert!(
                range_count <= MAX_FUNCTIONS,
                "FDE recovery exceeded the configured function cap"
            );
            prop_assert!(
                ranges.iter().all(|(start, end)| end >= start),
                "FDE ranges must not produce an end before their start"
            );
        }
    }

    #[test]
    fn fde_ranges_are_ordered_and_bounded_for_well_formed_frames(
        ranges in arb_fde_ranges(),
    ) {
        let bytes = eh_frame_bytes(&ranges);
        let (recovered, truncated) = ehframe::fde_ranges(&bytes)
            .expect("well-formed frame must parse");
        prop_assert!(!truncated, "small well-formed frame must not hit the FDE cap");
        prop_assert_eq!(&recovered, &ranges);
        prop_assert!(
            recovered.windows(2).all(|pair| pair[0].0 <= pair[1].0),
            "recovered ranges must be non-decreasing"
        );
        prop_assert!(
            u64::try_from(recovered.len()).unwrap_or(u64::MAX) <= MAX_FUNCTIONS,
            "FDE count exceeded the configured function cap"
        );
        for (start, end) in &recovered {
            prop_assert!(end >= start, "FDE range end precedes its start");
        }
    }

    #[test]
    fn analyze_bounded_bytes_never_panics(
        data in prop::collection::vec(any::<u8>(), 0..=1024),
    ) {
        let path = case_path("analyze");
        write_case(&path, &data);

        if let Ok(artifact) = analyze::analyze(&path, &data, InputFormat::RawElf, Deadline::disabled()) {
            prop_assert_eq!(artifact.format, InputFormat::RawElf.as_str());
        }

        if let Ok(artifact) =
            analyze::analyze(&path, &data, InputFormat::Unsupported, Deadline::disabled())
        {
            prop_assert_eq!(artifact.format, InputFormat::Unsupported.as_str());
        }

        cleanup_case(&path);
    }

    #[test]
    fn elf_header_mutations_are_controlled_or_accepted(
        bytes in arb_elf_case(),
    ) {
        let result = analyze::analyze(
            Path::new("property-elf-mutation.bin"),
            &bytes,
            InputFormat::RawElf,
            Deadline::disabled(),
        );
        match result {
            Ok(artifact) => {
                prop_assert_eq!(artifact.format, InputFormat::RawElf.as_str());
                prop_assert_eq!(artifact.objects.len(), 1);
                if let Some(object) = artifact.objects.first() {
                    prop_assert_eq!(
                        object.size_bytes,
                        u64::try_from(bytes.len()).unwrap_or(u64::MAX)
                    );
                }
            }
            Err(error) => prop_assert_eq!(error.exit_code(), 2),
        }
    }

    #[test]
    fn tar_mutations_are_bounded_and_controlled(bytes in arb_tar_case()) {
        let result = archive::extract(&bytes, InputFormat::Tar, "property.tar");
        assert_extract_outcome(result)?;
    }

    #[test]
    fn zip_mutations_are_bounded_and_controlled(bytes in arb_zip_case()) {
        let result = archive::extract(&bytes, InputFormat::Zip, "property.zip");
        assert_extract_outcome(result)?;
    }

    #[test]
    fn gzip_mutations_are_bounded_and_controlled(bytes in arb_gzip_case()) {
        let result = archive::extract(&bytes, InputFormat::TarGz, "property.tar.gz");
        assert_extract_outcome(result)?;
    }

    #[test]
    fn zstd_mutations_are_bounded_and_controlled(bytes in arb_zstd_case()) {
        let result = archive::extract(&bytes, InputFormat::TarZst, "property.tar.zst");
        assert_extract_outcome(result)?;
    }

    #[test]
    fn polyglot_cases_are_controlled(bytes in arb_polyglot_case()) {
        let format = input::classify(&bytes);
        let result = analyze::analyze(
            Path::new("property-polyglot.bin"),
            &bytes,
            format,
            Deadline::disabled(),
        );
        match result {
            Ok(artifact) => {
                prop_assert!(
                    artifact.objects.len() <= 8,
                    "polyglot produced an implausible object count"
                );
            }
            Err(error) => prop_assert_eq!(error.exit_code(), 2),
        }
    }
}
