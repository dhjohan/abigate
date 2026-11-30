use std::collections::BTreeSet;

use iced_x86::{Decoder, DecoderOptions, Instruction};
use object::elf;
use object::read::elf::{ElfFile64, ProgramHeader};
use object::read::{ImportFlags, NameOrOrdinal, Object, ObjectSection, ObjectSymbol};
use object::{Architecture, Endianness, SectionFlags};

use crate::cpu;
use crate::error::{AppError, Result};
use crate::input::{MAX_DECODE_BYTES, MAX_EVIDENCE_SAMPLES, MAX_INSTRUCTIONS};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionKind {
    Supported,
    Private,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedVersion {
    pub raw: String,
    pub kind: VersionKind,
    pub namespace: Option<String>,
    pub version: Option<String>,
}

/// Normalize ELF version-need strings. Known glibc namespaces are split into
/// namespace/version for dataset lookup; GLIBC_PRIVATE is dedicated; all other
/// namespaces are preserved raw and treated as unsupported in Phase 2.
pub fn normalize_version(raw: &str) -> NormalizedVersion {
    let raw = raw.to_string();
    if raw == "GLIBC_PRIVATE" {
        return NormalizedVersion {
            raw,
            kind: VersionKind::Private,
            namespace: Some("GLIBC_PRIVATE".to_string()),
            version: None,
        };
    }
    for prefix in ["GLIBC_", "GLIBCXX_", "CXXABI_"] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            let namespace = prefix.trim_end_matches('_').to_string();
            let version = rest.to_string();
            return NormalizedVersion {
                raw,
                kind: VersionKind::Supported,
                namespace: Some(namespace),
                version: Some(version),
            };
        }
    }
    let (namespace, version) = match raw.rsplit_once('_') {
        Some((namespace, version)) if !version.is_empty() => {
            (Some(namespace.to_string()), Some(version.to_string()))
        }
        _ => (Some(raw.clone()), None),
    };
    NormalizedVersion {
        raw,
        kind: VersionKind::Unsupported,
        namespace,
        version,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportRequirement {
    pub symbol: String,
    pub soname: String,
    pub version: NormalizedVersion,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElfFacts {
    pub architecture: String,
    pub architecture_supported: bool,
    pub kind: String,
    pub interpreter: Option<String>,
    pub needed: Vec<String>,
    pub rpaths: Vec<String>,
    pub runpaths: Vec<String>,
    pub imports: Vec<ImportRequirement>,
    pub unversioned_imports: Vec<String>,
    pub ifunc_symbols: Vec<String>,
    pub gnu_property_isa_needed_bits: Option<u32>,
    pub declared_isa_level: Option<String>,
    pub instruction_scan: Option<InstructionScan>,
    pub notes: Vec<String>,
}

/// One decoded instruction kept as evidence (capped at MAX_EVIDENCE_SAMPLES,
/// in decode order, so output is deterministic).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstructionSample {
    pub virtual_address: u64,
    pub file_offset: u64,
    pub section: String,
    pub code: String,
    pub features: Vec<String>,
}

/// Result of the Phase 3 linear sweep over SHF_EXECINSTR sections.
///
/// The sweep decodes raw bytes, so it may include non-code data (jump tables,
/// constant pools); evaluators must word findings accordingly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstructionScan {
    pub observed_features: BTreeSet<String>,
    /// CPUID features outside the curated mapping, preserved raw so the
    /// evaluator can report ANALYSIS_LIMIT instead of dropping them.
    pub unmapped_features: Vec<String>,
    pub observed_level: Option<String>,
    pub executable_bytes: u64,
    pub decoded_bytes: u64,
    pub instruction_count: u64,
    pub unknown_instructions: u32,
    pub truncated: bool,
    pub samples: Vec<InstructionSample>,
}

fn input_error(context: &str, error: impl std::fmt::Display) -> AppError {
    AppError::Input(format!("malformed ELF ({context}): {error}"))
}

fn bytes_to_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn declared_level_from_bits(bits: u32) -> Option<&'static str> {
    if bits & elf::GNU_PROPERTY_X86_ISA_1_V4 != 0 {
        Some("x86-64-v4")
    } else if bits & elf::GNU_PROPERTY_X86_ISA_1_V3 != 0 {
        Some("x86-64-v3")
    } else if bits & elf::GNU_PROPERTY_X86_ISA_1_V2 != 0 {
        Some("x86-64-v2")
    } else if bits & elf::GNU_PROPERTY_X86_ISA_1_BASELINE != 0 {
        Some("x86-64-v1")
    } else {
        None
    }
}

pub fn inspect(bytes: &[u8]) -> Result<ElfFacts> {
    let file =
        ElfFile64::<Endianness>::parse(bytes).map_err(|error| input_error("header", error))?;
    let endian = file.endian();
    let data = file.data();

    let architecture = match file.architecture() {
        Architecture::X86_64 => "x86_64".to_string(),
        Architecture::Aarch64 => "aarch64".to_string(),
        other => format!("{other:?}").to_lowercase(),
    };
    let mut facts = ElfFacts {
        architecture_supported: architecture == "x86_64",
        architecture,
        kind: format!("{:?}", file.kind()).to_lowercase(),
        ..ElfFacts::default()
    };

    for segment in file.elf_program_headers() {
        let p_type = segment.p_type(endian);
        if p_type == elf::PT_INTERP {
            if let Some(interpreter) = segment
                .interpreter(endian, data)
                .map_err(|error| input_error("PT_INTERP", error))?
            {
                facts.interpreter = Some(bytes_to_string(interpreter));
            }
        } else if p_type == elf::PT_NOTE {
            if let Some(mut notes) = segment
                .notes(endian, data)
                .map_err(|error| input_error("PT_NOTE", error))?
            {
                while let Some(note) = notes.next().map_err(|error| input_error("note", error))? {
                    if let Some(mut properties) = note.gnu_properties(endian) {
                        while let Some(property) = properties
                            .next()
                            .map_err(|error| input_error("property", error))?
                        {
                            if property.pr_type() == elf::GNU_PROPERTY_X86_ISA_1_NEEDED {
                                let bits = property
                                    .data_u32(endian)
                                    .map_err(|error| input_error("property data", error))?;
                                facts.gnu_property_isa_needed_bits = Some(bits);
                                facts.declared_isa_level =
                                    declared_level_from_bits(bits).map(str::to_string);
                            }
                        }
                    }
                }
            }
        }
    }

    let dynamic = file
        .elf_dynamic_table()
        .map_err(|error| input_error("dynamic table", error))?;
    for entry in dynamic.iter() {
        let value = || dynamic.string(entry).map(bytes_to_string);
        match entry.tag {
            elf::DT_NEEDED => facts
                .needed
                .push(value().map_err(|e| input_error("DT_NEEDED", e))?),
            elf::DT_RPATH => facts
                .rpaths
                .push(value().map_err(|e| input_error("DT_RPATH", e))?),
            elf::DT_RUNPATH => facts
                .runpaths
                .push(value().map_err(|e| input_error("DT_RUNPATH", e))?),
            _ => {}
        }
    }

    for import in file
        .imports()
        .map_err(|error| input_error("imports", error))?
    {
        let import = import.map_err(|error| input_error("import", error))?;
        let symbol = match import.name() {
            NameOrOrdinal::Name(name) => bytes_to_string(name),
            NameOrOrdinal::Ordinal(_) => continue,
        };
        if symbol.is_empty() {
            continue;
        }
        let soname = bytes_to_string(import.library());
        let version = match import.flags() {
            ImportFlags::Elf {
                version: Some(version),
                ..
            } => Some(normalize_version(&bytes_to_string(version))),
            _ => None,
        };
        match version {
            Some(version) => facts.imports.push(ImportRequirement {
                symbol,
                soname,
                version,
            }),
            None => facts.unversioned_imports.push(symbol),
        }
    }

    for symbol in file.dynamic_symbols() {
        if symbol.elf_symbol().st_type() == elf::STT_GNU_IFUNC {
            let name = symbol
                .name()
                .map_err(|error| input_error("IFUNC symbol name", error))?;
            facts.ifunc_symbols.push(name.to_string());
        }
    }

    if !facts.rpaths.is_empty() || !facts.runpaths.is_empty() {
        facts.notes.push(
            "RPATH/RUNPATH recorded; bundled dependency resolution is not implemented in Phase 2"
                .to_string(),
        );
    }
    if facts.gnu_property_isa_needed_bits.is_some() {
        facts.notes.push(format!(
            "GNU_PROPERTY_X86_ISA_1_NEEDED bits {:#x}",
            facts.gnu_property_isa_needed_bits.unwrap()
        ));
    }
    if facts.architecture_supported {
        facts.instruction_scan = Some(scan_executable_regions(
            &file,
            MAX_DECODE_BYTES,
            MAX_INSTRUCTIONS,
            MAX_EVIDENCE_SAMPLES,
        )?);
    }
    Ok(facts)
}

/// Linear-sweep decode of one executable slice. Undecodable bytes are counted
/// and skipped one byte at a time (resync); decode caps set `truncated`.
fn scan_slice(
    data: &[u8],
    base_ip: u64,
    base_file_offset: u64,
    section_name: &str,
    scan: &mut InstructionScan,
    max_bytes: u64,
    max_instructions: u64,
    max_samples: usize,
) {
    scan.executable_bytes += data.len() as u64;
    let mut pos = 0usize;
    while pos < data.len() {
        if scan.decoded_bytes >= max_bytes || scan.instruction_count >= max_instructions {
            scan.truncated = true;
            return;
        }
        let mut decoder =
            Decoder::with_ip(64, &data[pos..], base_ip + pos as u64, DecoderOptions::NONE);
        let mut instruction = Instruction::default();
        decoder.decode_out(&mut instruction);
        let len = instruction.len();
        if instruction.is_invalid() || len == 0 {
            scan.unknown_instructions += 1;
            scan.decoded_bytes += 1;
            pos += 1;
            continue;
        }
        let mut mapped = BTreeSet::new();
        let mut unmapped = Vec::new();
        cpu::map_cpuid_features(instruction.cpuid_features(), &mut mapped, &mut unmapped);
        for feature in &mapped {
            scan.observed_features.insert(feature.clone());
        }
        for feature in &unmapped {
            if !scan.unmapped_features.contains(feature) {
                scan.unmapped_features.push(feature.clone());
            }
        }
        if scan.samples.len() < max_samples && !mapped.is_empty() {
            scan.samples.push(InstructionSample {
                virtual_address: instruction.ip(),
                file_offset: base_file_offset + pos as u64,
                section: section_name.to_string(),
                code: format!("{:?}", instruction.code()),
                features: mapped.iter().cloned().collect(),
            });
        }
        scan.instruction_count += 1;
        scan.decoded_bytes += len as u64;
        pos += len;
    }
}

fn scan_executable_regions(
    file: &ElfFile64<Endianness>,
    max_bytes: u64,
    max_instructions: u64,
    max_samples: usize,
) -> Result<InstructionScan> {
    let mut scan = InstructionScan::default();
    for section in file.sections() {
        let executable = match section.flags() {
            SectionFlags::Elf { sh_flags, .. } => sh_flags.contains(elf::SHF_EXECINSTR),
            _ => false,
        };
        if !executable {
            continue;
        }
        let name = section
            .name()
            .map_err(|error| input_error("section name", error))?;
        let data = section
            .data()
            .map_err(|error| input_error("section data", error))?;
        if data.is_empty() {
            continue;
        }
        let base_file_offset = section.file_range().map(|range| range.0).unwrap_or(0);
        scan_slice(
            data,
            section.address(),
            base_file_offset,
            name,
            &mut scan,
            max_bytes,
            max_instructions,
            max_samples,
        );
        if scan.truncated {
            break;
        }
    }
    scan.unmapped_features.sort();
    scan.unmapped_features.dedup();
    scan.observed_level = cpu::observed_level_for(&scan.observed_features).map(str::to_string);
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_known_and_private_versions() {
        let glibc = normalize_version("GLIBC_2.38");
        assert_eq!(glibc.kind, VersionKind::Supported);
        assert_eq!(glibc.namespace.as_deref(), Some("GLIBC"));
        assert_eq!(glibc.version.as_deref(), Some("2.38"));

        let glibcxx = normalize_version("GLIBCXX_3.4.32");
        assert_eq!(glibcxx.namespace.as_deref(), Some("GLIBCXX"));
        assert_eq!(glibcxx.version.as_deref(), Some("3.4.32"));

        let private = normalize_version("GLIBC_PRIVATE");
        assert_eq!(private.kind, VersionKind::Private);
        assert_eq!(private.namespace.as_deref(), Some("GLIBC_PRIVATE"));
        assert_eq!(private.version, None);

        let gcc = normalize_version("GCC_3.0");
        assert_eq!(gcc.kind, VersionKind::Unsupported);
        assert_eq!(gcc.raw, "GCC_3.0");
    }

    #[test]
    fn declared_level_uses_highest_bit() {
        assert_eq!(
            declared_level_from_bits(
                elf::GNU_PROPERTY_X86_ISA_1_BASELINE
                    | elf::GNU_PROPERTY_X86_ISA_1_V2
                    | elf::GNU_PROPERTY_X86_ISA_1_V3
            ),
            Some("x86-64-v3")
        );
        assert_eq!(
            declared_level_from_bits(elf::GNU_PROPERTY_X86_ISA_1_V4),
            Some("x86-64-v4")
        );
    }

    fn scan_bytes(data: &[u8]) -> InstructionScan {
        let mut scan = InstructionScan::default();
        scan_slice(data, 0x1000, 0, ".text", &mut scan, u64::MAX, u64::MAX, 8);
        scan.observed_level = cpu::observed_level_for(&scan.observed_features).map(str::to_string);
        scan
    }

    #[test]
    fn scan_detects_avx2_instruction() {
        // vpbroadcastd ymm0, xmm0
        let scan = scan_bytes(&[0xC4, 0xE2, 0x7D, 0x58, 0xC0]);
        assert!(scan.observed_features.contains("avx2"));
        assert_eq!(scan.observed_level.as_deref(), Some("x86-64-v3"));
        assert_eq!(scan.unknown_instructions, 0);
        assert_eq!(scan.samples.len(), 1);
        assert!(scan.samples[0].code.to_lowercase().contains("vpbroadcastd"));
    }

    #[test]
    fn scan_detects_avx512_instruction() {
        // vmovdqu64 zmm0, zmm1
        let scan = scan_bytes(&[0x62, 0xF1, 0xFD, 0x48, 0x6F, 0xC1]);
        assert!(scan.observed_features.contains("avx512f"));
        assert_eq!(scan.observed_level.as_deref(), Some("x86-64-v4"));
    }

    #[test]
    fn scan_counts_undecodable_bytes_and_resyncs() {
        // push rbp; mov rbp,rsp; <invalid FF FF>; ret
        let scan = scan_bytes(&[0x55, 0x48, 0x89, 0xE5, 0xFF, 0xFF, 0xC3]);
        assert!(scan.unknown_instructions >= 1);
        assert!(scan.instruction_count >= 3);
        assert!(!scan.truncated);
    }

    #[test]
    fn scan_respects_instruction_cap() {
        let mut scan = InstructionScan::default();
        scan_slice(&[0x90; 16], 0x1000, 0, ".text", &mut scan, u64::MAX, 4, 8);
        assert!(scan.truncated);
        assert_eq!(scan.instruction_count, 4);
    }

    #[test]
    fn scan_records_file_offset_of_samples() {
        // vpbroadcastd ymm0, xmm0 at file offset 0x40 within the slice
        let mut scan = InstructionScan::default();
        let mut data = vec![0x90; 0x40];
        data.extend_from_slice(&[0xC4, 0xE2, 0x7D, 0x58, 0xC0]);
        scan_slice(
            &data,
            0x1000,
            0x1000,
            ".text",
            &mut scan,
            u64::MAX,
            u64::MAX,
            8,
        );
        assert_eq!(scan.samples.len(), 1);
        assert_eq!(scan.samples[0].file_offset, 0x1000 + 0x40);
        assert_eq!(scan.samples[0].virtual_address, 0x1000 + 0x40);
    }
}
