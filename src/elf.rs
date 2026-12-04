use object::elf;
use object::read::elf::{ElfFile64, ProgramHeader, SectionHeader};
use object::read::{ImportFlags, NameOrOrdinal, Object, ObjectSymbol};
use object::{Architecture, Endianness};

use crate::error::{elf_input_error as input_error, Result};
use crate::scan::InstructionScan;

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

const KNOWN_VERSION_PREFIXES: [&str; 3] = ["GLIBC_", "GLIBCXX_", "CXXABI_"];

fn is_numeric_dotted_version(version: &str) -> bool {
    !version.is_empty()
        && version.split('.').all(|component| {
            !component.is_empty()
                && component.bytes().all(|byte| byte.is_ascii_digit())
                && component.parse::<u64>().is_ok()
        })
}

#[must_use]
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
    for prefix in KNOWN_VERSION_PREFIXES {
        if let Some(rest) = raw.strip_prefix(prefix) {
            let namespace = prefix.trim_end_matches('_').to_string();
            if !is_numeric_dotted_version(rest) {
                return NormalizedVersion {
                    raw: raw.clone(),
                    kind: VersionKind::Unsupported,
                    namespace: Some(namespace),
                    version: None,
                };
            }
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

pub const SUPPORTED_GNU_ISA_1_MASK: u32 = elf::GNU_PROPERTY_X86_ISA_1_BASELINE
    | elf::GNU_PROPERTY_X86_ISA_1_V2
    | elf::GNU_PROPERTY_X86_ISA_1_V3
    | elf::GNU_PROPERTY_X86_ISA_1_V4;

pub fn parse(bytes: &[u8]) -> Result<ElfFile64<'_, Endianness>> {
    ElfFile64::<Endianness>::parse(bytes).map_err(|error| input_error("header", error))
}

pub fn inspect(file: &ElfFile64<'_, Endianness>) -> Result<ElfFacts> {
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

    let mut isa_bits: u32 = 0;
    let mut saw_property = false;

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
                                isa_bits |= bits;
                                saw_property = true;
                            }
                        }
                    }
                }
            }
        }
    }

    for section in file.sections() {
        let raw_section = section.elf_section_header();
        if raw_section.sh_type(endian) != elf::SHT_NOTE {
            continue;
        }
        if let Some(mut notes) = raw_section
            .notes(endian, data)
            .map_err(|error| input_error("section note", error))?
        {
            while let Some(note) = notes
                .next()
                .map_err(|error| input_error("section note", error))?
            {
                if let Some(mut properties) = note.gnu_properties(endian) {
                    while let Some(property) = properties
                        .next()
                        .map_err(|error| input_error("section property", error))?
                    {
                        if property.pr_type() == elf::GNU_PROPERTY_X86_ISA_1_NEEDED {
                            let bits = property
                                .data_u32(endian)
                                .map_err(|error| input_error("section property data", error))?;
                            isa_bits |= bits;
                            saw_property = true;
                        }
                    }
                }
            }
        }
    }

    if saw_property {
        facts.gnu_property_isa_needed_bits = Some(isa_bits);
        facts.declared_isa_level = declared_level_from_bits(isa_bits).map(str::to_string);
    }

    let dynamic = file
        .elf_dynamic_table()
        .map_err(|error| input_error("dynamic table", error))?;
    for entry in &dynamic {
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

    for symbol in file.symbols().chain(file.dynamic_symbols()) {
        if symbol.elf_symbol().st_type() == elf::STT_GNU_IFUNC {
            let name = symbol
                .name()
                .map_err(|error| input_error("IFUNC symbol name", error))?;
            facts.ifunc_symbols.push(name.to_string());
        }
    }

    if let Some(bits) = facts.gnu_property_isa_needed_bits {
        facts
            .notes
            .push(format!("GNU_PROPERTY_X86_ISA_1_NEEDED bits {bits:#x}"));
    }
    Ok(facts)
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
    fn empty_version_suffix_is_unsupported() {
        let empty = normalize_version("GLIBC_");
        assert_eq!(empty.kind, VersionKind::Unsupported);
        assert_eq!(empty.version, None);
        assert_eq!(empty.raw, "GLIBC_");
    }

    #[test]
    fn known_namespaces_accept_numeric_dotted_versions() {
        for (raw, namespace, version) in [
            ("GLIBC_2.38", "GLIBC", "2.38"),
            ("GLIBC_2.2.5", "GLIBC", "2.2.5"),
            ("GLIBCXX_3.4", "GLIBCXX", "3.4"),
            ("GLIBCXX_3.4.32", "GLIBCXX", "3.4.32"),
            ("CXXABI_1.3", "CXXABI", "1.3"),
            ("CXXABI_1.3.15", "CXXABI", "1.3.15"),
        ] {
            let normalized = normalize_version(raw);
            assert_eq!(normalized.kind, VersionKind::Supported, "{raw}");
            assert_eq!(normalized.namespace.as_deref(), Some(namespace), "{raw}");
            assert_eq!(normalized.version.as_deref(), Some(version), "{raw}");
            assert_eq!(normalized.raw, raw);
        }
    }

    #[test]
    fn known_namespaces_reject_malformed_versions() {
        for raw in [
            "GLIBC_2.x",
            "GLIBC_foo",
            "GLIBC_2..38",
            "GLIBC_.38",
            "GLIBC_2.38.",
            "GLIBC_-1",
            "GLIBC_2 38",
            "GLIBC_18446744073709551616",
            "GLIBCXX_3.4.x",
            "GLIBCXX_",
            "CXXABI_1.3.x",
            "CXXABI_",
        ] {
            let normalized = normalize_version(raw);
            assert_eq!(normalized.kind, VersionKind::Unsupported, "{raw}");
            assert_eq!(normalized.version, None, "{raw}");
            assert_eq!(normalized.raw, raw);
        }
    }

    #[test]
    fn malformed_known_namespace_keeps_its_namespace() {
        let malformed = normalize_version("GLIBC_foo");
        assert_eq!(malformed.namespace.as_deref(), Some("GLIBC"));
        let malformed = normalize_version("GLIBCXX_foo");
        assert_eq!(malformed.namespace.as_deref(), Some("GLIBCXX"));
        let malformed = normalize_version("CXXABI_foo");
        assert_eq!(malformed.namespace.as_deref(), Some("CXXABI"));
    }

    #[test]
    fn glibc_private_is_still_private() {
        let private = normalize_version("GLIBC_PRIVATE");
        assert_eq!(private.kind, VersionKind::Private);
        assert_eq!(private.namespace.as_deref(), Some("GLIBC_PRIVATE"));
        assert_eq!(private.version, None);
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
}
