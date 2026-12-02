use std::path::Path;

use crate::elf::{self, ElfFacts};
use crate::error::Result;
use crate::input::{InputFormat, MAX_DECODE_BYTES, MAX_EVIDENCE_SAMPLES, MAX_INSTRUCTIONS};
use crate::scan;

#[derive(Clone, Debug)]
pub struct AnalyzedArtifact {
    pub path: String,
    pub format: &'static str,
    pub elf: Option<ElfFacts>,
    pub notes: Vec<String>,
}

pub fn analyze(path: &Path, bytes: &[u8], format: InputFormat) -> Result<AnalyzedArtifact> {
    let path_string = path.display().to_string();
    match format {
        InputFormat::RawElf => {
            let file = elf::parse(bytes)?;
            let mut facts = elf::inspect(&file)?;
            if facts.architecture_supported {
                facts.instruction_scan = Some(scan::scan_executable_regions(
                    &file,
                    MAX_DECODE_BYTES,
                    MAX_INSTRUCTIONS,
                    MAX_EVIDENCE_SAMPLES,
                )?);
            }
            let mut notes = facts.notes.clone();
            if !facts.unversioned_imports.is_empty() {
                notes.push(format!(
                    "{} unversioned imported symbol(s) recorded as informational",
                    facts.unversioned_imports.len()
                ));
            }
            if !facts.ifunc_symbols.is_empty() {
                notes.push(format!(
                    "{} STT_GNU_IFUNC symbol(s) recorded; resolver analysis is later phases",
                    facts.ifunc_symbols.len()
                ));
            }
            notes.push(
                "Phase 5 follows direct call edges for startup reachability and reports CPUID/XGETBV/IFUNC idioms as UNKNOWN_DISPATCH; guard proof is a later phase"
                    .to_string(),
            );
            Ok(AnalyzedArtifact {
                path: path_string,
                format: format.as_str(),
                elf: Some(facts),
                notes,
            })
        }
        InputFormat::Unsupported => Ok(AnalyzedArtifact {
            path: path_string,
            format: format.as_str(),
            elf: None,
            notes: vec![
                "input is not a raw ELF; archive/package/image support is not implemented in Phase 2"
                    .to_string(),
            ],
        }),
    }
}
