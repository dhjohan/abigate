use std::path::Path;

use object::read::elf::ElfFile64;
use object::Endianness;

use crate::archive;
use crate::deps::{self, DependencyReport, PackageIndex};
use crate::elf::{self, ElfFacts};
use crate::error::Result;
use crate::input::{InputFormat, MAX_DECODE_BYTES, MAX_EVIDENCE_SAMPLES, MAX_INSTRUCTIONS};
use crate::scan;

#[derive(Clone, Debug)]
pub struct AnalyzedObject {
    pub object_path: String,
    pub size_bytes: u64,
    pub elf: ElfFacts,
    pub dependencies: DependencyReport,
}

#[derive(Clone, Debug)]
pub struct PackageSummary {
    pub members: u32,
    pub elf_objects: u32,
}

#[derive(Clone, Debug)]
pub struct AnalyzedArtifact {
    pub path: String,
    pub format: &'static str,
    pub objects: Vec<AnalyzedObject>,
    pub package: Option<PackageSummary>,
    pub notes: Vec<String>,
}

pub fn analyze(path: &Path, bytes: &[u8], format: InputFormat) -> Result<AnalyzedArtifact> {
    match format {
        InputFormat::RawElf => {
            let file = elf::parse(bytes)?;
            let facts = inspect_elf(&file)?;
            let notes = raw_notes(path, &facts);
            Ok(AnalyzedArtifact {
                path: path.display().to_string(),
                format: format.as_str(),
                objects: vec![AnalyzedObject {
                    object_path: path.display().to_string(),
                    size_bytes: bytes.len() as u64,
                    elf: facts,
                    dependencies: DependencyReport::default(),
                }],
                package: None,
                notes,
            })
        }
        InputFormat::Tar | InputFormat::TarGz | InputFormat::TarZst | InputFormat::Zip => {
            analyze_package(path, bytes, format)
        }
        InputFormat::Unsupported => Ok(AnalyzedArtifact {
            path: path.display().to_string(),
            format: format.as_str(),
            objects: Vec::new(),
            package: None,
            notes: vec![
                "input is not a raw ELF or a supported archive; Phase 6 supports raw ELF, tar, tar.gz, tar.zst, and zip"
                    .to_string(),
            ],
        }),
    }
}

fn raw_notes(path: &Path, facts: &ElfFacts) -> Vec<String> {
    let path_string = path.display().to_string();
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
    if !facts.rpaths.is_empty() || !facts.runpaths.is_empty() {
        notes.push(format!(
            "{path_string}: RPATH/RUNPATH recorded; bundled dependency resolution applies to archive packages in Phase 6"
        ));
    }
    notes.push(
        "Phase 5 follows direct call edges for startup reachability and reports CPUID/XGETBV/IFUNC idioms as UNKNOWN_DISPATCH; guard proof is a later phase"
            .to_string(),
    );
    notes
}

fn inspect_elf(file: &ElfFile64<'_, Endianness>) -> Result<ElfFacts> {
    let mut facts = elf::inspect(file)?;
    if facts.architecture_supported {
        facts.instruction_scan = Some(scan::scan_executable_regions(
            file,
            MAX_DECODE_BYTES,
            MAX_INSTRUCTIONS,
            MAX_EVIDENCE_SAMPLES,
        )?);
    }
    Ok(facts)
}

fn bare_name(path: &Path, format: InputFormat) -> String {
    let file_name = path.file_name().map_or_else(
        || "payload".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    match format {
        InputFormat::TarGz => file_name
            .strip_suffix(".gz")
            .map(str::to_string)
            .unwrap_or(file_name),
        InputFormat::TarZst => file_name
            .strip_suffix(".zst")
            .map(str::to_string)
            .unwrap_or(file_name),
        _ => file_name,
    }
}

fn analyze_package(path: &Path, bytes: &[u8], format: InputFormat) -> Result<AnalyzedArtifact> {
    let path_string = path.display().to_string();
    let contents = archive::extract(bytes, format, &bare_name(path, format))?;
    let mut notes: Vec<String> = contents.notes.clone();
    notes.push(format!(
        "{} archive enumerates {} member(s)",
        format.as_str(),
        contents.members.len()
    ));

    let mut elf_members: Vec<(&archive::ArchiveMember, ElfFacts)> = Vec::new();
    for member in &contents.members {
        if member.kind != archive::MemberKind::Regular {
            notes.push(format!(
                "skipped archive member {}: {}",
                member.path,
                member.skip_reason.as_deref().unwrap_or("not extracted")
            ));
            continue;
        }
        if !member.data.starts_with(b"\x7fELF") {
            notes.push(format!("skipped non-ELF member {}", member.path));
            continue;
        }
        let file = elf::parse(&member.data)?;
        let facts = inspect_elf(&file)?;
        elf_members.push((member, facts));
    }
    if elf_members.is_empty() {
        notes.push(
            "archive contains no ELF objects; nothing was evaluated against the requested targets"
                .to_string(),
        );
    }

    let index = PackageIndex::from_members(
        contents
            .members
            .iter()
            .map(|member| member.path.clone())
            .collect::<Vec<_>>(),
    );

    let mut objects = Vec::with_capacity(elf_members.len());
    let elf_member_count = elf_members.len();
    for (member, facts) in elf_members {
        let dependencies = deps::resolve(
            &facts.needed,
            &facts.rpaths,
            &facts.runpaths,
            &member.path,
            &facts.architecture,
            &index,
        )?;
        for edge in &dependencies.edges {
            match &edge.state {
                deps::DependencyState::Resolved { via } => notes.push(format!(
                    "{}: DT_NEEDED {} resolved to bundled member via {via}",
                    member.path, edge.soname
                )),
                deps::DependencyState::PresentElsewhere => notes.push(format!(
                    "{}: DT_NEEDED {} exists in the archive but is not on the object search path",
                    member.path, edge.soname
                )),
                deps::DependencyState::Unresolved => {}
            }
        }
        for token in &dependencies.unsupported_tokens {
            notes.push(format!(
                "{}: runpath token {token} is not supported by Phase 6 resolution",
                member.path
            ));
        }
        objects.push(AnalyzedObject {
            object_path: member.path.clone(),
            size_bytes: member.data.len() as u64,
            elf: facts,
            dependencies,
        });
    }

    Ok(AnalyzedArtifact {
        path: path_string,
        format: format.as_str(),
        objects,
        package: Some(PackageSummary {
            members: u32::try_from(contents.members.len()).unwrap_or(u32::MAX),
            elf_objects: u32::try_from(elf_member_count).unwrap_or(u32::MAX),
        }),
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_input_reports_context_for_phase_6() {
        let artifact = analyze(
            Path::new("payload.bin"),
            b"not an artifact",
            InputFormat::Unsupported,
        )
        .expect("unsupported input is a note, not an error");
        assert_eq!(artifact.format, "unsupported");
        assert!(artifact.objects.is_empty());
        assert!(artifact.notes.iter().any(|note| note.contains("Phase 6")));
    }
}
