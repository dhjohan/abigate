use std::path::Path;

use object::read::elf::ElfFile64;
use object::Endianness;

use crate::archive::{self, ArchiveMember};
use crate::deps::{self, DependencyReport, PackageIndex};
use crate::elf::{self, ElfFacts};
use crate::error::Result;
use crate::image;
use crate::input::{InputFormat, MAX_DECODE_BYTES, MAX_EVIDENCE_SAMPLES, MAX_INSTRUCTIONS};
use crate::package::{self, NodeDeclarations, PackageKind, PackageMember, WheelDeclarations};
use crate::scan;

#[derive(Clone, Debug)]
pub struct AnalyzedObject {
    pub object_path: String,
    pub size_bytes: u64,
    pub elf: ElfFacts,
    pub dependencies: DependencyReport,
    pub layer: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ImageSummary {
    pub images: u32,
    pub layers: u32,
    pub files: u32,
    pub whiteouts: u32,
    pub unresolved: Vec<String>,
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
    pub wheel: Option<WheelDeclarations>,
    pub node: Option<NodeDeclarations>,
    pub image: Option<ImageSummary>,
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
                    layer: None,
                }],
                package: None,
                wheel: None,
                node: None,
                image: None,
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
            wheel: None,
            node: None,
            image: None,
            notes: vec![
                "input is not a raw ELF or a supported package; Phase 8 supports raw ELF, tar, tar.gz, tar.zst, zip, wheels, Node packages, and docker/OCI image archives"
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

fn package_members(members: &[ArchiveMember]) -> Vec<PackageMember<'_>> {
    members
        .iter()
        .filter(|member| member.kind == archive::MemberKind::Regular)
        .map(|member| PackageMember {
            path: member.path.as_str(),
            data: member.data.as_slice(),
        })
        .collect()
}

fn metadata_bytes<'a>(members: &'a [PackageMember<'a>], name: &str) -> Option<&'a [u8]> {
    let member = package::find_package_member(members, name)?;
    if member.data.len() > package::MAX_PACKAGE_METADATA_BYTES {
        return None;
    }
    Some(member.data)
}

fn looks_like_platform_tag(component: &str) -> bool {
    component == "any" || component.contains('_')
}

fn filename_variant_label(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    let stem = name.strip_suffix(".whl").unwrap_or(&name);
    let components: Vec<&str> = stem.split('-').collect();
    if components.len() < 6 {
        return None;
    }
    let label = components.last()?;
    let platform = components.get(components.len() - 2)?;
    if !looks_like_platform_tag(platform) || !package::is_variant_label(label) {
        return None;
    }
    Some(label.to_string())
}

fn wheel_declarations(path: &Path, members: &[PackageMember<'_>]) -> Result<WheelDeclarations> {
    let mut declarations = WheelDeclarations::default();
    let mut notes = Vec::new();
    let dist_info = package::dist_info_prefix(members);
    if let Some(prefix) = &dist_info {
        if let Some(data) = metadata_bytes(members, &format!("{prefix}/WHEEL")) {
            declarations.tags = package::parse_wheel_tags_file(data);
        }
    }
    if declarations.tags.is_empty() {
        notes.push(
            "wheel metadata lists no Tag entries; platform tags were not read from the wheel"
                .to_string(),
        );
    }
    declarations.variant_label_in_filename = filename_variant_label(path);
    if let Some(label) = &declarations.variant_label_in_filename {
        let variant_path = dist_info
            .as_ref()
            .map(|prefix| format!("{prefix}/variant.json"));
        let variant_data = variant_path
            .as_deref()
            .and_then(|path| metadata_bytes(members, path));
        match variant_data {
            Some(data) => {
                let variant = package::parse_variant_json(data)?;
                declarations.variant = Some(variant);
            }
            None => {
                notes.push(format!(
                    "wheel filename declares variant label {label} but no variant metadata was found"
                ));
            }
        }
    }
    declarations.notes = notes;
    Ok(declarations)
}

fn node_declarations(members: &[PackageMember<'_>]) -> Result<NodeDeclarations> {
    let Some(data) = metadata_bytes(members, "package.json") else {
        return Ok(NodeDeclarations::default());
    };
    let mut declarations = package::parse_node_package_json(data)?;
    if declarations.declared_cpu.is_empty()
        && declarations.declared_os.is_empty()
        && declarations.declared_libc.is_empty()
    {
        declarations.notes.push(
            "package.json declares no cpu/os/libc fields; platform declarations were not checked"
                .to_string(),
        );
    }
    Ok(declarations)
}

fn detect_kind(format: InputFormat, members: &[PackageMember<'_>]) -> Option<PackageKind> {
    match format {
        InputFormat::Zip => {
            if package::dist_info_prefix(members).is_some() {
                Some(PackageKind::Wheel)
            } else {
                None
            }
        }
        InputFormat::TarGz | InputFormat::TarZst | InputFormat::Tar => {
            if members.iter().any(|member| member.path == "package.json") {
                Some(PackageKind::NodePackage)
            } else {
                None
            }
        }
        InputFormat::RawElf | InputFormat::Unsupported => None,
    }
}

struct ElfMemberInput<'a> {
    object_path: &'a str,
    data: &'a [u8],
    layer: Option<String>,
}

fn analyze_elf_members(
    members: &[ElfMemberInput<'_>],
    index_paths: Vec<String>,
    notes: &mut Vec<String>,
) -> Result<Vec<AnalyzedObject>> {
    let mut elf_members: Vec<(&ElfMemberInput<'_>, ElfFacts)> = Vec::new();
    for member in members {
        if !member.data.starts_with(b"\x7fELF") {
            notes.push(format!("skipped non-ELF member {}", member.object_path));
            continue;
        }
        let file = elf::parse(member.data)?;
        let facts = inspect_elf(&file)?;
        elf_members.push((member, facts));
    }
    if elf_members.is_empty() {
        notes.push(
            "archive contains no ELF objects; nothing was evaluated against the requested targets"
                .to_string(),
        );
    }

    let index = PackageIndex::from_members(index_paths);

    let mut objects = Vec::with_capacity(elf_members.len());
    for (member, facts) in elf_members {
        let dependencies = deps::resolve(
            &facts.needed,
            &facts.rpaths,
            &facts.runpaths,
            member.object_path,
            &facts.architecture,
            &index,
        )?;
        for edge in &dependencies.edges {
            match &edge.state {
                deps::DependencyState::Resolved { via } => notes.push(format!(
                    "{}: DT_NEEDED {} resolved to bundled member via {via}",
                    member.object_path, edge.soname
                )),
                deps::DependencyState::PresentElsewhere => notes.push(format!(
                    "{}: DT_NEEDED {} exists in the archive but is not on the object search path",
                    member.object_path, edge.soname
                )),
                deps::DependencyState::Unresolved => {}
            }
        }
        for token in &dependencies.unsupported_tokens {
            notes.push(format!(
                "{}: runpath token {token} is not supported by Phase 6 resolution",
                member.object_path
            ));
        }
        objects.push(AnalyzedObject {
            object_path: member.object_path.to_string(),
            size_bytes: member.data.len() as u64,
            elf: facts,
            dependencies,
            layer: member.layer.clone(),
        });
    }
    Ok(objects)
}

fn analyze_image(
    path: &Path,
    image_format: image::ImageFormat,
    contents: &archive::ArchiveContents,
) -> Result<AnalyzedArtifact> {
    let path_string = path.display().to_string();
    let mut notes: Vec<String> = contents.notes.clone();
    let resolution = image::resolve(image_format, &contents.members)?;
    notes.extend(resolution.notes);
    let multiple = resolution.images.len() > 1;
    let mut objects: Vec<AnalyzedObject> = Vec::new();
    for record in &resolution.images {
        let mut inputs: Vec<ElfMemberInput<'_>> = Vec::new();
        let mut index_paths: Vec<String> = Vec::new();
        for file in &record.files {
            index_paths.push(file.path.clone());
        }
        for file in &record.files {
            let layer = if multiple {
                format!("{} :: {}", record.reference, file.layer)
            } else {
                file.layer.clone()
            };
            inputs.push(ElfMemberInput {
                object_path: file.path.as_str(),
                data: file.data.as_slice(),
                layer: Some(layer),
            });
        }
        objects.extend(analyze_elf_members(&inputs, index_paths, &mut notes)?);
    }
    let files = resolution
        .images
        .iter()
        .map(|record| record.files.len())
        .sum::<usize>();
    let summary = ImageSummary {
        images: u32::try_from(resolution.images.len()).unwrap_or(u32::MAX),
        layers: u32::try_from(resolution.layers).unwrap_or(u32::MAX),
        files: u32::try_from(files).unwrap_or(u32::MAX),
        whiteouts: u32::try_from(resolution.whiteouts).unwrap_or(u32::MAX),
        unresolved: resolution.unresolved,
    };
    notes.push(format!(
        "{} archive resolves {} image(s) from {} layer(s) into {} final file(s) with {} whiteout marker(s) applied",
        image_format.format(),
        summary.images,
        summary.layers,
        summary.files,
        summary.whiteouts
    ));
    Ok(AnalyzedArtifact {
        path: path_string,
        format: image_format.format(),
        objects,
        package: None,
        wheel: None,
        node: None,
        image: Some(summary),
        notes,
    })
}

fn analyze_package(path: &Path, bytes: &[u8], format: InputFormat) -> Result<AnalyzedArtifact> {
    let path_string = path.display().to_string();
    let contents = archive::extract(bytes, format, &bare_name(path, format))?;
    if let Some(image_format) = image::detect(&contents.members) {
        return analyze_image(path, image_format, &contents);
    }
    let mut notes: Vec<String> = contents.notes.clone();
    let package_members = package_members(&contents.members);
    notes.push(format!(
        "{} archive enumerates {} member(s)",
        format.as_str(),
        contents.members.len()
    ));

    let mut elf_inputs: Vec<ElfMemberInput<'_>> = Vec::new();
    for member in &contents.members {
        if member.kind != archive::MemberKind::Regular {
            notes.push(format!(
                "skipped archive member {}: {}",
                member.path,
                member.skip_reason.as_deref().unwrap_or("not extracted")
            ));
            continue;
        }
        elf_inputs.push(ElfMemberInput {
            object_path: member.path.as_str(),
            data: member.data.as_slice(),
            layer: None,
        });
    }
    let objects = analyze_elf_members(
        &elf_inputs,
        contents
            .members
            .iter()
            .map(|member| member.path.clone())
            .collect(),
        &mut notes,
    )?;

    let mut artifact_format = format.as_str();
    let mut wheel = None;
    let mut node = None;
    match detect_kind(format, &package_members) {
        Some(PackageKind::Wheel) => {
            let declarations = wheel_declarations(path, &package_members)?;
            notes.extend(declarations.notes.clone());
            notes.push(
                "input recognized as a wheel by its .dist-info layout; platform tag and variant metadata were read"
                    .to_string(),
            );
            artifact_format = PackageKind::Wheel.format();
            wheel = Some(declarations);
        }
        Some(PackageKind::NodePackage) => {
            let declarations = node_declarations(&package_members)?;
            notes.extend(declarations.notes.clone());
            notes.push(
                "input recognized as a Node package by its root package.json; declared cpu/os/libc were read"
                    .to_string(),
            );
            artifact_format = PackageKind::NodePackage.format();
            node = Some(declarations);
        }
        None => {}
    }

    let elf_member_count = objects.len();
    Ok(AnalyzedArtifact {
        path: path_string,
        format: artifact_format,
        objects,
        package: Some(PackageSummary {
            members: u32::try_from(contents.members.len()).unwrap_or(u32::MAX),
            elf_objects: u32::try_from(elf_member_count).unwrap_or(u32::MAX),
        }),
        wheel,
        node,
        image: None,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_input_reports_context_for_phase_8() {
        let artifact = analyze(
            Path::new("payload.bin"),
            b"not an artifact",
            InputFormat::Unsupported,
        )
        .expect("unsupported input is a note, not an error");
        assert_eq!(artifact.format, "unsupported");
        assert!(artifact.objects.is_empty());
        assert!(artifact.notes.iter().any(|note| note.contains("Phase 8")));
    }

    #[test]
    fn filename_variant_label_reads_the_trailing_component() {
        let variant =
            Path::new("/tmp/numpy-2.3.2-cp313-cp313t-manylinux_2_17_x86_64-x86_64_v3.whl");
        assert_eq!(
            filename_variant_label(variant).as_deref(),
            Some("x86_64_v3")
        );
        let built =
            Path::new("/tmp/numpy-2.3.2-1-cp313-cp313t-manylinux_2_17_x86_64-x86_64_v3.whl");
        assert_eq!(filename_variant_label(built).as_deref(), Some("x86_64_v3"));
        let plain = Path::new("/tmp/numpy-2.3.2-cp313-cp313t-manylinux_2_17_x86_64.whl");
        assert_eq!(filename_variant_label(plain), None);
        let built_plain = Path::new("/tmp/my-pkg-1.0-1-cp311-cp311-linux_x86_64.whl");
        assert_eq!(filename_variant_label(built_plain), None);
        let dashed = Path::new("/tmp/my-pkg-1.0-cp311-cp311-linux_x86_64.whl");
        assert_eq!(filename_variant_label(dashed), None);
    }
}
