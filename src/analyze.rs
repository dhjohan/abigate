use std::path::Path;

use object::read::elf::ElfFile64;
use object::Endianness;

use crate::archive::{self, ArchiveMember};
use crate::deadline::Deadline;
use crate::deps::{self, DependencyReport, PackageIndex};
use crate::elf::{self, ElfFacts};
use crate::error::{AppError, Result};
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
    pub size_bytes: u64,
    pub format: &'static str,
    pub objects: Vec<AnalyzedObject>,
    pub package: Option<PackageSummary>,
    pub wheel: Option<WheelDeclarations>,
    pub node: Option<NodeDeclarations>,
    pub image: Option<ImageSummary>,
    pub notes: Vec<String>,
    pub unresolved: Vec<String>,
    pub resource_limits: Vec<String>,
}

pub fn analyze(
    path: &Path,
    bytes: &[u8],
    format: InputFormat,
    deadline: Deadline,
) -> Result<AnalyzedArtifact> {
    match format {
        InputFormat::RawElf => {
            let file = elf::parse(bytes)?;
            let (facts, stopped) = inspect_elf(&file, deadline)?;
            let notes = raw_notes(path, &facts);
            let mut resource_limits = Vec::new();
            if stopped {
                resource_limits.push(deadline_note(deadline, &path.display().to_string()));
            }
            Ok(AnalyzedArtifact {
                path: path.display().to_string(),
                size_bytes: bytes.len() as u64,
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
                unresolved: Vec::new(),
                resource_limits,
            })
        }
        InputFormat::Tar | InputFormat::TarGz | InputFormat::TarZst | InputFormat::Zip => {
            analyze_package(path, bytes, format, deadline)
        }
        InputFormat::Unsupported => Ok(AnalyzedArtifact {
            path: path.display().to_string(),
            size_bytes: bytes.len() as u64,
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
            unresolved: Vec::new(),
            resource_limits: Vec::new(),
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
        "direct call edges are followed for startup reachability, and CPUID/XGETBV/IFUNC idioms are reported as UNKNOWN_DISPATCH; the bounded direct-branch guard proof is the exception - its proven sites are reported as informational SAFE_DISPATCHED; every other dispatch site stays UNKNOWN_DISPATCH"
            .to_string(),
    );
    notes
}

fn member_error(context: &str, layer: Option<&str>, error: &AppError) -> AppError {
    match layer {
        Some(layer) => AppError::Input(format!("{context} in {layer}: {error}")),
        None => AppError::Input(format!("{context}: {error}")),
    }
}

fn deadline_note(deadline: Deadline, object_path: &str) -> String {
    format!(
        "analysis stopped at the {seconds}s tool-internal deadline while decoding {object_path}; deterministic caps unchanged",
        seconds = deadline.seconds()
    )
}

fn inspect_elf(file: &ElfFile64<'_, Endianness>, deadline: Deadline) -> Result<(ElfFacts, bool)> {
    let mut facts = elf::inspect(file)?;
    if deadline.expired() {
        return Ok((facts, true));
    }
    if facts.architecture_supported {
        let (scan, stopped) = scan::scan_executable_regions(
            file,
            MAX_DECODE_BYTES,
            MAX_INSTRUCTIONS,
            MAX_EVIDENCE_SAMPLES,
            deadline,
        )?;
        facts.instruction_scan = Some(scan);
        return Ok((facts, stopped));
    }
    Ok((facts, false))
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

#[derive(Clone, Copy, Debug)]
enum MetadataRead<'data> {
    Missing,
    TooLarge,
    Found(&'data [u8]),
}

fn metadata_read<'data>(members: &'data [PackageMember<'data>], name: &str) -> MetadataRead<'data> {
    match package::find_package_member(members, name) {
        Some(member) if member.data.len() > package::MAX_PACKAGE_METADATA_BYTES => {
            MetadataRead::TooLarge
        }
        Some(member) => MetadataRead::Found(member.data),
        None => MetadataRead::Missing,
    }
}

fn metadata_read_exact<'data>(
    members: &'data [PackageMember<'data>],
    name: &str,
) -> MetadataRead<'data> {
    match package::find_exact_member(members, name) {
        Some(member) if member.data.len() > package::MAX_PACKAGE_METADATA_BYTES => {
            MetadataRead::TooLarge
        }
        Some(member) => MetadataRead::Found(member.data),
        None => MetadataRead::Missing,
    }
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

fn wheel_declarations(
    path: &Path,
    members: &[PackageMember<'_>],
    dist_info: Option<&str>,
    unresolved: &mut Vec<String>,
) -> Result<WheelDeclarations> {
    let mut declarations = WheelDeclarations::default();
    let mut notes = Vec::new();
    let dist_info = dist_info.map(str::to_string);
    if let Some(prefix) = &dist_info {
        match metadata_read(members, &format!("{prefix}/WHEEL")) {
            MetadataRead::Found(data) => {
                declarations.tags = package::parse_wheel_tags_file(data);
            }
            MetadataRead::TooLarge => {
                declarations.metadata_limit = Some(format!("{prefix}/WHEEL"));
                unresolved.push(format!(
                    "wheel metadata {prefix}/WHEEL exceeds the {} byte metadata cap; its declarations were not evaluated",
                    package::MAX_PACKAGE_METADATA_BYTES
                ));
            }
            MetadataRead::Missing => {}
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
        match variant_path
            .as_deref()
            .map(|path| metadata_read(members, path))
        {
            Some(MetadataRead::Found(data)) => {
                let variant = package::parse_variant_json(data)?;
                declarations.variant = Some(variant);
            }
            Some(MetadataRead::TooLarge) => {
                let path = variant_path.unwrap_or_default();
                declarations.metadata_limit = Some(path.clone());
                unresolved.push(format!(
                    "wheel metadata {path} exceeds the {} byte metadata cap; variant consistency was not evaluated",
                    package::MAX_PACKAGE_METADATA_BYTES
                ));
            }
            None | Some(MetadataRead::Missing) => {
                notes.push(format!(
                    "wheel filename declares variant label {label} but no variant metadata was found"
                ));
            }
        }
    }
    declarations.notes = notes;
    Ok(declarations)
}

fn node_declarations(
    members: &[PackageMember<'_>],
    metadata_path: &str,
    unresolved: &mut Vec<String>,
) -> Result<NodeDeclarations> {
    match metadata_read_exact(members, metadata_path) {
        MetadataRead::Found(data) => {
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
        MetadataRead::TooLarge => {
            unresolved.push(format!(
                "Node metadata {metadata_path} exceeds the {} byte metadata cap; its declarations were not evaluated",
                package::MAX_PACKAGE_METADATA_BYTES
            ));
            Ok(NodeDeclarations::default())
        }
        MetadataRead::Missing => Ok(NodeDeclarations::default()),
    }
}

fn node_metadata_path(members: &[PackageMember<'_>]) -> Option<String> {
    if package::find_exact_member(members, "package.json").is_some() {
        Some("package.json".to_string())
    } else if package::find_exact_member(members, "package/package.json").is_some() {
        Some("package/package.json".to_string())
    } else {
        None
    }
}

fn detect_kind(format: InputFormat, members: &[PackageMember<'_>]) -> Option<PackageKind> {
    match format {
        InputFormat::Zip => {
            if package::dist_info_prefixes(members).len() == 1 {
                Some(PackageKind::Wheel)
            } else {
                None
            }
        }
        InputFormat::TarGz | InputFormat::TarZst | InputFormat::Tar => {
            if node_metadata_path(members).is_some() {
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
    notes: &mut Vec<String>,
    deadline: Deadline,
) -> Result<(Vec<AnalyzedObject>, Vec<String>)> {
    let mut deadline_notes: Vec<String> = Vec::new();
    let mut elf_members: Vec<(&ElfMemberInput<'_>, ElfFacts)> = Vec::new();
    for member in members {
        if deadline.expired() {
            deadline_notes.push(deadline_note(deadline, member.object_path));
            break;
        }
        if !member.data.starts_with(b"\x7fELF") {
            notes.push(format!("skipped non-ELF member {}", member.object_path));
            continue;
        }
        let file = elf::parse(member.data).map_err(|error| {
            member_error(
                &format!("malformed ELF in {}", member.object_path),
                member.layer.as_deref(),
                &error,
            )
        })?;
        let (facts, stopped) = inspect_elf(&file, deadline).map_err(|error| {
            member_error(
                &format!("ELF member {}", member.object_path),
                member.layer.as_deref(),
                &error,
            )
        })?;
        elf_members.push((member, facts));
        if stopped {
            deadline_notes.push(deadline_note(deadline, member.object_path));
            break;
        }
    }
    if elf_members.is_empty() {
        notes.push(
            "archive contains no ELF objects; nothing was evaluated against the requested targets"
                .to_string(),
        );
    }

    let index_paths: Vec<String> = elf_members
        .iter()
        .map(|(member, _)| member.object_path.to_string())
        .collect();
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
                "{}: runpath token {token} is not supported by runpath resolution",
                member.object_path
            ));
        }
        for path in &dependencies.unsupported_paths {
            notes.push(format!(
                "{member_object}: runpath entry {path} is not supported by runpath resolution",
                member_object = member.object_path
            ));
        }
        for soname in &dependencies.present_elsewhere_without_search_dirs {
            notes.push(format!(
                "{}: DT_NEEDED {} exists in the archive but ancestor RPATH/RUNPATH semantics were not modeled",
                member.object_path, soname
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
    Ok((objects, deadline_notes))
}

fn analyze_image(
    path: &Path,
    image_format: image::ImageFormat,
    contents: &archive::ArchiveContents,
    size_bytes: u64,
    deadline: Deadline,
) -> Result<AnalyzedArtifact> {
    let path_string = path.display().to_string();
    let mut notes: Vec<String> = contents.notes.clone();
    let mut resource_limits: Vec<String> = Vec::new();
    if contents.incomplete {
        resource_limits.push(format!(
            "{} image archive outer reader omitted content under an explicit read budget; analysis is incomplete",
            image_format.format()
        ));
    }
    if deadline.expired() {
        resource_limits.push(deadline_note(deadline, &path_string));
        let summary = ImageSummary {
            images: 0,
            layers: 0,
            files: 0,
            whiteouts: 0,
            unresolved: Vec::new(),
        };
        return Ok(AnalyzedArtifact {
            path: path_string,
            size_bytes,
            format: image_format.format(),
            objects: Vec::new(),
            package: None,
            wheel: None,
            node: None,
            image: Some(summary),
            notes,
            unresolved: Vec::new(),
            resource_limits,
        });
    }
    let mut resolution = image::resolve(image_format, &contents.members)?;
    notes.extend(resolution.notes.clone());
    let multiple = resolution.images.len() > 1;
    let mut objects: Vec<AnalyzedObject> = Vec::new();
    let mut images_without_elf: Vec<String> = Vec::new();
    for record in &resolution.images {
        if deadline.expired() {
            resource_limits.push(deadline_note(deadline, &record.reference));
            break;
        }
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
        let (image_objects, member_deadline_notes) =
            analyze_elf_members(&inputs, &mut notes, deadline)?;
        if image_objects.is_empty() {
            images_without_elf.push(record.reference.clone());
        }
        objects.extend(image_objects);
        if member_deadline_notes.is_empty() {
            continue;
        }
        resource_limits.extend(member_deadline_notes);
        break;
    }
    for reference in &images_without_elf {
        resolution.unresolved.push(format!(
            "image {reference} resolves no analyzable ELF object"
        ));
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
        size_bytes,
        format: image_format.format(),
        objects,
        package: None,
        wheel: None,
        node: None,
        image: Some(summary),
        notes,
        unresolved: Vec::new(),
        resource_limits,
    })
}

fn analyze_package(
    path: &Path,
    bytes: &[u8],
    format: InputFormat,
    deadline: Deadline,
) -> Result<AnalyzedArtifact> {
    let path_string = path.display().to_string();
    if deadline.expired() {
        let limit_note = deadline_note(deadline, &path_string);
        return Ok(AnalyzedArtifact {
            path: path_string,
            size_bytes: bytes.len() as u64,
            format: format.as_str(),
            objects: Vec::new(),
            package: None,
            wheel: None,
            node: None,
            image: None,
            notes: vec![format!(
                "{} archive was not read because the analysis deadline had already fired",
                format.as_str()
            )],
            unresolved: Vec::new(),
            resource_limits: vec![limit_note],
        });
    }
    let contents = archive::extract(bytes, format, &bare_name(path, format))?;
    if let Some(image_format) = image::detect(&contents.members) {
        return analyze_image(path, image_format, &contents, bytes.len() as u64, deadline);
    }
    let mut notes: Vec<String> = contents.notes.clone();
    let mut unresolved: Vec<String> = Vec::new();
    let mut resource_limits: Vec<String> = Vec::new();
    if contents.incomplete {
        resource_limits.push(format!(
            "{} archive reader omitted content under an explicit read budget; analysis is incomplete",
            format.as_str()
        ));
    }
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
    let (objects, deadline_notes) = analyze_elf_members(&elf_inputs, &mut notes, deadline)?;
    resource_limits.extend(deadline_notes);

    let mut artifact_format = format.as_str();
    let mut wheel = None;
    let mut node = None;
    let dist_info_prefixes = package::dist_info_prefixes(&package_members);
    if dist_info_prefixes.len() > 1 {
        unresolved.push(format!(
            "zip carries multiple dist-info directories ({}); wheel metadata was not evaluated",
            dist_info_prefixes.join(", ")
        ));
    }
    match detect_kind(format, &package_members) {
        Some(PackageKind::Wheel) if dist_info_prefixes.len() == 1 => {
            let declarations = wheel_declarations(
                path,
                &package_members,
                dist_info_prefixes.first().map(String::as_str),
                &mut unresolved,
            )?;
            notes.extend(declarations.notes.clone());
            notes.push(
                "input recognized as a wheel by its .dist-info layout; platform tag and variant metadata were read"
                    .to_string(),
            );
            artifact_format = PackageKind::Wheel.format();
            wheel = Some(declarations);
        }
        Some(PackageKind::Wheel) => {
            notes.push(
                "input has ambiguous wheel dist-info directories; wheel metadata was not evaluated"
                    .to_string(),
            );
        }
        Some(PackageKind::NodePackage) => {
            let metadata_path =
                node_metadata_path(&package_members).unwrap_or_else(|| "package.json".to_string());
            let declarations =
                node_declarations(&package_members, &metadata_path, &mut unresolved)?;
            notes.extend(declarations.notes.clone());
            notes.push(format!(
                "input recognized as a Node package by {metadata_path}; declared cpu/os/libc were read"
            ));
            artifact_format = PackageKind::NodePackage.format();
            node = Some(declarations);
        }
        None => {}
    }

    let elf_member_count = objects.len();
    Ok(AnalyzedArtifact {
        path: path_string,
        size_bytes: bytes.len() as u64,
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
        unresolved,
        resource_limits,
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
            Deadline::disabled(),
        )
        .expect("unsupported input is a note, not an error");
        assert_eq!(artifact.format, "unsupported");
        assert!(artifact.objects.is_empty());
        assert!(artifact.notes.iter().any(|note| note.contains("Phase 8")));
    }

    #[test]
    fn malformed_nested_elf_names_the_member_and_layer() {
        let mut notes = Vec::new();
        let member = ElfMemberInput {
            object_path: "app/bad.elf",
            data: b"\x7fELFnot-a-real-object",
            layer: Some("l1/layer.tar [1/1]".to_string()),
        };
        let error = analyze_elf_members(&[member], &mut notes, Deadline::disabled())
            .expect_err("malformed ELF is rejected");
        let message = error.to_string();
        assert!(message.contains("app/bad.elf"), "message was {message}");
        assert!(
            message.contains("l1/layer.tar [1/1]"),
            "message was {message}"
        );
        assert_eq!(error.exit_code(), 2);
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
