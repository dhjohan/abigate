use std::collections::BTreeMap;

use serde_json::Value;

use crate::archive::{self, ArchiveMember, MemberKind};
use crate::error::{AppError, Result};
use crate::input::{
    MAX_IMAGE_COUNT, MAX_IMAGE_FILES, MAX_IMAGE_LAYERS, MAX_IMAGE_NOTES, MAX_IMAGE_OVERLAY_WORK,
    MAX_IMAGE_TOTAL_BYTES,
};

pub const DOCKER_MANIFEST_MEMBER: &str = "manifest.json";
pub const OCI_LAYOUT_MEMBER: &str = "oci-layout";
pub const OCI_INDEX_MEMBER: &str = "index.json";
const OCI_BLOB_PREFIX: &str = "blobs/sha256/";
const WHITEOUT_PREFIX: &str = ".wh.";
const WHITEOUT_META_PREFIX: &str = ".wh..wh.";
const OPAQUE_MARKER: &str = ".wh..wh..opq";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    Docker,
    Oci,
}

impl ImageFormat {
    #[must_use]
    pub fn format(self) -> &'static str {
        match self {
            ImageFormat::Docker => "docker-image",
            ImageFormat::Oci => "oci-image",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageFile {
    pub path: String,
    pub data: Vec<u8>,
    pub layer: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageRecord {
    pub reference: String,
    pub files: Vec<ImageFile>,
    pub notes: Vec<String>,
    pub unresolved: Vec<String>,
    pub layers: usize,
    pub whiteouts: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageResolution {
    pub format: ImageFormat,
    pub images: Vec<ImageRecord>,
    pub layers: usize,
    pub whiteouts: usize,
    pub notes: Vec<String>,
    pub unresolved: Vec<String>,
    pub accumulated_bytes: u64,
    pub accumulated_files: usize,
    pub note_count: usize,
}

struct LayerRef {
    lookup: String,
    label: String,
}

#[must_use]
pub fn detect(members: &[ArchiveMember]) -> Option<ImageFormat> {
    let has_member = |name: &str| {
        members
            .iter()
            .any(|member| member.path == name && member.kind == MemberKind::Regular)
    };
    if has_member(DOCKER_MANIFEST_MEMBER) && docker_manifest_is_shaped(members) {
        return Some(ImageFormat::Docker);
    }
    if has_member(OCI_LAYOUT_MEMBER) && has_member(OCI_INDEX_MEMBER) && oci_index_is_shaped(members)
    {
        return Some(ImageFormat::Oci);
    }
    None
}

fn docker_manifest_is_shaped(members: &[ArchiveMember]) -> bool {
    let Some(bytes) = member_bytes(members, DOCKER_MANIFEST_MEMBER) else {
        return false;
    };
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|parsed| parsed.as_array().map(|_| ()))
        .is_some()
}

fn oci_index_is_shaped(members: &[ArchiveMember]) -> bool {
    let Some(bytes) = member_bytes(members, OCI_INDEX_MEMBER) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    parsed.get("manifests").and_then(Value::as_array).is_some()
}

fn member_bytes<'a>(members: &'a [ArchiveMember], name: &str) -> Option<&'a [u8]> {
    members
        .iter()
        .find(|member| member.path == name && member.kind == MemberKind::Regular)
        .map(|member| member.data.as_slice())
}

pub fn resolve(format: ImageFormat, members: &[ArchiveMember]) -> Result<ImageResolution> {
    match format {
        ImageFormat::Docker => docker_resolution(members),
        ImageFormat::Oci => oci_resolution(members),
    }
}

fn docker_resolution(members: &[ArchiveMember]) -> Result<ImageResolution> {
    let manifest = member_bytes(members, DOCKER_MANIFEST_MEMBER).ok_or_else(|| {
        AppError::Input("docker image archive has no readable manifest.json member".to_string())
    })?;
    let parsed: Value = serde_json::from_slice(manifest).map_err(|error| {
        AppError::Input(format!(
            "docker image manifest.json is not valid JSON: {error}"
        ))
    })?;
    let entries = parsed.as_array().ok_or_else(|| {
        AppError::Input(
            "docker image manifest.json is not a JSON array of image entries".to_string(),
        )
    })?;
    let mut resolution = empty_resolution(ImageFormat::Docker);
    if entries.is_empty() {
        resolution.unresolved.push(
            "docker image manifest.json is an empty array; no image was analyzed".to_string(),
        );
        return Ok(resolution);
    }
    for entry in entries {
        if resolution.images.len() >= MAX_IMAGE_COUNT {
            resolution.unresolved.push(format!(
                "docker image archive exceeds the {MAX_IMAGE_COUNT}-image cap; later images were not analyzed"
            ));
            break;
        }
        let reference = docker_reference(entry);
        let Some(layers) = entry.get("Layers").and_then(Value::as_array) else {
            resolution.unresolved.push(format!(
                "docker image {reference} declares no Layers array; the image was not analyzed"
            ));
            continue;
        };
        let (refs, skipped) = layer_refs(layers, &reference);
        resolution.unresolved.extend(skipped);
        let record = resolve_image(members, &reference, &refs, MAX_IMAGE_TOTAL_BYTES);
        merge_record(&mut resolution, record);
    }
    Ok(resolution)
}

fn docker_reference(entry: &Value) -> String {
    entry
        .get("RepoTags")
        .and_then(Value::as_array)
        .and_then(|tags| tags.first())
        .and_then(Value::as_str)
        .or_else(|| entry.get("Config").and_then(Value::as_str))
        .unwrap_or("<unnamed docker image>")
        .to_string()
}

fn oci_resolution(members: &[ArchiveMember]) -> Result<ImageResolution> {
    if member_bytes(members, OCI_LAYOUT_MEMBER).is_none() {
        return Err(AppError::Input(
            "oci image archive has no readable oci-layout member".to_string(),
        ));
    }
    let index = member_bytes(members, OCI_INDEX_MEMBER).ok_or_else(|| {
        AppError::Input("oci image archive has no readable index.json member".to_string())
    })?;
    let parsed: Value = serde_json::from_slice(index).map_err(|error| {
        AppError::Input(format!("oci image index.json is not valid JSON: {error}"))
    })?;
    let manifests = parsed
        .get("manifests")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AppError::Input("oci image index.json declares no manifests array".to_string())
        })?;
    let mut resolution = empty_resolution(ImageFormat::Oci);
    let mut selected: Vec<&Value> = Vec::new();
    for entry in manifests {
        let os = entry
            .get("platform")
            .and_then(|platform| platform.get("os"))
            .and_then(Value::as_str);
        let architecture = entry
            .get("platform")
            .and_then(|platform| platform.get("architecture"))
            .and_then(Value::as_str);
        if os == Some("linux") && architecture == Some("amd64") {
            selected.push(entry);
        } else {
            let platform = format!(
                "{}/{}",
                os.unwrap_or("<unknown os>"),
                architecture.unwrap_or("<unknown architecture>")
            );
            resolution.notes.push(format!(
                "oci index manifest for {platform} was not analyzed; Phase 8 analyzes linux/amd64 manifests only"
            ));
        }
    }
    if selected.is_empty() {
        resolution.unresolved.push(
            "oci index.json declares no manifest for linux/amd64; no image was analyzed"
                .to_string(),
        );
        return Ok(resolution);
    }
    for entry in selected {
        if resolution.images.len() >= MAX_IMAGE_COUNT {
            resolution.unresolved.push(format!(
                "oci image archive exceeds the {MAX_IMAGE_COUNT}-image cap; later images were not analyzed"
            ));
            break;
        }
        let digest = entry.get("digest").and_then(Value::as_str);
        let Some(digest) = digest else {
            resolution.unresolved.push(
                "oci index manifest entry declares no digest; it was not analyzed".to_string(),
            );
            continue;
        };
        let Some((_, bytes)) = oci_blob(members, digest) else {
            resolution.unresolved.push(format!(
                "oci manifest blob {digest} referenced by index.json is not present in the archive"
            ));
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<Value>(bytes) else {
            resolution.unresolved.push(format!(
                "oci manifest blob {digest} is not valid JSON; the image was not analyzed"
            ));
            continue;
        };
        if manifest.get("manifests").is_some() {
            resolution.unresolved.push(format!(
                "oci manifest {digest} is a nested image index; nested indexes are not analyzed"
            ));
            continue;
        }
        let reference = entry
            .get("annotations")
            .and_then(|annotations| annotations.get("org.opencontainers.image.ref.name"))
            .and_then(Value::as_str)
            .unwrap_or(digest)
            .to_string();
        let Some(layers) = manifest.get("layers").and_then(Value::as_array) else {
            resolution.unresolved.push(format!(
                "oci manifest {digest} declares no layers array; the image was not analyzed"
            ));
            continue;
        };
        let (refs, skipped) = oci_layer_refs(layers, &reference);
        resolution.unresolved.extend(skipped);
        let record = resolve_image(members, &reference, &refs, MAX_IMAGE_TOTAL_BYTES);
        merge_record(&mut resolution, record);
    }
    Ok(resolution)
}

fn oci_layer_refs(layers: &[Value], reference: &str) -> (Vec<LayerRef>, Vec<String>) {
    let mut refs = Vec::new();
    let mut skipped = Vec::new();
    for (index, layer) in layers.iter().enumerate() {
        if refs.len() >= MAX_IMAGE_LAYERS {
            skipped.push(format!(
                "image {reference} exceeds the {MAX_IMAGE_LAYERS}-layer cap at layer entry {}; later layer entries were not applied",
                index + 1
            ));
            break;
        }
        let Some(digest) = layer.get("digest").and_then(Value::as_str) else {
            skipped.push(format!(
                "image {reference} layer entry {} declares no digest; it was not applied",
                index + 1
            ));
            continue;
        };
        let Some(lookup) = oci_blob_path(digest) else {
            skipped.push(format!(
                "image {reference} layer entry {} declares digest {digest}, which is not a supported sha256 digest; it was not applied",
                index + 1
            ));
            continue;
        };
        refs.push(LayerRef {
            lookup,
            label: format!("{digest} [{}/{}]", index + 1, layers.len()),
        });
    }
    (refs, skipped)
}

fn layer_refs(layers: &[Value], reference: &str) -> (Vec<LayerRef>, Vec<String>) {
    let mut refs = Vec::new();
    let mut skipped = Vec::new();
    for (index, layer) in layers.iter().enumerate() {
        if refs.len() >= MAX_IMAGE_LAYERS {
            skipped.push(format!(
                "image {reference} exceeds the {MAX_IMAGE_LAYERS}-layer cap at layer entry {}; later layer entries were not applied",
                index + 1
            ));
            break;
        }
        let Some(path) = layer.as_str() else {
            skipped.push(format!(
                "image {reference} layer entry {} is not a string path; it was not applied",
                index + 1
            ));
            continue;
        };
        refs.push(LayerRef {
            lookup: path.to_string(),
            label: format!("{path} [{}/{}]", index + 1, layers.len()),
        });
    }
    (refs, skipped)
}

#[must_use]
pub fn oci_blob_path(digest: &str) -> Option<String> {
    let hex = digest.strip_prefix("sha256:")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    Some(format!("{OCI_BLOB_PREFIX}{hex}"))
}

fn oci_blob<'a>(members: &'a [ArchiveMember], digest: &str) -> Option<(String, &'a [u8])> {
    let path = oci_blob_path(digest)?;
    let bytes = member_bytes(members, &path)?;
    Some((path, bytes))
}

fn empty_resolution(format: ImageFormat) -> ImageResolution {
    ImageResolution {
        format,
        images: Vec::new(),
        layers: 0,
        whiteouts: 0,
        notes: Vec::new(),
        unresolved: Vec::new(),
        accumulated_bytes: 0,
        accumulated_files: 0,
        note_count: 0,
    }
}

fn record_bytes(record: &ImageRecord) -> u64 {
    record.files.iter().fold(0u64, |total, file| {
        total.saturating_add(file.data.len() as u64)
    })
}

fn merge_record(resolution: &mut ImageResolution, record: ImageRecord) {
    resolution.layers += record.layers;
    resolution.whiteouts += record.whiteouts;
    let record_bytes = record_bytes(&record);
    let next_bytes = resolution.accumulated_bytes.checked_add(record_bytes);
    let next_files = resolution.accumulated_files.checked_add(record.files.len());
    let within_budget = next_bytes.is_some_and(|bytes| bytes <= MAX_IMAGE_TOTAL_BYTES)
        && next_files.is_some_and(|files| files <= MAX_IMAGE_FILES);
    if within_budget {
        resolution.accumulated_bytes = next_bytes.unwrap_or(u64::MAX);
        resolution.accumulated_files = next_files.unwrap_or(usize::MAX);
    } else {
        resolution.unresolved.push(format!(
            "image {} exceeds the aggregate image resource cap ({} bytes, {} files); it was not retained",
            record.reference, MAX_IMAGE_TOTAL_BYTES, MAX_IMAGE_FILES
        ));
    }
    let remaining_notes = MAX_IMAGE_NOTES.saturating_sub(resolution.note_count);
    let keep = remaining_notes.min(record.notes.len());
    resolution
        .notes
        .extend(record.notes.iter().take(keep).cloned());
    resolution.note_count = resolution.note_count.saturating_add(record.notes.len());
    if keep < record.notes.len() {
        resolution.unresolved.push(
            "image resolution exceeded the coverage-note cap; later notes were not retained"
                .to_string(),
        );
    }
    resolution
        .unresolved
        .extend(record.unresolved.iter().cloned());
    if within_budget {
        resolution.images.push(record);
    }
}

fn resolve_image(
    members: &[ArchiveMember],
    reference: &str,
    refs: &[LayerRef],
    byte_cap: u64,
) -> ImageRecord {
    let mut state: BTreeMap<String, ImageFile> = BTreeMap::new();
    let mut record = ImageRecord {
        reference: reference.to_string(),
        files: Vec::new(),
        notes: Vec::new(),
        unresolved: Vec::new(),
        layers: 0,
        whiteouts: 0,
    };
    let mut total_bytes: u64 = 0;
    let mut overlay_work: u64 = 0;
    'image_layers: for (index, layer) in refs.iter().enumerate() {
        if index >= MAX_IMAGE_LAYERS {
            record.unresolved.push(format!(
                "image {reference} exceeds the {MAX_IMAGE_LAYERS}-layer cap at layer {}; remaining layers were not applied",
                index + 1
            ));
            break;
        }
        let Some(bytes) = member_bytes(members, &layer.lookup) else {
            record.unresolved.push(format!(
                "image {reference} layer {} is not present in the archive; the layer was not applied",
                layer.lookup
            ));
            continue;
        };
        let contents = match load_layer_tar(&layer.label, bytes) {
            Ok(contents) => contents,
            Err(error) => {
                record.unresolved.push(format!(
                    "image {reference} layer {} could not be parsed as a tar stream: {error}",
                    layer.lookup
                ));
                continue;
            }
        };
        record.layers += 1;
        for note in &contents.notes {
            record.notes.push(format!("layer {}: {note}", layer.label));
        }
        if contents.incomplete {
            record.unresolved.push(format!(
                "image {reference} layer {} is incomplete: its tar stream hit a read budget and some of its members were not applied",
                layer.label
            ));
        }
        for member in &contents.members {
            if member.kind != MemberKind::Regular {
                let skip_reason = member.skip_reason.as_deref().unwrap_or("not extracted");
                record.notes.push(format!(
                    "layer {} member {} was not applied: {}",
                    layer.label, member.path, skip_reason
                ));
                if skip_reason == "directory entry" {
                    if let Some(existing) = state.get(&member.path) {
                        if existing.layer != layer.label {
                            if let Some(removed) = state.remove(&member.path) {
                                total_bytes = total_bytes.saturating_sub(removed.data.len() as u64);
                            }
                            record.unresolved.push(format!(
                                "layer {} replaces lower-layer file {} with a directory; filesystem type resolution is incomplete",
                                layer.label, member.path
                            ));
                        }
                    }
                    continue;
                }
                record.unresolved.push(format!(
                    "layer {} member {} is a {} and is not modeled by image resolution",
                    layer.label, member.path, skip_reason
                ));
                continue;
            }
            let Some(path) = crate::archive::normalize_member_path(&member.path) else {
                record.notes.push(format!(
                    "layer {} member {} has an unsafe path and was not applied",
                    layer.label, member.path
                ));
                continue;
            };
            if let Some(existing) = state.get(&path) {
                if existing.layer == layer.label {
                    record.unresolved.push(format!(
                        "layer {} carries duplicate path {path}; OCI layer changesets must not repeat a filesystem path",
                        layer.label
                    ));
                    continue;
                }
            }
            if !charge_overlay_work(&mut overlay_work, state.len()) {
                record.unresolved.push(format!(
                    "image {reference} overlay resolution exceeds the {MAX_IMAGE_OVERLAY_WORK}-operation cap; later layers were not applied"
                ));
                break 'image_layers;
            }
            if let Some(conflict) = same_layer_descendant(&state, &path, &layer.label) {
                record.unresolved.push(format!(
                    "layer {} carries conflicting file and directory entries below {path}; {conflict} is not a valid final-filesystem path",
                    layer.label
                ));
                continue;
            }
            let Some(name) = path.rsplit('/').next() else {
                continue;
            };
            let directory = match path.rfind('/') {
                Some(position) => path.get(..position).unwrap_or(""),
                None => "",
            };
            if name == OPAQUE_MARKER {
                if !charge_overlay_work(&mut overlay_work, state.len()) {
                    record.unresolved.push(format!(
                        "image {reference} overlay resolution exceeds the {MAX_IMAGE_OVERLAY_WORK}-operation cap; later layers were not applied"
                    ));
                    break 'image_layers;
                }
                let removed = remove_tree(&mut state, directory, &layer.label);
                record.whiteouts += 1;
                total_bytes = total_bytes.saturating_sub(removed.bytes);
                record.notes.push(format!(
                    "layer {} applies an opaque directory marker; {} lower-layer member(s) were removed",
                    layer.label, removed.entries
                ));
                continue;
            }
            if name.starts_with(WHITEOUT_META_PREFIX) {
                record.notes.push(format!(
                    "layer {} carries whiteout bookkeeping member; it was ignored",
                    layer.label
                ));
                continue;
            }
            if let Some(target_name) = name.strip_prefix(WHITEOUT_PREFIX) {
                if target_name.is_empty() {
                    record.unresolved.push(format!(
                        "layer {} carries an invalid bare .wh. marker; it was not applied",
                        layer.label
                    ));
                    continue;
                }
                let target = if directory.is_empty() {
                    target_name.to_string()
                } else {
                    format!("{directory}/{target_name}")
                };
                if !charge_overlay_work(&mut overlay_work, state.len()) {
                    record.unresolved.push(format!(
                        "image {reference} overlay resolution exceeds the {MAX_IMAGE_OVERLAY_WORK}-operation cap; later layers were not applied"
                    ));
                    break 'image_layers;
                }
                let removed = remove_tree(&mut state, &target, &layer.label);
                record.whiteouts += 1;
                total_bytes = total_bytes.saturating_sub(removed.bytes);
                record.notes.push(format!(
                    "layer {} applies a whiteout marker; {} lower-layer member(s) were removed",
                    layer.label, removed.entries
                ));
                continue;
            }
            let incoming = u64::try_from(member.data.len()).unwrap_or(u64::MAX);
            if !charge_overlay_work(&mut overlay_work, state.len()) {
                record.unresolved.push(format!(
                    "image {reference} overlay resolution exceeds the {MAX_IMAGE_OVERLAY_WORK}-operation cap; later layers were not applied"
                ));
                break 'image_layers;
            }
            let ancestors = ancestor_file_paths(&state, &path);
            if let Some(ancestor) = ancestors
                .iter()
                .find(|ancestor| state.get(*ancestor).is_some_and(|f| f.layer == layer.label))
            {
                record.unresolved.push(format!(
                    "layer {} carries conflicting file and directory entries at {path}; {ancestor} is a file in the same layer and cannot be its directory",
                    layer.label
                ));
                continue;
            }
            let removed_ancestors = remove_ancestor_files(&mut state, &ancestors, &layer.label);
            if removed_ancestors.entries > 0 {
                total_bytes = total_bytes.saturating_sub(removed_ancestors.bytes);
                record.notes.push(format!(
                    "layer {} replaces a lower-layer file at {} with a directory; {} lower-layer member(s) were removed",
                    layer.label,
                    ancestors.join(", "),
                    removed_ancestors.entries
                ));
                record.unresolved.push(format!(
                    "layer {} replaces a lower-layer file at {}; filesystem type resolution is incomplete",
                    layer.label,
                    ancestors.join(", ")
                ));
            }
            let removed_descendants = remove_descendants(&mut state, &path, &layer.label);
            if removed_descendants.entries > 0 {
                total_bytes = total_bytes.saturating_sub(removed_descendants.bytes);
                record.notes.push(format!(
                    "layer {} replaces a lower-layer directory at {path}; {} lower-layer member(s) were removed",
                    layer.label, removed_descendants.entries
                ));
                record.unresolved.push(format!(
                    "layer {} replaces a lower-layer directory at {path}; filesystem type resolution is incomplete",
                    layer.label
                ));
            }
            let replaced = state.get(&path).map_or(0, |file| file.data.len() as u64);
            if total_bytes
                .saturating_sub(replaced)
                .saturating_add(incoming)
                > byte_cap
            {
                record.unresolved.push(format!(
                    "image {reference} final filesystem exceeds the {byte_cap}-byte cap at {path}; later layers were not applied"
                ));
                break 'image_layers;
            }
            total_bytes = total_bytes
                .saturating_sub(replaced)
                .saturating_add(incoming);
            state.insert(
                path.clone(),
                ImageFile {
                    path,
                    data: member.data.clone(),
                    layer: layer.label.clone(),
                },
            );
        }
    }
    record.files = state.into_values().collect();
    record
}

struct RemovedTree {
    entries: usize,
    bytes: u64,
}

fn charge_overlay_work(work: &mut u64, scanned: usize) -> bool {
    *work = work.saturating_add(u64::try_from(scanned).unwrap_or(u64::MAX));
    *work <= MAX_IMAGE_OVERLAY_WORK
}

fn remove_tree(
    state: &mut BTreeMap<String, ImageFile>,
    directory: &str,
    current_layer: &str,
) -> RemovedTree {
    let prefix = if directory.is_empty() {
        String::new()
    } else {
        format!("{directory}/")
    };
    let victims: Vec<String> = state
        .iter()
        .filter(|(path, file)| {
            file.layer != current_layer
                && if directory.is_empty() {
                    true
                } else {
                    path.as_str() == directory || path.starts_with(&prefix)
                }
        })
        .map(|(path, _)| path.clone())
        .collect();
    let mut removed = RemovedTree {
        entries: 0,
        bytes: 0,
    };
    for path in victims {
        if let Some(file) = state.remove(&path) {
            removed.entries += 1;
            removed.bytes = removed.bytes.saturating_add(file.data.len() as u64);
        }
    }
    removed
}

fn ancestor_file_paths(state: &BTreeMap<String, ImageFile>, path: &str) -> Vec<String> {
    let mut ancestors = Vec::new();
    for (position, _) in path.match_indices('/') {
        if let Some(ancestor) = path.get(..position) {
            if state.contains_key(ancestor) {
                ancestors.push(ancestor.to_string());
            }
        }
    }
    ancestors
}

fn remove_ancestor_files(
    state: &mut BTreeMap<String, ImageFile>,
    ancestors: &[String],
    current_layer: &str,
) -> RemovedTree {
    let victims: Vec<String> = ancestors
        .iter()
        .filter(|ancestor| {
            state
                .get(*ancestor)
                .is_some_and(|file| file.layer != current_layer)
        })
        .cloned()
        .collect();
    let mut removed = RemovedTree {
        entries: 0,
        bytes: 0,
    };
    for path in victims {
        if let Some(file) = state.remove(&path) {
            removed.entries += 1;
            removed.bytes = removed.bytes.saturating_add(file.data.len() as u64);
        }
    }
    removed
}

fn same_layer_descendant(
    state: &BTreeMap<String, ImageFile>,
    path: &str,
    current_layer: &str,
) -> Option<String> {
    let prefix = format!("{path}/");
    state
        .iter()
        .find(|(candidate, file)| file.layer == current_layer && candidate.starts_with(&prefix))
        .map(|(candidate, _)| candidate.clone())
}

fn remove_descendants(
    state: &mut BTreeMap<String, ImageFile>,
    directory: &str,
    current_layer: &str,
) -> RemovedTree {
    let prefix = format!("{directory}/");
    let victims: Vec<String> = state
        .iter()
        .filter(|(path, file)| file.layer != current_layer && path.starts_with(&prefix))
        .map(|(path, _)| path.clone())
        .collect();
    let mut removed = RemovedTree {
        entries: 0,
        bytes: 0,
    };
    for path in victims {
        if let Some(file) = state.remove(&path) {
            removed.entries += 1;
            removed.bytes = removed.bytes.saturating_add(file.data.len() as u64);
        }
    }
    removed
}

fn load_layer_tar(label: &str, bytes: &[u8]) -> Result<archive::ArchiveContents> {
    archive::load_layer_tar(label, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(path: &str, data: &[u8]) -> ArchiveMember {
        ArchiveMember {
            path: path.to_string(),
            kind: MemberKind::Regular,
            data: data.to_vec(),
            skip_reason: None,
        }
    }

    fn tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        const BLOCK: usize = 512;
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut header = vec![0u8; BLOCK];
            let name_bytes = name.as_bytes();
            let end = name_bytes.len().min(100);
            header
                .get_mut(0..end)
                .expect("name fits")
                .copy_from_slice(name_bytes.get(..end).expect("name slice"));
            let size_text = format!("{:o}", data.len());
            let size_start = 124usize;
            let size_end = size_start + size_text.len();
            header
                .get_mut(size_start..size_end)
                .expect("size field fits")
                .copy_from_slice(size_text.as_bytes());
            header[156] = b'0';
            header
                .get_mut(257..263)
                .expect("magic fits")
                .copy_from_slice(b"ustar\0");
            header
                .get_mut(148..156)
                .expect("checksum fits")
                .copy_from_slice(b"        ");
            let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
            let digits = format!("{checksum:o}");
            let keep = digits.len().min(6);
            let start = 6 - keep;
            let mut field = [b'0'; 8];
            field
                .get_mut(start..6)
                .expect("checksum digits fit")
                .copy_from_slice(
                    digits
                        .as_bytes()
                        .get(digits.len() - keep..)
                        .expect("digits"),
                );
            field[6] = 0;
            field[7] = b' ';
            header
                .get_mut(148..156)
                .expect("checksum fits")
                .copy_from_slice(&field);
            out.extend(header);
            out.extend_from_slice(data);
            let remainder = data.len() % BLOCK;
            if remainder != 0 {
                out.extend(std::iter::repeat_n(0u8, BLOCK - remainder));
            }
        }
        out.extend(std::iter::repeat_n(0u8, BLOCK * 2));
        out
    }

    fn docker_members(entries: &[(&str, &[u8])], layers: &[&str]) -> Vec<ArchiveMember> {
        let manifest = format!(
            r#"[{{"Config": "cfg.json", "RepoTags": ["demo:1.0"], "Layers": {}}}]"#,
            serde_json::to_string(layers).expect("layers serialize")
        );
        let mut members = vec![member("manifest.json", manifest.as_bytes())];
        for (path, data) in entries {
            members.push(member(path, data));
        }
        members
    }

    #[test]
    fn detect_prefers_a_docker_manifest_over_an_oci_layout() {
        let mut members = docker_members(
            &[("l1/layer.tar", &tar_bytes(&[("app/x", b"x")]))],
            &["l1/layer.tar"],
        );
        members.push(member("oci-layout", br#"{"imageLayoutVersion": "1.0.0"}"#));
        members.push(member("index.json", br#"{"manifests": []}"#));
        assert_eq!(detect(&members), Some(ImageFormat::Docker));
    }

    #[test]
    fn detect_ignores_a_manifest_json_that_is_not_a_docker_manifest() {
        let members = vec![member("manifest.json", br#"{"name": "chrome-extension"}"#)];
        assert_eq!(detect(&members), None);
    }

    #[test]
    fn detects_an_oci_layout() {
        let members = vec![
            member("oci-layout", br#"{"imageLayoutVersion": "1.0.0"}"#),
            member("index.json", br#"{"schemaVersion": 2, "manifests": []}"#),
        ];
        assert_eq!(detect(&members), Some(ImageFormat::Oci));
    }

    #[test]
    fn whiteout_removes_the_named_lower_layer_file() {
        let layer_one = tar_bytes(&[
            ("usr/lib/libstage.so.1", b"stage"),
            ("usr/lib/libkeep.so.1", b"keep"),
        ]);
        let layer_two = tar_bytes(&[("usr/lib/.wh.libstage.so.1", b"")]);
        let members = docker_members(
            &[("l1/layer.tar", &layer_one), ("l2/layer.tar", &layer_two)],
            &["l1/layer.tar", "l2/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert_eq!(resolution.images.len(), 1);
        let files: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(files, ["usr/lib/libkeep.so.1"]);
        assert_eq!(resolution.whiteouts, 1);
        assert_eq!(resolution.unresolved, [] as [String; 0]);
    }

    #[test]
    fn whiteout_in_the_same_layer_does_not_remove_that_layer_file() {
        let layer = tar_bytes(&[
            ("usr/lib/libnew.so.1", b"new"),
            ("usr/lib/.wh.libnew.so.1", b""),
            ("usr/lib/libold.so.1", b"old"),
        ]);
        let members = docker_members(&[("l1/layer.tar", &layer)], &["l1/layer.tar"]);
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let files: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(
            files,
            ["usr/lib/libnew.so.1", "usr/lib/libold.so.1"],
            "a whiteout only hides strictly lower layers"
        );
    }

    #[test]
    fn opaque_marker_after_siblings_still_removes_only_lower_layers() {
        let layer_one = tar_bytes(&[("usr/lib/libold.so.1", b"old")]);
        let layer_two = tar_bytes(&[
            ("usr/lib/libnew.so.1", b"new"),
            ("usr/lib/.wh..wh..opq", b""),
        ]);
        let members = docker_members(
            &[("l1/layer.tar", &layer_one), ("l2/layer.tar", &layer_two)],
            &["l1/layer.tar", "l2/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let files: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(
            files,
            ["usr/lib/libnew.so.1"],
            "the opaque marker removes lower layers regardless of tar order"
        );
    }

    #[test]
    fn whiteout_bookkeeping_members_are_ignored() {
        let layer_two = tar_bytes(&[("usr/lib/.wh..wh.plnk", b"")]);
        let members = docker_members(
            &[
                (
                    "l1/layer.tar",
                    &tar_bytes(&[("usr/lib/libkeep.so.1", b"keep")]),
                ),
                ("l2/layer.tar", &layer_two),
            ],
            &["l1/layer.tar", "l2/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let files: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(files, ["usr/lib/libkeep.so.1"]);
        assert_eq!(
            resolution.whiteouts, 0,
            "bookkeeping markers are not whiteouts"
        );
    }

    #[test]
    fn whiteout_of_a_directory_removes_the_whole_subtree() {
        let layer_one = tar_bytes(&[
            ("usr/lib/widget/libcore.so.1", b"core"),
            ("usr/lib/widget/libaux.so.1", b"aux"),
            ("usr/lib/libkeep.so.1", b"keep"),
        ]);
        let layer_two = tar_bytes(&[("usr/lib/.wh.widget", b"")]);
        let members = docker_members(
            &[("l1/layer.tar", &layer_one), ("l2/layer.tar", &layer_two)],
            &["l1/layer.tar", "l2/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let files: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(files, ["usr/lib/libkeep.so.1"]);
        assert_eq!(resolution.whiteouts, 1);
    }

    #[test]
    fn opaque_directory_marker_removes_every_lower_layer_member_below_it() {
        let layer_one = tar_bytes(&[
            ("usr/lib/libone.so.1", b"one"),
            ("usr/lib/libtwo.so.1", b"two"),
            ("app/tool", b"tool"),
        ]);
        let layer_two = tar_bytes(&[
            ("usr/lib/.wh..wh..opq", b""),
            ("usr/lib/libthree.so.1", b"three"),
        ]);
        let members = docker_members(
            &[("l1/layer.tar", &layer_one), ("l2/layer.tar", &layer_two)],
            &["l1/layer.tar", "l2/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let files: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(files, ["app/tool", "usr/lib/libthree.so.1"]);
        assert_eq!(resolution.whiteouts, 1);
    }

    #[test]
    fn upper_regular_file_hides_lower_layer_directory_contents() {
        let layer_one = tar_bytes(&[("app/a/b", b"hidden")]);
        let layer_two = tar_bytes(&[("app/a", b"visible")]);
        let members = docker_members(
            &[("l1/layer.tar", &layer_one), ("l2/layer.tar", &layer_two)],
            &["l1/layer.tar", "l2/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let paths: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(paths, ["app/a"]);
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("directory")));
    }

    #[test]
    fn upper_file_below_a_lower_layer_file_replaces_the_ancestor() {
        let layer_one = tar_bytes(&[("app/x", b"lower")]);
        let layer_two = tar_bytes(&[("app/x/y", b"upper")]);
        let members = docker_members(
            &[("l1/layer.tar", &layer_one), ("l2/layer.tar", &layer_two)],
            &["l1/layer.tar", "l2/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let paths: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(paths, ["app/x/y"]);
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("lower-layer file")));
    }

    #[test]
    fn same_layer_file_below_a_file_is_rejected() {
        let layer = tar_bytes(&[("app/a", b"first"), ("app/a/b", b"second")]);
        let members = docker_members(&[("l1/layer.tar", &layer)], &["l1/layer.tar"]);
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let paths: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(paths, ["app/a"]);
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("cannot be its directory")));
    }

    #[test]
    fn duplicate_same_layer_path_is_rejected() {
        let layer = tar_bytes(&[("app/dup", b"first"), ("app/dup", b"second")]);
        let members = docker_members(&[("l1/layer.tar", &layer)], &["l1/layer.tar"]);
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert_eq!(resolution.images[0].files.len(), 1);
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("duplicate path")));
    }

    #[test]
    fn compressed_bare_elf_layer_is_not_a_valid_layer_changeset() {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder
            .write_all(b"\x7fELFnot-a-real-tar-layer")
            .expect("compress bare ELF");
        let layer = encoder.finish().expect("finish gzip stream");
        let members = docker_members(&[("l1/layer.tar", &layer)], &["l1/layer.tar"]);
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert_eq!(resolution.images[0].files, [] as [ImageFile; 0]);
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("bare ELF object")));
    }

    #[test]
    fn later_layers_override_with_topmost_provenance() {
        let layer_one = tar_bytes(&[("app/server", b"first")]);
        let layer_two = tar_bytes(&[("app/server", b"second")]);
        let members = docker_members(
            &[("l1/layer.tar", &layer_one), ("l2/layer.tar", &layer_two)],
            &["l1/layer.tar", "l2/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let file = resolution.images[0].files.first().expect("surviving file");
        assert_eq!(file.data, b"second");
        assert_eq!(file.layer, "l2/layer.tar [2/2]");
    }

    #[test]
    fn missing_layer_is_unresolved_not_silently_empty() {
        let members = docker_members(
            &[("l1/layer.tar", &tar_bytes(&[("app/x", b"x")]))],
            &["l1/layer.tar", "absent/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert_eq!(resolution.unresolved.len(), 1);
        assert!(resolution.unresolved[0].contains("absent/layer.tar"));
    }

    #[test]
    fn docker_manifest_without_a_layers_array_is_unresolved() {
        let members = vec![member(
            "manifest.json",
            br#"[{"Config": "cfg.json", "RepoTags": ["demo:1.0"]}]"#,
        )];
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert_eq!(resolution.images, [] as [ImageRecord; 0]);
        assert_eq!(resolution.unresolved.len(), 1);
    }

    #[test]
    fn empty_docker_manifest_is_unresolved_not_silently_empty() {
        let members = vec![member("manifest.json", b"[]")];
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert_eq!(resolution.images, [] as [ImageRecord; 0]);
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("empty array")));
    }

    #[test]
    fn layer_count_cap_is_unresolved_and_stops_early() {
        let mut layers = Vec::new();
        for index in 0..MAX_IMAGE_LAYERS + 4 {
            layers.push(Value::String(format!("absent/layer{index}.tar")));
        }
        let manifest = format!(
            r#"[{{"Config": "cfg.json", "Layers": {}}}]"#,
            serde_json::to_string(&layers).expect("layers serialize")
        );
        let members = vec![member("manifest.json", manifest.as_bytes())];
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("layer cap")));
    }

    #[test]
    fn unsafe_layer_member_paths_are_noted_and_not_applied() {
        let layer = tar_bytes(&[
            ("../escape.so.1", b"bad"),
            ("usr/lib/libkeep.so.1", b"good"),
        ]);
        let members = docker_members(&[("l1/layer.tar", &layer)], &["l1/layer.tar"]);
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let paths: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(paths, ["usr/lib/libkeep.so.1"]);
        assert!(resolution.images[0]
            .notes
            .iter()
            .any(|note| note.contains("unsafe")));
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("unsafe member path")));
    }

    #[test]
    fn bare_whiteout_marker_is_rejected_instead_of_clearing_the_image() {
        let layer_one = tar_bytes(&[("usr/lib/libkeep.so.1", b"keep")]);
        let layer_two = tar_bytes(&[(".wh.", b"")]);
        let members = docker_members(
            &[("l1/layer.tar", &layer_one), ("l2/layer.tar", &layer_two)],
            &["l1/layer.tar", "l2/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        let files: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(files, ["usr/lib/libkeep.so.1"]);
        assert_eq!(resolution.whiteouts, 0);
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("bare .wh. marker")));
    }

    #[test]
    fn non_string_docker_layer_entry_is_unresolved_not_dropped() {
        let members = vec![member(
            "manifest.json",
            br#"[{"Config": "cfg.json", "RepoTags": ["demo:1.0"], "Layers": ["l1/layer.tar", 42]}]"#,
        )];
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("not a string path")));
    }

    #[test]
    fn unsupported_oci_layer_digest_is_unresolved_not_dropped() {
        let index = format!(
            r#"{{"schemaVersion": 2, "manifests": [{{"digest": "sha256:{}", "platform": {{"architecture": "amd64", "os": "linux"}}}}]}}"#,
            "c".repeat(64)
        );
        let manifest = r#"{"schemaVersion": 2, "layers": [{"digest": "sha512:abcd", "size": 1}]}"#;
        let members = vec![
            member("oci-layout", br#"{"imageLayoutVersion": "1.0.0"}"#),
            member("index.json", index.as_bytes()),
            member(
                &format!("blobs/sha256/{}", "c".repeat(64)),
                manifest.as_bytes(),
            ),
        ];
        let resolution = resolve(ImageFormat::Oci, &members).expect("oci resolves");
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("not a supported sha256 digest")));
    }

    #[test]
    fn a_layer_that_is_not_a_tar_stream_is_unresolved() {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder
            .write_all(b"plain text, not a tar")
            .expect("compress text");
        let gz = encoder.finish().expect("finish gzip stream");
        let members = docker_members(&[("l1/layer.tar", &gz)], &["l1/layer.tar"]);
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("incomplete")));
        assert_eq!(resolution.images[0].files, [] as [ImageFile; 0]);
    }

    #[test]
    fn byte_cap_stops_after_the_layer_that_exceeds_it() {
        let first = tar_bytes(&[("app/one", b"one")]);
        let second = tar_bytes(&[("app/two", &[b't'; 32])]);
        let third = tar_bytes(&[("app/three", b"three")]);
        let members = vec![
            member("l1/layer.tar", &first),
            member("l2/layer.tar", &second),
            member("l3/layer.tar", &third),
        ];
        let refs = vec![
            LayerRef {
                lookup: "l1/layer.tar".to_string(),
                label: "l1/layer.tar [1/3]".to_string(),
            },
            LayerRef {
                lookup: "l2/layer.tar".to_string(),
                label: "l2/layer.tar [2/3]".to_string(),
            },
            LayerRef {
                lookup: "l3/layer.tar".to_string(),
                label: "l3/layer.tar [3/3]".to_string(),
            },
        ];
        let record = resolve_image(&members, "demo:1.0", &refs, 32);
        let paths: Vec<&str> = record.files.iter().map(|file| file.path.as_str()).collect();
        assert_eq!(paths, ["app/one"]);
        assert!(record
            .unresolved
            .iter()
            .any(|reason| reason.contains("byte cap")));
        assert!(!paths.contains(&"app/three"));
    }

    #[test]
    fn byte_cap_marks_the_image_unresolved() {
        let layer = tar_bytes(&[("big.bin", &[7u8; 16])]);
        let members = vec![member("l1/layer.tar", &layer)];
        let refs = vec![LayerRef {
            lookup: "l1/layer.tar".to_string(),
            label: "l1/layer.tar [1/1]".to_string(),
        }];
        let record = resolve_image(&members, "demo:1.0", &refs, 8);
        assert!(record
            .unresolved
            .iter()
            .any(|reason| reason.contains("byte cap")));
        assert_eq!(record.files, [] as [ImageFile; 0]);
    }

    #[test]
    fn applied_layer_count_reflects_only_layers_that_were_applied() {
        let members = docker_members(
            &[("l1/layer.tar", &tar_bytes(&[("app/x", b"x")]))],
            &["l1/layer.tar", "absent/layer.tar"],
        );
        let resolution = resolve(ImageFormat::Docker, &members).expect("docker resolves");
        assert_eq!(resolution.layers, 1);
        assert_eq!(resolution.unresolved.len(), 1);
    }

    #[test]
    fn docker_manifest_that_is_not_json_is_a_controlled_error() {
        let members = vec![member("manifest.json", b"not json at all\n")];
        let error = resolve(ImageFormat::Docker, &members).expect_err("invalid json is rejected");
        assert!(error.to_string().contains("manifest.json"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn oci_blob_paths_require_a_sha256_digest() {
        assert_eq!(
            oci_blob_path(&format!("sha256:{}", "a".repeat(64))).as_deref(),
            Some("blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(oci_blob_path("sha256:abcd"), None);
        assert_eq!(oci_blob_path("sha512:abcd"), None);
        assert_eq!(oci_blob_path("sha256:zzzz"), None);
        let uppercase = format!("sha256:{}", "A".repeat(64));
        assert_eq!(oci_blob_path(&uppercase), None);
        assert_eq!(oci_blob_path("abcd"), None);
    }

    #[test]
    fn oci_layout_resolves_linux_amd64_and_skips_other_platforms() {
        let layer = tar_bytes(&[("app/server", b"server")]);
        let layer_digest = format!("sha256:{}", "a".repeat(64));
        let config_digest = format!("sha256:{}", "b".repeat(64));
        let manifest = format!(
            r#"{{"schemaVersion": 2, "layers": [{{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": "{layer_digest}", "size": {}}}], "config": {{"digest": "{config_digest}"}}}}"#,
            layer.len()
        );
        let manifest_digest = format!("sha256:{}", "c".repeat(64));
        let index = format!(
            r#"{{"schemaVersion": 2, "manifests": [{{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "{manifest_digest}", "platform": {{"architecture": "amd64", "os": "linux"}}}}, {{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:{}", "platform": {{"architecture": "arm64", "os": "linux"}}}}]}}"#,
            "d".repeat(64)
        );
        let members = vec![
            member("oci-layout", br#"{"imageLayoutVersion": "1.0.0"}"#),
            member("index.json", index.as_bytes()),
            member(
                &format!("blobs/sha256/{}", "c".repeat(64)),
                manifest.as_bytes(),
            ),
            member(&format!("blobs/sha256/{}", "a".repeat(64)), &layer),
        ];
        let resolution = resolve(ImageFormat::Oci, &members).expect("oci resolves");
        assert_eq!(resolution.images.len(), 1);
        let files: Vec<&str> = resolution.images[0]
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(files, ["app/server"]);
        assert!(resolution
            .notes
            .iter()
            .any(|note| note.contains("linux/arm64")));
        assert_eq!(
            resolution.images[0].files[0].layer,
            format!("{layer_digest} [1/1]")
        );
    }

    #[test]
    fn oci_index_without_linux_amd64_is_unresolved() {
        let index = format!(
            r#"{{"schemaVersion": 2, "manifests": [{{"digest": "sha256:{}", "platform": {{"architecture": "arm64", "os": "linux"}}}}]}}"#,
            "a".repeat(64)
        );
        let members = vec![
            member("oci-layout", br#"{"imageLayoutVersion": "1.0.0"}"#),
            member("index.json", index.as_bytes()),
        ];
        let resolution = resolve(ImageFormat::Oci, &members).expect("oci resolves");
        assert_eq!(resolution.images, [] as [ImageRecord; 0]);
        assert_eq!(resolution.unresolved.len(), 1);
        assert!(resolution.unresolved[0].contains("linux/amd64"));
    }

    #[test]
    fn oci_missing_manifest_blob_is_unresolved() {
        let index = format!(
            r#"{{"schemaVersion": 2, "manifests": [{{"digest": "sha256:{}", "platform": {{"architecture": "amd64", "os": "linux"}}}}]}}"#,
            "0".repeat(64)
        );
        let members = vec![
            member("oci-layout", br#"{"imageLayoutVersion": "1.0.0"}"#),
            member("index.json", index.as_bytes()),
        ];
        let resolution = resolve(ImageFormat::Oci, &members).expect("oci resolves");
        assert_eq!(resolution.images, [] as [ImageRecord; 0]);
        assert!(resolution
            .unresolved
            .iter()
            .any(|reason| reason.contains("not present in the archive")));
    }
}
