use std::collections::BTreeSet;

use serde_json::Value;

use crate::error::{AppError, Result};

pub const MAX_PACKAGE_METADATA_BYTES: usize = 1 << 20;
pub const SUPPORTED_VARIANT_SCHEMA_MAJOR: u64 = 0;
const VARIANT_ARCHITECTURE_NAMESPACE: &str = "x86_64";
const VARIANT_LEVEL_FEATURE: &str = "level";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageKind {
    Wheel,
    NodePackage,
}

impl PackageKind {
    #[must_use]
    pub fn format(self) -> &'static str {
        match self {
            PackageKind::Wheel => "wheel",
            PackageKind::NodePackage => "node-package",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformTag {
    pub python: String,
    pub abi: String,
    pub platform: String,
    pub variant_label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlatformClass {
    Manylinux {
        major: u64,
        minor: u64,
        arch: String,
    },
    Musllinux {
        major: u64,
        minor: u64,
        arch: String,
    },
    Linux {
        arch: String,
    },
    Any,
    Other,
}

#[must_use]
pub fn classify_platform(platform: &str) -> PlatformClass {
    let lowered = platform.to_ascii_lowercase();
    if let Some(rest) = lowered.strip_prefix("manylinux") {
        let rest = rest.strip_prefix('_').unwrap_or(rest);
        if let Some((version, skip)) = legacy_manylinux_version(rest) {
            return PlatformClass::Manylinux {
                major: version.0,
                minor: version.1,
                arch: tail_arch(rest, skip),
            };
        }
        if let Some((major, minor)) = parse_version_pair(rest) {
            return PlatformClass::Manylinux {
                major,
                minor,
                arch: tail_arch(rest, 2),
            };
        }
    }
    if let Some(rest) = lowered.strip_prefix("musllinux_") {
        if let Some((major, minor)) = parse_version_pair(rest) {
            return PlatformClass::Musllinux {
                major,
                minor,
                arch: tail_arch(rest, 2),
            };
        }
    }
    match lowered.as_str() {
        "any" => PlatformClass::Any,
        tag if tag.starts_with("linux_") => PlatformClass::Linux {
            arch: tag.strip_prefix("linux_").unwrap_or("").to_string(),
        },
        _ => PlatformClass::Other,
    }
}

fn tail_arch(rest: &str, skip: usize) -> String {
    let mut parts = rest.split('_');
    for _ in 0..skip {
        if parts.next().is_none() {
            return String::new();
        }
    }
    parts.collect::<Vec<&str>>().join("_")
}

fn legacy_manylinux_version(rest: &str) -> Option<((u64, u64), usize)> {
    match rest.split('_').next().unwrap_or("") {
        "1" => Some(((2, 5), 1)),
        "2010" => Some(((2, 12), 1)),
        "2014" => Some(((2, 17), 1)),
        _ => None,
    }
}

fn parse_version_pair(text: &str) -> Option<(u64, u64)> {
    let mut parts = text.split('_');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = match parts.next() {
        Some(value) => value.parse::<u64>().ok()?,
        None => 0,
    };
    Some((major, minor))
}

#[must_use]
pub fn is_variant_label(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase() || c == '_' || c == '.')
}

#[must_use]
pub fn parse_tag(tag: &str) -> Option<PlatformTag> {
    let mut parts = tag.split('-');
    let python = parts.next()?.to_string();
    let abi = parts.next()?.to_string();
    let platform = parts.next()?.to_string();
    let variant_label = parts.next().map(str::to_string);
    if python.is_empty() || abi.is_empty() || platform.is_empty() {
        return None;
    }
    Some(PlatformTag {
        python,
        abi,
        platform,
        variant_label,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariantProperty {
    pub namespace: String,
    pub feature: String,
    pub values: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariantDeclaration {
    pub schema_version: Option<String>,
    pub supported_schema: bool,
    pub declared_labels: Vec<String>,
    pub properties: Vec<VariantProperty>,
    pub unsupported_properties: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct WheelDeclarations {
    pub tags: Vec<PlatformTag>,
    pub variant: Option<VariantDeclaration>,
    pub variant_label_in_filename: Option<String>,
    pub notes: Vec<String>,
    pub metadata_limit: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct NodeDeclarations {
    pub name: Option<String>,
    pub declared_cpu: Vec<String>,
    pub declared_os: Vec<String>,
    pub declared_libc: Vec<String>,
    pub notes: Vec<String>,
}

#[must_use]
pub fn parse_wheel_tags_file(data: &[u8]) -> Vec<PlatformTag> {
    let text = String::from_utf8_lossy(data);
    let mut tags = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("Tag:") else {
            continue;
        };
        let value = rest.trim();
        if let Some(tag) = parse_tag(value) {
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
    }
    tags
}

pub fn parse_variant_json(data: &[u8]) -> Result<VariantDeclaration> {
    let parsed: Value = serde_json::from_slice(data)
        .map_err(|error| crate::error::AppError::Input(format!("variant.json error: {error}")))?;
    let schema_version = parsed
        .get("$schema")
        .and_then(Value::as_str)
        .map(str::to_string);
    let supported_schema = match schema_version.as_deref() {
        Some(schema) => match schema_major(schema) {
            Some(major) => major == SUPPORTED_VARIANT_SCHEMA_MAJOR,
            None => false,
        },
        None => false,
    };
    let mut properties = Vec::new();
    let mut unsupported_properties: Vec<String> = Vec::new();
    let mut declared_labels: Vec<String> = Vec::new();
    if let Some(variants) = parsed.get("variants").and_then(Value::as_object) {
        let mut keys: Vec<&String> = variants.keys().collect();
        keys.sort();
        for label in keys {
            declared_labels.push(label.clone());
            if let Some(namespaces) = variants.get(label).and_then(Value::as_object) {
                let mut namespace_names: Vec<&String> = namespaces.keys().collect();
                namespace_names.sort();
                for namespace in namespace_names {
                    if let Some(features) = namespaces.get(namespace).and_then(Value::as_object) {
                        let mut feature_names: Vec<&String> = features.keys().collect();
                        feature_names.sort();
                        for feature in feature_names {
                            let values: Vec<String> = features
                                .get(feature)
                                .and_then(Value::as_array)
                                .map(|array| {
                                    array
                                        .iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_string)
                                        .collect()
                                })
                                .unwrap_or_default();
                            let unsupported_property = !values.is_empty()
                                && (namespace != VARIANT_ARCHITECTURE_NAMESPACE
                                    || feature != VARIANT_LEVEL_FEATURE);
                            properties.push(VariantProperty {
                                namespace: namespace.clone(),
                                feature: feature.clone(),
                                values,
                            });
                            if unsupported_property {
                                unsupported_properties.push(format!("{namespace} :: {feature}"));
                            }
                        }
                    }
                }
            }
        }
    }
    if declared_labels.len() > 1 {
        return Err(AppError::Input(format!(
            "wheel variant.json must declare exactly one variant label for this wheel; found {}",
            declared_labels.len()
        )));
    }
    unsupported_properties.sort();
    unsupported_properties.dedup();
    Ok(VariantDeclaration {
        schema_version,
        supported_schema,
        declared_labels,
        properties,
        unsupported_properties,
    })
}

fn schema_major(schema: &str) -> Option<u64> {
    let version = schema.rsplit('/').next()?;
    let version = version.strip_suffix(".json")?;
    let major = version.split('.').next()?;
    let major = major.strip_prefix('v').unwrap_or(major);
    if major.is_empty() {
        return None;
    }
    major.parse::<u64>().ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariantLevel {
    pub namespace: &'static str,
    pub feature: &'static str,
    pub levels: Vec<&'static str>,
    pub uninterpreted: Vec<String>,
}

fn interpret_level(value: &str) -> Option<&'static str> {
    match value.strip_prefix('v').unwrap_or(value) {
        "1" => Some("x86-64-v1"),
        "2" => Some("x86-64-v2"),
        "3" => Some("x86-64-v3"),
        "4" => Some("x86-64-v4"),
        _ => None,
    }
}

#[must_use]
pub fn variant_level(declaration: &VariantDeclaration) -> Option<VariantLevel> {
    let property = declaration.properties.iter().find(|property| {
        property.namespace == VARIANT_ARCHITECTURE_NAMESPACE
            && property.feature == VARIANT_LEVEL_FEATURE
    })?;
    let mut levels: Vec<&'static str> = Vec::new();
    let mut uninterpreted: Vec<String> = Vec::new();
    for value in &property.values {
        match interpret_level(value) {
            Some(level) => {
                if !levels.contains(&level) {
                    levels.push(level);
                }
            }
            None => uninterpreted.push(value.clone()),
        }
    }
    levels.sort_by_key(|level| level_rank(level));
    uninterpreted.sort();
    uninterpreted.dedup();
    Some(VariantLevel {
        namespace: VARIANT_ARCHITECTURE_NAMESPACE,
        feature: VARIANT_LEVEL_FEATURE,
        levels,
        uninterpreted,
    })
}

#[must_use]
pub fn level_rank(level: &str) -> u32 {
    match level {
        "x86-64-v1" => 1,
        "x86-64-v2" => 2,
        "x86-64-v3" => 3,
        "x86-64-v4" => 4,
        _ => 0,
    }
}

pub fn parse_node_package_json(data: &[u8]) -> Result<NodeDeclarations> {
    let parsed: Value = serde_json::from_slice(data)
        .map_err(|error| crate::error::AppError::Input(format!("package.json error: {error}")))?;
    let name = parsed
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string);
    let declared_cpu = string_list(parsed.get("cpu"));
    let declared_os = string_list(parsed.get("os"));
    let declared_libc = string_list(parsed.get("libc"));
    let mut notes: Vec<String> = Vec::new();
    for (field, value) in [
        ("cpu", parsed.get("cpu")),
        ("os", parsed.get("os")),
        ("libc", parsed.get("libc")),
    ] {
        if declaration_field_is_invalid(value) {
            notes.push(format!(
                "package.json field {field} is not a string or list of strings; its declarations were not evaluated"
            ));
        }
    }
    Ok(NodeDeclarations {
        name,
        declared_cpu,
        declared_os,
        declared_libc,
        notes,
    })
}

fn declaration_field_is_invalid(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null | Value::String(_)) => false,
        Some(Value::Array(items)) => !items.iter().all(Value::is_string),
        Some(_) => true,
    }
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    match value {
        Some(Value::String(text)) => out.push(text.clone()),
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(text) = item.as_str() {
                    out.push(text.to_string());
                }
            }
        }
        _ => {}
    }
    out.sort();
    out.dedup();
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageMember<'a> {
    pub path: &'a str,
    pub data: &'a [u8],
}

#[must_use]
pub fn dist_info_prefixes<'a>(
    members: impl IntoIterator<Item = &'a PackageMember<'a>>,
) -> Vec<String> {
    let mut prefixes: BTreeSet<String> = BTreeSet::new();
    for member in members {
        if let Some(prefix) = member.path.strip_suffix(".dist-info/WHEEL") {
            prefixes.insert(format!("{prefix}.dist-info"));
        }
    }
    prefixes.into_iter().collect()
}

#[must_use]
pub fn find_package_member<'a>(
    members: &'a [PackageMember<'a>],
    suffix: &str,
) -> Option<&'a PackageMember<'a>> {
    members
        .iter()
        .find(|member| member.path == suffix || member.path.ends_with(&format!("/{suffix}")))
}

#[must_use]
pub fn find_exact_member<'a>(
    members: &'a [PackageMember<'a>],
    path: &str,
) -> Option<&'a PackageMember<'a>> {
    members.iter().find(|member| member.path == path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member<'a>(path: &'a str, data: &'a [u8]) -> PackageMember<'a> {
        PackageMember { path, data }
    }

    #[test]
    fn classifies_platform_tag_families() {
        assert_eq!(
            classify_platform("manylinux_2_17_x86_64"),
            PlatformClass::Manylinux {
                major: 2,
                minor: 17,
                arch: "x86_64".to_string()
            }
        );
        assert_eq!(
            classify_platform("manylinux2014_x86_64"),
            PlatformClass::Manylinux {
                major: 2,
                minor: 17,
                arch: "x86_64".to_string()
            }
        );
        assert_eq!(
            classify_platform("manylinux1_x86_64"),
            PlatformClass::Manylinux {
                major: 2,
                minor: 5,
                arch: "x86_64".to_string()
            }
        );
        assert_eq!(
            classify_platform("musllinux_1_2_x86_64"),
            PlatformClass::Musllinux {
                major: 1,
                minor: 2,
                arch: "x86_64".to_string()
            }
        );
        assert_eq!(
            classify_platform("linux_x86_64"),
            PlatformClass::Linux {
                arch: "x86_64".to_string()
            }
        );
        assert_eq!(classify_platform("any"), PlatformClass::Any);
        assert_eq!(classify_platform("macosx_11_0_arm64"), PlatformClass::Other);
        assert_eq!(
            classify_platform("manylinux_2_17_aarch64"),
            PlatformClass::Manylinux {
                major: 2,
                minor: 17,
                arch: "aarch64".to_string()
            }
        );
    }

    #[test]
    fn parses_tags_from_wheel_metadata() {
        let data = b"Wheel-Version: 1.0\nGenerator: bdist_wheel\nRoot-Is-Purelib: false\nTag: cp311-cp311-manylinux_2_17_x86_64\nTag: cp311-abi3-manylinux_2_17_x86_64\n";
        let tags = parse_wheel_tags_file(data);
        assert_eq!(tags.len(), 2);
        assert_eq!(tags.first().map(|tag| tag.python.as_str()), Some("cp311"));
        assert_eq!(
            tags.first().map(|tag| tag.platform.as_str()),
            Some("manylinux_2_17_x86_64")
        );
        assert!(tags
            .first()
            .and_then(|tag| tag.variant_label.clone())
            .is_none());
    }

    #[test]
    fn parses_variant_labels_from_tags() {
        let tag = parse_tag("cp311-cp311-manylinux_2_17_x86_64-x86_64_v3").expect("tag parses");
        assert_eq!(tag.variant_label.as_deref(), Some("x86_64_v3"));
        assert!(is_variant_label("x86_64_v3"));
        assert!(!is_variant_label("X86_64_V3"));
    }

    #[test]
    fn reads_variant_properties_and_level() {
        let data = br#"{
            "$schema": "https://variants-schema.wheelnext.dev/peps/825/v0.1.1.json",
            "default-priorities": {"namespace": ["x86_64"]},
            "variants": {
                "x86_64_v3": {"x86_64": {"level": ["v3"]}}
            }
        }"#;
        let declaration = parse_variant_json(data).expect("variant.json parses");
        assert!(declaration.supported_schema);
        assert_eq!(
            declaration.schema_version.as_deref(),
            Some("https://variants-schema.wheelnext.dev/peps/825/v0.1.1.json")
        );
        assert_eq!(declaration.declared_labels, ["x86_64_v3"]);
        let level = variant_level(&declaration).expect("level property");
        assert_eq!(level.levels, ["x86-64-v3"]);
        assert_eq!(level.uninterpreted, [] as [String; 0]);
    }

    #[test]
    fn rejects_unsupported_variant_schema_major() {
        let data = br#"{
            "$schema": "https://variants-schema.wheelnext.dev/peps/825/v1.0.0.json",
            "variants": {"x86_64_v3": {"x86_64": {"level": ["v3"]}}}
        }"#;
        let declaration = parse_variant_json(data).expect("variant.json parses");
        assert!(!declaration.supported_schema);
    }

    #[test]
    fn missing_variant_schema_is_not_supported() {
        let data = br#"{
            "default-priorities": {"namespace": ["x86_64"]},
            "variants": {"x86_64_v3": {"x86_64": {"level": ["v3"]}}}
        }"#;
        let declaration = parse_variant_json(data).expect("variant.json parses");
        assert!(!declaration.supported_schema);
        assert_eq!(declaration.schema_version, None);
    }

    #[test]
    fn multi_value_level_reports_every_interpretable_level() {
        let data = br#"{
            "$schema": "https://variants-schema.wheelnext.dev/peps/825/v0.1.1.json",
            "variants": {
                "x86_64_multi": {"x86_64": {"level": ["v3", "v2", "v3"]}}
            }
        }"#;
        let declaration = parse_variant_json(data).expect("variant.json parses");
        let level = variant_level(&declaration).expect("level property");
        assert_eq!(level.levels, ["x86-64-v2", "x86-64-v3"]);
        assert_eq!(level.uninterpreted, [] as [String; 0]);
    }

    #[test]
    fn uninterpretable_level_values_are_reported_not_skipped() {
        let data = br#"{
            "$schema": "https://variants-schema.wheelnext.dev/peps/825/v0.1.1.json",
            "variants": {
                "x86_64_v5": {"x86_64": {"level": ["v5", "avx2", "vv3"]}}
            }
        }"#;
        let declaration = parse_variant_json(data).expect("variant.json parses");
        let level = variant_level(&declaration).expect("level property");
        assert_eq!(level.levels, [] as [&'static str; 0]);
        assert_eq!(level.uninterpreted, ["avx2", "v5", "vv3"]);
    }

    #[test]
    fn malformed_variant_json_is_a_controlled_error() {
        let error = parse_variant_json(b"{not json").expect_err("malformed json is rejected");
        assert!(error.to_string().contains("variant.json"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn reads_node_platform_declarations() {
        let data = br#"{"name": "my-addon", "cpu": ["x64"], "os": ["linux"], "libc": ["glibc"]}"#;
        let declarations = parse_node_package_json(data).expect("package.json parses");
        assert_eq!(declarations.name.as_deref(), Some("my-addon"));
        assert_eq!(declarations.declared_cpu, ["x64"]);
        assert_eq!(declarations.declared_os, ["linux"]);
        assert_eq!(declarations.declared_libc, ["glibc"]);
    }

    #[test]
    fn invalid_node_declaration_field_types_are_reported() {
        let declarations =
            parse_node_package_json(br#"{"cpu": 42, "os": ["linux"], "libc": "glibc"}"#)
                .expect("package.json parses");
        assert!(
            declarations
                .notes
                .iter()
                .any(|note| note.contains("cpu") && note.contains("not a string")),
            "notes were {:?}",
            declarations.notes
        );
        assert!(declarations
            .notes
            .iter()
            .all(|note| !note.contains("field os")));
    }

    #[test]
    fn node_declarations_default_to_empty_without_fields() {
        let declarations =
            parse_node_package_json(br#"{"name": "pure-js"}"#).expect("package.json parses");
        assert_eq!(declarations.declared_cpu, [] as [String; 0]);
        assert_eq!(declarations.declared_libc, [] as [String; 0]);
    }

    #[test]
    fn multiple_dist_info_directories_are_reported_not_first_wins() {
        let members = [
            member("one.dist-info/WHEEL", b"Wheel-Version: 1.0\n"),
            member("two.dist-info/WHEEL", b"Wheel-Version: 1.0\n"),
        ];
        assert_eq!(
            dist_info_prefixes(members.iter()),
            ["one.dist-info".to_string(), "two.dist-info".to_string()]
        );
    }

    #[test]
    fn finds_dist_info_and_metadata_members() {
        let members = vec![
            member("mypkg/__init__.py", b""),
            member("mypkg-1.2.3.dist-info/WHEEL", b"Wheel-Version: 1.0\n"),
            member("mypkg-1.2.3.dist-info/variant.json", b"{}"),
        ];
        assert_eq!(
            dist_info_prefixes(members.iter()),
            ["mypkg-1.2.3.dist-info".to_string()]
        );
        assert!(find_package_member(&members, "mypkg-1.2.3.dist-info/variant.json").is_some());
        assert!(find_package_member(&members, "package.json").is_none());
    }
}
