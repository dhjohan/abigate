use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};

pub const TARGET_DATASET_SCHEMA: &str = "abigate.targets/0.1.0-alpha.1";

/// CLI keyword that expands to every verified profile. Provisional profiles
/// are excluded because they force `INCOMPLETE` by construction; naming one
/// explicitly still works.
pub const ALL_TARGETS: &str = "all";

const EMBEDDED_DATASET: &str = include_str!("../data/targets/dataset.json");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dataset {
    pub schema_version: String,
    pub dataset_version: String,
    pub generated_at: String,
    pub profiles: Vec<TargetProfile>,
}

impl Dataset {
    pub fn embedded() -> Result<&'static Dataset> {
        static DATASET: OnceLock<std::result::Result<Dataset, String>> = OnceLock::new();
        let cell = DATASET.get_or_init(|| {
            serde_json::from_str(EMBEDDED_DATASET).map_err(|error| format!("{error}"))
        });
        let dataset = cell.as_ref().map_err(|message| {
            AppError::Config(format!("invalid embedded target dataset: {message}"))
        })?;
        validate_dataset(dataset)?;
        Ok(dataset)
    }

    #[must_use]
    pub fn find_profile(&self, id_or_alias: &str) -> Option<&TargetProfile> {
        self.profiles.iter().find(|profile| {
            profile.id == id_or_alias || profile.aliases.iter().any(|a| a == id_or_alias)
        })
    }

    #[must_use]
    pub fn find_cpu(&self, architecture: &str, cpu_id: &str) -> Option<&CpuBaseline> {
        self.profiles
            .iter()
            .find(|profile| {
                profile.kind == TargetKind::Cpu
                    && profile.architecture == architecture
                    && profile.cpu.id == cpu_id
            })
            .map(|profile| &profile.cpu)
    }

    /// Resolve CLI target IDs/aliases and apply an optional CPU override to
    /// OS/ABI profiles. CPU-only targets already name their CPU explicitly and
    /// keep that baseline; `--cpu` applies only to OS targets. The `all`
    /// keyword expands to every verified OS target and CPU baseline.
    pub fn resolve_targets(
        &self,
        targets: &[String],
        cpu_override: Option<&str>,
    ) -> Result<Vec<TargetProfile>> {
        if targets.is_empty() {
            return Err(AppError::Config("--target is required".into()));
        }
        let override_cpu = cpu_override.map(normalize_cpu_id);
        let mut requested: Vec<&TargetProfile> = Vec::new();
        for raw in targets {
            if raw == ALL_TARGETS {
                requested.extend(self.profiles.iter().filter(|profile| !profile.provisional));
            } else {
                requested.push(
                    self.find_profile(raw)
                        .ok_or_else(|| AppError::Config(format!("unknown target: {raw}")))?,
                );
            }
        }
        let mut resolved: Vec<TargetProfile> = Vec::new();
        for profile in requested {
            let mut profile = profile.clone();
            match profile.kind {
                TargetKind::Cpu => {
                    // CPU-only targets already name their CPU explicitly. The
                    // --cpu override applies only to OS/ABI profiles, so it is
                    // intentionally ignored here.
                }
                TargetKind::Os => {
                    if let Some(cpu_id) = &override_cpu {
                        let cpu =
                            self.find_cpu(&profile.architecture, cpu_id)
                                .ok_or_else(|| {
                                    AppError::Config(format!(
                                        "unknown CPU baseline for {}: {cpu_id}",
                                        profile.architecture
                                    ))
                                })?;
                        profile.cpu = cpu.clone();
                    }
                }
            }
            if !resolved
                .iter()
                .any(|existing| existing.id == profile.id && existing.cpu.id == profile.cpu.id)
            {
                resolved.push(profile);
            }
        }
        Ok(resolved)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetProfile {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub kind: TargetKind,
    pub architecture: String,
    pub cpu: CpuBaseline,
    pub abi: AbiBaseline,
    pub provenance: Provenance,
    #[serde(default)]
    pub provisional: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Os,
    Cpu,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuBaseline {
    pub id: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub features: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiBaseline {
    pub kind: AbiKind,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provided_symbol_versions: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub maximum_versions: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AbiKind {
    Glibc,
    Musl,
    None,
}

impl AbiBaseline {
    /// Return whether this target explicitly provides a symbol version for the
    /// requested SONAME and namespace. This intentionally uses the full
    /// provided-version set, not just `maximum_versions`.
    #[must_use]
    pub fn provides_symbol(&self, soname: &str, namespace: &str, version: &str) -> bool {
        self.provided_symbol_versions
            .get(soname)
            .and_then(|namespaces| namespaces.get(namespace))
            .is_some_and(|versions| versions.iter().any(|provided| provided == version))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub source: String,
    pub captured_at: String,
    pub notes: String,
}

fn normalize_cpu_id(raw: &str) -> String {
    raw.strip_prefix("cpu:").unwrap_or(raw).to_string()
}

fn parse_version(version: &str) -> Option<Vec<u64>> {
    if version.is_empty() {
        return None;
    }
    version
        .split('.')
        .map(|component| {
            if component.is_empty() || !component.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                component.parse::<u64>().ok()
            }
        })
        .collect()
}

fn validate_abi_versions(profile: &TargetProfile) -> Result<()> {
    match profile.abi.kind {
        AbiKind::Glibc => {
            if profile.abi.provided_symbol_versions.is_empty()
                || profile.abi.maximum_versions.is_empty()
            {
                return Err(AppError::Config(format!(
                    "glibc target {} must have provided and maximum symbol versions",
                    profile.id
                )));
            }
        }
        AbiKind::Musl | AbiKind::None => {
            if !profile.abi.provided_symbol_versions.is_empty()
                || !profile.abi.maximum_versions.is_empty()
            {
                return Err(AppError::Config(format!(
                    "target {} with ABI {:?} must not declare glibc symbol versions",
                    profile.id, profile.abi.kind
                )));
            }
            return Ok(());
        }
    }

    let mut computed_max: BTreeMap<String, (Vec<u64>, String)> = BTreeMap::new();
    for (soname, namespaces) in &profile.abi.provided_symbol_versions {
        if soname.trim().is_empty() {
            return Err(AppError::Config(format!(
                "target {} has an empty SONAME",
                profile.id
            )));
        }
        for (namespace, versions) in namespaces {
            if namespace.trim().is_empty() || versions.is_empty() {
                return Err(AppError::Config(format!(
                    "target {} has an empty namespace/version list for {soname}",
                    profile.id
                )));
            }
            let mut seen = BTreeSet::new();
            for version in versions {
                if !seen.insert(version) {
                    return Err(AppError::Config(format!(
                        "target {} has duplicate version {namespace} {version} for {soname}",
                        profile.id
                    )));
                }
                let parsed = parse_version(version).ok_or_else(|| {
                    AppError::Config(format!(
                        "target {} has invalid version string: {version}",
                        profile.id
                    ))
                })?;
                let replace = match computed_max.get(namespace) {
                    None => true,
                    Some((current, _)) => parsed.as_slice() > current.as_slice(),
                };
                if replace {
                    computed_max.insert(namespace.clone(), (parsed, version.clone()));
                }
            }
        }
    }

    for namespace in ["GLIBC", "GLIBCXX", "CXXABI"] {
        if !computed_max.contains_key(namespace) {
            return Err(AppError::Config(format!(
                "glibc target {} is missing provided versions for {namespace}",
                profile.id
            )));
        }
        let declared = profile.abi.maximum_versions.get(namespace).ok_or_else(|| {
            AppError::Config(format!(
                "glibc target {} is missing maximum version for {namespace}",
                profile.id
            ))
        })?;
        let declared = parse_version(declared).ok_or_else(|| {
            AppError::Config(format!(
                "target {} has invalid maximum version for {namespace}",
                profile.id
            ))
        })?;
        let Some(computed) = computed_max.get(namespace).map(|(parsed, _)| parsed) else {
            return Err(AppError::Config(format!(
                "target {} is missing computed maximum version for {namespace}",
                profile.id
            )));
        };
        if declared != *computed {
            return Err(AppError::Config(format!(
                "target {} maximum {namespace} does not match its provided set",
                profile.id
            )));
        }
    }
    Ok(())
}

fn validate_dataset(dataset: &Dataset) -> Result<()> {
    if dataset.schema_version != TARGET_DATASET_SCHEMA {
        return Err(AppError::Config(format!(
            "unsupported target dataset schema: {} (expected {TARGET_DATASET_SCHEMA})",
            dataset.schema_version
        )));
    }
    if dataset.dataset_version.trim().is_empty() || dataset.generated_at.trim().is_empty() {
        return Err(AppError::Config(
            "target dataset version/generated_at must not be empty".into(),
        ));
    }

    let mut ids = BTreeSet::new();
    for profile in &dataset.profiles {
        if profile.id.trim().is_empty() {
            return Err(AppError::Config(
                "target profile id must not be empty".into(),
            ));
        }
        if !ids.insert(profile.id.clone()) {
            return Err(AppError::Config(format!(
                "duplicate target id: {}",
                profile.id
            )));
        }
    }

    let mut aliases = BTreeSet::new();
    for profile in &dataset.profiles {
        if profile.architecture != "x86_64" {
            return Err(AppError::Config(format!(
                "target {} has unsupported Phase 1 architecture: {}",
                profile.id, profile.architecture
            )));
        }
        if profile.cpu.id.trim().is_empty() || profile.cpu.features.is_empty() {
            return Err(AppError::Config(format!(
                "target {} has an empty CPU baseline",
                profile.id
            )));
        }
        if profile.provenance.source.trim().is_empty()
            || profile.provenance.captured_at.trim().is_empty()
            || profile.provenance.notes.trim().is_empty()
        {
            return Err(AppError::Config(format!(
                "target {} must have provenance source/captured_at/notes",
                profile.id
            )));
        }
        match profile.abi.kind {
            AbiKind::None => {
                if profile.kind != TargetKind::Cpu {
                    return Err(AppError::Config(format!(
                        "non-CPU target {} must have a glibc or musl ABI",
                        profile.id
                    )));
                }
            }
            AbiKind::Glibc | AbiKind::Musl => {
                if profile.kind != TargetKind::Os {
                    return Err(AppError::Config(format!(
                        "CPU-only target {} must not declare an OS ABI",
                        profile.id
                    )));
                }
            }
        }
        for alias in &profile.aliases {
            if alias.trim().is_empty() {
                return Err(AppError::Config(format!(
                    "target {} has an empty alias",
                    profile.id
                )));
            }
            if ids.contains(alias) {
                return Err(AppError::Config(format!(
                    "target alias {alias} collides with a canonical target id"
                )));
            }
            if !aliases.insert(alias.clone()) {
                return Err(AppError::Config(format!("duplicate target alias: {alias}")));
            }
        }
        validate_abi_versions(profile)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_dataset_is_valid() {
        let dataset = Dataset::embedded().expect("embedded dataset must parse and validate");
        assert!(dataset.profiles.len() >= 10);
        assert!(dataset.find_profile("rhel8").is_some());
        assert!(dataset.find_profile("cpu:x86-64-v2").is_some());
        assert!(dataset.find_profile("x86-64-v3").is_some());
    }

    #[test]
    fn provisional_profiles_are_flagged_in_the_embedded_dataset() {
        let dataset = Dataset::embedded().unwrap();
        assert!(dataset
            .find_profile("ubuntu26.04")
            .is_some_and(|profile| profile.provisional));
        assert!(!dataset
            .find_profile("rhel8")
            .is_some_and(|profile| profile.provisional));
    }

    #[test]
    fn aliases_and_cpu_override_resolve() {
        let dataset = Dataset::embedded().unwrap();
        let resolved = dataset
            .resolve_targets(
                &["ubuntu24.04".to_string(), "x86-64-v2".to_string()],
                Some("x86-64-v3"),
            )
            .expect("targets resolve");
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].id, "ubuntu24.04-x86_64");
        assert_eq!(resolved[0].cpu.id, "x86-64-v3");
        assert_eq!(resolved[0].abi.kind, AbiKind::Glibc);
        assert_eq!(resolved[1].id, "cpu:x86-64-v2");
        assert_eq!(resolved[1].cpu.id, "x86-64-v2");
    }

    #[test]
    fn unknown_target_is_config_error() {
        let dataset = Dataset::embedded().unwrap();
        let err = dataset
            .resolve_targets(&["does-not-exist".to_string()], None)
            .unwrap_err();
        assert!(err.to_string().contains("unknown target"));
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn cpu_override_does_not_change_cpu_only_target() {
        let dataset = Dataset::embedded().unwrap();
        let resolved = dataset
            .resolve_targets(&["cpu:x86-64-v2".to_string()], Some("x86-64-v3"))
            .expect("CPU-only target wins over --cpu");
        assert_eq!(resolved[0].cpu.id, "x86-64-v2");
    }

    #[test]
    fn provided_symbol_sets_include_older_versions_not_only_the_maximum() {
        let dataset = Dataset::embedded().unwrap();
        let rhel8 = dataset.find_profile("rhel8").unwrap();
        assert!(rhel8.abi.provides_symbol("libc.so.6", "GLIBC", "2.14"));
        assert!(rhel8.abi.provides_symbol("libc.so.6", "GLIBC", "2.28"));
        assert!(!rhel8.abi.provides_symbol("libc.so.6", "GLIBC", "2.38"));
        assert!(rhel8
            .abi
            .provides_symbol("libstdc++.so.6", "GLIBCXX", "3.4.25"));
        assert!(!rhel8
            .abi
            .provides_symbol("libstdc++.so.6", "GLIBCXX", "3.4.26"));
        assert!(rhel8
            .abi
            .provides_symbol("libstdc++.so.6", "CXXABI", "1.3.9"));
        assert!(!rhel8
            .abi
            .provides_symbol("libc.so.6", "GLIBC_PRIVATE", "2.28"));
    }

    #[test]
    fn validation_rejects_alias_id_collisions_and_inconsistent_maximums() {
        let mut alias_collision = Dataset::embedded().unwrap().clone();
        alias_collision.profiles[0]
            .aliases
            .push("rhel8-x86_64".into());
        let error = validate_dataset(&alias_collision).unwrap_err();
        assert!(error.to_string().contains("collides"));

        let mut bad_maximum = Dataset::embedded().unwrap().clone();
        let rhel8 = bad_maximum
            .profiles
            .iter_mut()
            .find(|profile| profile.id == "rhel8-x86_64")
            .unwrap();
        rhel8
            .abi
            .maximum_versions
            .insert("GLIBC".into(), "2.38".into());
        let error = validate_dataset(&bad_maximum).unwrap_err();
        assert!(error.to_string().contains("does not match"));
    }

    #[test]
    fn validation_rejects_malformed_and_duplicate_versions() {
        let mut malformed = Dataset::embedded().unwrap().clone();
        let rhel8 = malformed
            .profiles
            .iter_mut()
            .find(|profile| profile.id == "rhel8-x86_64")
            .unwrap();
        rhel8
            .abi
            .provided_symbol_versions
            .get_mut("libc.so.6")
            .unwrap()
            .get_mut("GLIBC")
            .unwrap()
            .push("2.x".into());
        let error = validate_dataset(&malformed).unwrap_err();
        assert!(error.to_string().contains("invalid version string"));

        let mut duplicate = Dataset::embedded().unwrap().clone();
        let rhel8 = duplicate
            .profiles
            .iter_mut()
            .find(|profile| profile.id == "rhel8-x86_64")
            .unwrap();
        rhel8
            .abi
            .provided_symbol_versions
            .get_mut("libc.so.6")
            .unwrap()
            .get_mut("GLIBC")
            .unwrap()
            .push("2.28".into());
        let error = validate_dataset(&duplicate).unwrap_err();
        assert!(error.to_string().contains("duplicate version"));
    }

    #[test]
    fn validation_rejects_glibc_symbol_data_on_non_glibc_profile() {
        let mut non_glibc = Dataset::embedded().unwrap().clone();
        let cpu_profile = non_glibc
            .profiles
            .iter_mut()
            .find(|profile| profile.id == "cpu:x86-64-v1")
            .unwrap();
        assert_eq!(cpu_profile.abi.kind, AbiKind::None);
        cpu_profile.abi.provided_symbol_versions.insert(
            "libc.so.6".into(),
            BTreeMap::from([("GLIBC".into(), vec!["2.28".into()])]),
        );
        cpu_profile
            .abi
            .maximum_versions
            .insert("GLIBC".into(), "2.28".into());
        let error = validate_dataset(&non_glibc).unwrap_err();
        assert!(error
            .to_string()
            .contains("must not declare glibc symbol versions"));
    }

    #[test]
    fn duplicate_targets_and_aliases_are_deduplicated() {
        let dataset = Dataset::embedded().unwrap();
        let resolved = dataset
            .resolve_targets(
                &[
                    "rhel8".to_string(),
                    "rhel8-x86_64".to_string(),
                    "rhel8".to_string(),
                ],
                None,
            )
            .expect("duplicate targets resolve");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].id, "rhel8-x86_64");

        let resolved_with_override = dataset
            .resolve_targets(
                &["ubuntu24.04".to_string(), "ubuntu-24.04".to_string()],
                Some("cpu:x86-64-v3"),
            )
            .expect("duplicate aliases and override resolve");
        assert_eq!(resolved_with_override.len(), 1);
        assert_eq!(resolved_with_override[0].cpu.id, "x86-64-v3");
    }

    #[test]
    fn all_expands_to_verified_profiles_only() {
        let dataset = Dataset::embedded().unwrap();
        let resolved = dataset
            .resolve_targets(&["all".to_string()], None)
            .expect("all expands");
        let verified = dataset
            .profiles
            .iter()
            .filter(|profile| !profile.provisional)
            .count();
        assert_eq!(resolved.len(), verified);
        let ids: BTreeSet<&str> = resolved.iter().map(|profile| profile.id.as_str()).collect();
        assert!(ids.contains("rhel8-x86_64"));
        assert!(ids.contains("alpine-x86_64"));
        assert!(ids.contains("cpu:x86-64-v1"));
        assert!(ids.contains("cpu:x86-64-v4"));
        assert!(!ids.contains("rhel10-x86_64"));
        assert!(!ids.contains("ubuntu26.04-x86_64"));
        assert!(resolved.iter().all(|profile| !profile.provisional));
    }

    #[test]
    fn all_deduplicates_with_explicit_targets_and_applies_cpu_override() {
        let dataset = Dataset::embedded().unwrap();
        let resolved = dataset
            .resolve_targets(
                &["all".to_string(), "rhel8".to_string(), "all".to_string()],
                Some("x86-64-v3"),
            )
            .expect("all plus explicit target resolves");
        let verified = dataset
            .profiles
            .iter()
            .filter(|profile| !profile.provisional)
            .count();
        assert_eq!(resolved.len(), verified);
        let rhel8 = resolved
            .iter()
            .find(|profile| profile.id == "rhel8-x86_64")
            .expect("rhel8 is part of all");
        assert_eq!(rhel8.cpu.id, "x86-64-v3");
        let cpu_v1 = resolved
            .iter()
            .find(|profile| profile.id == "cpu:x86-64-v1")
            .expect("CPU baselines are part of all");
        assert_eq!(cpu_v1.cpu.id, "x86-64-v1");
    }
}
