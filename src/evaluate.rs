use std::collections::{BTreeMap, BTreeSet};

use crate::analyze::{AnalyzedArtifact, AnalyzedObject};
use crate::cpu;
use crate::deps::{self, DependencyState};
use crate::elf::{ElfFacts, VersionKind};
use crate::error::{AppError, Result};
use crate::model::{
    AnalysisCoverage, CpuRequirement, Finding, FindingClass, Location, Requirement, Severity,
    SymbolRequirement, TargetVerdict, Verdict,
};
use crate::package::{self, NodeDeclarations, WheelDeclarations};
use crate::targets::{AbiKind, Dataset, TargetKind, TargetProfile};

#[derive(Clone, Debug)]
pub struct Evaluation {
    pub findings: Vec<Finding>,
    pub targets: Vec<TargetVerdict>,
    pub coverage: AnalysisCoverage,
    pub policy_usage: PolicyUsage,
}

/// Phase 9 accounting for policy entries. Unmatched entries stay visible in
/// the report (and `--strict-waivers` fails on them) instead of being silently
/// dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyUsage {
    pub waivers_total: usize,
    pub waivers_applied: usize,
    pub acknowledgments_total: usize,
    pub acknowledgments_applied: usize,
    pub unused_waivers: Vec<String>,
    pub unused_acknowledgments: Vec<String>,
}

/// Evaluation policy: CLI switches plus the loaded `.abigate.toml` waivers and
/// acknowledgments. `require_static` is the effective value (CLI or policy).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub require_static: bool,
    pub waivers: Vec<crate::policy::Waiver>,
    pub acknowledgments: Vec<crate::policy::Acknowledgment>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoaderKind {
    Glibc,
    Musl,
    Unknown,
}

fn classify_loader(interpreter: &str) -> LoaderKind {
    let lowered = interpreter.to_ascii_lowercase();
    if lowered.contains("ld-musl") {
        LoaderKind::Musl
    } else if lowered.contains("ld-linux") || lowered.ends_with("ld64.so.2") {
        LoaderKind::Glibc
    } else {
        LoaderKind::Unknown
    }
}

fn is_core_soname(soname: &str) -> bool {
    deps::is_core_soname(soname)
}

struct FindingDraft {
    class: FindingClass,
    severity: Severity,
    evidence: String,
    requirement: Option<Requirement>,
    location: Option<Location>,
    targets: Vec<String>,
}

fn push_finding(
    findings: &mut Vec<Finding>,
    paths: &ObjectPaths,
    class: FindingClass,
    severity: Severity,
    evidence: String,
    requirement: Option<Requirement>,
    targets: Vec<String>,
) {
    push_finding_at(
        findings,
        paths,
        FindingDraft {
            class,
            severity,
            evidence,
            requirement,
            location: None,
            targets,
        },
    );
}

fn push_finding_at(findings: &mut Vec<Finding>, paths: &ObjectPaths, draft: FindingDraft) {
    if draft.targets.is_empty() {
        return;
    }
    let id = draft.class.rule_id().to_string();
    findings.push(Finding {
        id,
        class: draft.class,
        severity: draft.severity,
        artifact_path: paths.artifact_path.clone(),
        object_path: paths.object_path.clone(),
        layer: paths.layer.clone(),
        location: draft.location,
        evidence: draft.evidence,
        requirement: draft.requirement,
        targets: draft.targets,
        waiver: None,
        acknowledged: None,
    });
}

#[derive(Clone, Debug)]
pub struct ObjectPaths {
    pub artifact_path: String,
    pub object_path: String,
    pub layer: Option<String>,
}

impl ObjectPaths {
    fn new(artifact_path: &str, object_path: &str) -> Self {
        ObjectPaths {
            artifact_path: artifact_path.to_string(),
            object_path: object_path.to_string(),
            layer: None,
        }
    }

    fn with_layer(artifact_path: &str, object_path: &str, layer: Option<&str>) -> Self {
        ObjectPaths {
            artifact_path: artifact_path.to_string(),
            object_path: object_path.to_string(),
            layer: layer.map(str::to_string),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct CoverageTotals {
    saturated: BTreeSet<String>,
    functions_total_estimate_seen: bool,
    functions_total_estimate_missing_objects: Vec<String>,
}

impl CoverageTotals {
    fn add_u32(&mut self, current: &mut u32, addend: u32, name: &str) {
        let (sum, overflowed) = current.overflowing_add(addend);
        if overflowed {
            *current = u32::MAX;
            self.saturated.insert(name.to_string());
        } else {
            *current = sum;
        }
    }

    fn add_optional_u32(&mut self, current: &mut Option<u32>, addend: u32, name: &str) {
        let (sum, overflowed) = current.unwrap_or(0).overflowing_add(addend);
        if overflowed {
            *current = Some(u32::MAX);
            self.saturated.insert(name.to_string());
        } else {
            *current = Some(sum);
        }
    }

    fn add_u64(&mut self, current: &mut u64, addend: u64, name: &str) {
        let (sum, overflowed) = current.overflowing_add(addend);
        if overflowed {
            *current = u64::MAX;
            self.saturated.insert(name.to_string());
        } else {
            *current = sum;
        }
    }
}

fn target_ids<F>(profiles: &[TargetProfile], filter: F) -> Vec<String>
where
    F: Fn(&TargetProfile) -> bool,
{
    profiles
        .iter()
        .filter(|profile| filter(profile))
        .map(|profile| profile.id.clone())
        .collect()
}

fn missing_features(
    profiles: &[TargetProfile],
    affected: &[String],
    features: &BTreeSet<String>,
    exclude: Option<&BTreeSet<String>>,
) -> BTreeSet<String> {
    affected
        .iter()
        .filter_map(|id| profiles.iter().find(|p| &p.id == id))
        .flat_map(|profile| {
            features
                .difference(&profile.cpu.features)
                .filter(|f| exclude.is_none_or(|e| !e.contains(*f)))
                .cloned()
                .collect::<Vec<_>>()
        })
        .collect()
}

pub fn evaluate(
    dataset: &Dataset,
    profiles: &[TargetProfile],
    artifacts: &[AnalyzedArtifact],
    policy: &Policy,
) -> Result<Evaluation> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut coverage = AnalysisCoverage::default();
    let mut totals = CoverageTotals::default();
    let all_targets = target_ids(profiles, |_| true);
    let context = EvaluateContext {
        dataset,
        profiles,
        policy,
    };
    for artifact in artifacts {
        for note in &artifact.notes {
            coverage.notes.push(format!("{}: {note}", artifact.path));
        }
        if let Some(package) = artifact.package.as_ref() {
            totals.add_optional_u32(
                &mut coverage.archive_entries,
                package.members,
                "archive_entries",
            );
            totals.add_optional_u32(
                &mut coverage.archive_elf_objects,
                package.elf_objects,
                "archive_elf_objects",
            );
        }
    }

    for artifact in artifacts {
        let path = artifact.path.clone();
        for reason in &artifact.resource_limits {
            push_finding(
                &mut findings,
                &ObjectPaths::new(&path, &path),
                FindingClass::ResourceLimit,
                Severity::Warning,
                reason.clone(),
                None,
                all_targets.clone(),
            );
        }
        for reason in &artifact.unresolved {
            push_finding(
                &mut findings,
                &ObjectPaths::new(&path, &path),
                FindingClass::AnalysisLimit,
                Severity::Warning,
                reason.clone(),
                None,
                all_targets.clone(),
            );
        }
        if let Some(summary) = artifact.image.as_ref() {
            totals.add_optional_u32(&mut coverage.image_layers, summary.layers, "image_layers");
            totals.add_optional_u32(&mut coverage.image_files, summary.files, "image_files");
            totals.add_optional_u32(
                &mut coverage.image_whiteouts,
                summary.whiteouts,
                "image_whiteouts",
            );
            for reason in &summary.unresolved {
                push_finding(
                    &mut findings,
                    &ObjectPaths::new(&path, &path),
                    FindingClass::AnalysisLimit,
                    Severity::Warning,
                    reason.clone(),
                    None,
                    all_targets.clone(),
                );
            }
        }
        if artifact.objects.is_empty() {
            let evidence = if artifact.format == "raw-elf" {
                "artifact holds no ELF object".to_string()
            } else {
                format!(
                    "input format {} holds no analyzable ELF object; Phase 8 evaluates ELF objects found in raw files, tar, tar.gz, tar.zst, zip, wheels, Node packages, and docker/OCI image archives",
                    artifact.format
                )
            };
            push_finding(
                &mut findings,
                &ObjectPaths::new(&path, &path),
                FindingClass::UnsupportedInput,
                Severity::Warning,
                evidence,
                None,
                all_targets.clone(),
            );
            continue;
        }
        if let Some(wheel) = artifact.wheel.as_ref() {
            evaluate_wheel_declarations(
                dataset,
                profiles,
                artifact,
                wheel,
                &mut findings,
                &mut coverage,
            );
        }
        if let Some(node) = artifact.node.as_ref() {
            evaluate_node_declarations(profiles, artifact, node, &mut findings, &mut coverage);
        }
        for object in &artifact.objects {
            let paths =
                ObjectPaths::with_layer(&path, &object.object_path, object.layer.as_deref());
            evaluate_declared_isa(profiles, &paths, &object.elf, &mut findings, dataset);
            evaluate_object(
                &context,
                &paths,
                object,
                &mut findings,
                &mut coverage,
                &mut totals,
            );
        }
    }

    if totals.functions_total_estimate_seen
        && !totals.functions_total_estimate_missing_objects.is_empty()
    {
        coverage.functions_total_estimate = None;
        for object_path in &totals.functions_total_estimate_missing_objects {
            coverage.notes.push(format!(
                "{object_path}: no symbol table; the aggregate function total estimate is incomplete"
            ));
        }
    }

    if !totals.saturated.is_empty() {
        let counters = totals
            .saturated
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let path = artifacts
            .first()
            .map(|artifact| artifact.path.clone())
            .unwrap_or_default();
        push_finding(
            &mut findings,
            &ObjectPaths::new(&path, &path),
            FindingClass::ResourceLimit,
            Severity::Warning,
            format!(
                "coverage counter(s) {counters} saturated at the maximum counter width; the reported totals are lower bounds"
            ),
            None,
            all_targets,
        );
    }

    let policy_usage = apply_policy(profiles, &mut findings, policy)?;
    let targets = build_target_verdicts(profiles, &findings)?;
    Ok(Evaluation {
        findings,
        targets,
        coverage,
        policy_usage,
    })
}

/// Apply waivers and acknowledgments to already-produced findings, in a
/// deterministic order (waiver entries sorted by id). Waived findings stay in
/// the report with their waiver id; acknowledged findings keep the
/// `INCOMPLETE` verdict and only stop blocking the exit code. Any policy entry
/// that matched nothing is reported, never dropped silently.
///
/// A target-scoped waiver splits its finding into one waived group per applied
/// waiver plus one unwaived group, because the finding-wide `waiver` field is
/// what suppresses a target's verdict.
fn apply_policy(
    profiles: &[TargetProfile],
    findings: &mut Vec<Finding>,
    policy: &Policy,
) -> Result<PolicyUsage> {
    for waiver in &policy.waivers {
        if let Some(targets) = waiver.targets.as_ref() {
            for target in targets {
                if !profiles.iter().any(|profile| &profile.id == target) {
                    return Err(AppError::Config(format!(
                        "policy waiver {:?} names unknown target {:?}",
                        waiver.id, target
                    )));
                }
            }
        }
    }
    let mut waivers = policy.waivers.clone();
    waivers.sort_by(|left, right| left.id.cmp(&right.id));
    let mut acknowledgments = policy.acknowledgments.clone();
    acknowledgments.sort_by(|left, right| left.id.cmp(&right.id));

    let mut applied: BTreeSet<String> = BTreeSet::new();
    let mut partitioned: Vec<Finding> = Vec::with_capacity(findings.len());
    for mut finding in findings.drain(..) {
        let mut groups: BTreeMap<Option<String>, Vec<String>> = BTreeMap::new();
        for target in &finding.targets {
            let waiver = waivers
                .iter()
                .find(|waiver| crate::policy::waiver_applies_to_target(waiver, &finding, target));
            groups
                .entry(waiver.map(|waiver| waiver.id.clone()))
                .or_default()
                .push(target.clone());
        }
        for targets in groups.values_mut() {
            targets.sort();
            targets.dedup();
        }
        if groups.len() <= 1 {
            if let Some(Some(id)) = groups.keys().next() {
                finding.waiver = Some(id.clone());
                applied.insert(id.clone());
            }
            partitioned.push(finding);
            continue;
        }
        for (waiver, targets) in groups {
            let mut group = finding.clone();
            group.targets = targets;
            group.waiver = waiver;
            if let Some(id) = group.waiver.clone() {
                applied.insert(id);
            }
            partitioned.push(group);
        }
    }
    *findings = partitioned;

    for finding in findings.iter_mut() {
        if finding.waiver.is_none() {
            if let Some(ack) = acknowledgments
                .iter()
                .find(|ack| crate::policy::acknowledgment_applies(ack, finding))
            {
                finding.acknowledged = Some(ack.id.clone());
                applied.insert(ack.id.clone());
            }
        }
    }
    let mut unused_waivers = Vec::new();
    for waiver in &policy.waivers {
        if !applied.contains(&waiver.id) {
            unused_waivers.push(waiver.id.clone());
        }
    }
    let mut unused_acknowledgments = Vec::new();
    for acknowledgment in &policy.acknowledgments {
        if !applied.contains(&acknowledgment.id) {
            unused_acknowledgments.push(acknowledgment.id.clone());
        }
    }
    unused_waivers.sort();
    unused_waivers.dedup();
    unused_acknowledgments.sort();
    unused_acknowledgments.dedup();
    let waivers_applied = policy
        .waivers
        .iter()
        .filter(|waiver| applied.contains(&waiver.id))
        .count();
    let acknowledgments_applied = policy
        .acknowledgments
        .iter()
        .filter(|ack| applied.contains(&ack.id))
        .count();
    Ok(PolicyUsage {
        waivers_total: policy.waivers.len(),
        waivers_applied,
        acknowledgments_total: policy.acknowledgments.len(),
        acknowledgments_applied,
        unused_waivers,
        unused_acknowledgments,
    })
}

struct EvaluateContext<'a> {
    dataset: &'a Dataset,
    profiles: &'a [TargetProfile],
    policy: &'a Policy,
}

fn evaluate_object(
    context: &EvaluateContext<'_>,
    paths: &ObjectPaths,
    object: &AnalyzedObject,
    findings: &mut Vec<Finding>,
    coverage: &mut AnalysisCoverage,
    totals: &mut CoverageTotals,
) {
    let dataset = context.dataset;
    let profiles = context.profiles;
    let policy = context.policy;
    let elf = &object.elf;

    if !elf.architecture_supported {
        let targets = target_ids(profiles, |p| {
            p.architecture == elf.architecture
                || profiles.iter().all(|q| q.architecture != elf.architecture)
        });
        push_finding(
            findings,
            paths,
            FindingClass::UnsupportedInput,
            Severity::Warning,
            format!(
                "architecture {} is not analyzed (x86-64 only)",
                elf.architecture
            ),
            None,
            targets,
        );
    }

    let mismatched_arch = target_ids(profiles, |p| p.architecture != elf.architecture);
    if !mismatched_arch.is_empty() {
        push_finding(
            findings,
            paths,
            FindingClass::UnsupportedInput,
            Severity::Warning,
            format!(
                "artifact architecture {} does not match requested target architecture(s)",
                elf.architecture
            ),
            None,
            mismatched_arch,
        );
    }

    if let Some(scan) = elf.instruction_scan.as_ref() {
        let capped_targets = target_ids(profiles, |p| p.architecture == elf.architecture);
        if scan.functions_capped {
            push_finding(
                findings,
                paths,
                FindingClass::ResourceLimit,
                Severity::Warning,
                "function recovery stopped at an explicit function cap; startup classification is incomplete".to_string(),
                None,
                capped_targets.clone(),
            );
        }
        if scan.call_edges_capped {
            push_finding(
                findings,
                paths,
                FindingClass::ResourceLimit,
                Severity::Warning,
                "direct call-edge collection stopped at MAX_CALL_EDGES; startup reachability is incomplete".to_string(),
                None,
                capped_targets.clone(),
            );
        }
        match scan.function_recovery {
            crate::scan::FunctionRecovery::SymtabFallback => push_finding(
                findings,
                paths,
                FindingClass::AnalysisLimit,
                Severity::Warning,
                "function ranges came from the symbol table because .eh_frame yielded no usable executable range; unwind boundaries are unknown".to_string(),
                None,
                capped_targets.clone(),
            ),
            crate::scan::FunctionRecovery::EhFrameUnusable => push_finding(
                findings,
                paths,
                FindingClass::AnalysisLimit,
                Severity::Warning,
                ".eh_frame yielded no usable executable range and no symbol table was available; startup classification is incomplete".to_string(),
                None,
                capped_targets,
            ),
            _ => {}
        }
        totals.add_u64(
            &mut coverage.executable_bytes,
            scan.executable_bytes,
            "executable_bytes",
        );
        totals.add_u64(
            &mut coverage.decoded_bytes,
            scan.decoded_bytes,
            "decoded_bytes",
        );
        totals.add_u32(
            &mut coverage.unknown_instructions,
            scan.unknown_instructions,
            "unknown_instructions",
        );
        totals.add_u32(
            &mut coverage.functions_recovered,
            u32::try_from(scan.functions.len()).unwrap_or(u32::MAX),
            "functions_recovered",
        );
        totals.add_u32(
            &mut coverage.unresolved_indirect_edges,
            scan.unresolved_indirect_edges,
            "unresolved_indirect_edges",
        );
        if let Some(estimate) = scan.functions_total_estimate {
            totals.functions_total_estimate_seen = true;
            totals.add_optional_u32(
                &mut coverage.functions_total_estimate,
                estimate,
                "functions_total_estimate",
            );
        } else {
            totals
                .functions_total_estimate_missing_objects
                .push(object.object_path.clone());
        }
        if scan.duplicate_functions > 0 {
            coverage.notes.push(format!(
                "{}: {} overlapping/duplicate function range(s) ignored",
                object.object_path, scan.duplicate_functions
            ));
        }
        if scan.init_array_partial {
            coverage.notes.push(format!(
                "{}: .init_array has trailing partial bytes (size not a multiple of 8)",
                object.object_path
            ));
        }
        if scan.uncovered_executable_bytes > 0 {
            coverage.notes.push(format!(
                "{}: {} executable byte(s) outside recovered functions (linear-swept)",
                object.object_path, scan.uncovered_executable_bytes
            ));
        }
    }

    evaluate_needed(profiles, paths, object, findings);
    evaluate_imports(dataset, profiles, paths, elf, findings);
    evaluate_linkage(profiles, paths, elf, findings);
    evaluate_static_policy(profiles, paths, elf, findings, policy.require_static);
    evaluate_observed_isa(profiles, paths, elf, findings, coverage);
    evaluate_dispatch(profiles, paths, elf, findings);
}

fn evaluate_declared_isa(
    profiles: &[TargetProfile],
    paths: &ObjectPaths,
    elf: &ElfFacts,
    findings: &mut Vec<Finding>,
    dataset: &Dataset,
) {
    if let Some(bits) = elf.gnu_property_isa_needed_bits {
        if bits & !crate::elf::SUPPORTED_GNU_ISA_1_MASK != 0 {
            push_finding(
                findings,
                paths,
                FindingClass::AnalysisLimit,
                Severity::Warning,
                format!(
                    "GNU_PROPERTY_X86_ISA_1_NEEDED bits {bits:#x} contain unsupported requirement bits (masked out: {:#x})",
                    bits & !crate::elf::SUPPORTED_GNU_ISA_1_MASK
                ),
                None,
                target_ids(profiles, |p| p.architecture == elf.architecture),
            );
        }
    }
    let Some(level) = elf.declared_isa_level.as_deref() else {
        return;
    };
    let Some(declared) = dataset.find_cpu(&elf.architecture, level) else {
        push_finding(
            findings,
            paths,
            FindingClass::AnalysisLimit,
            Severity::Warning,
            format!(
                "declared ISA level {level} has no dataset baseline for {}",
                elf.architecture
            ),
            None,
            target_ids(profiles, |p| p.architecture == elf.architecture),
        );
        return;
    };
    let affected = target_ids(profiles, |p| {
        p.architecture == elf.architecture && !p.cpu.features.is_superset(&declared.features)
    });
    if !affected.is_empty() {
        push_finding(
            findings,
            paths,
            FindingClass::DeclaredIsaUnsupported,
            Severity::Violation,
            format!(
                "GNU property requires {level} (bits {:#x}); target CPU baseline is lower",
                elf.gnu_property_isa_needed_bits.unwrap_or(0)
            ),
            Some(Requirement::Cpu(CpuRequirement {
                features: declared.features.clone(),
                declared_level: Some(level.to_string()),
                observed_level: None,
                effective_unguarded_level: None,
            })),
            affected,
        );
    }
}

fn evaluate_needed(
    profiles: &[TargetProfile],
    paths: &ObjectPaths,
    object: &AnalyzedObject,
    findings: &mut Vec<Finding>,
) {
    let elf = &object.elf;
    let glibc_system_needed: Vec<String> = elf
        .needed
        .iter()
        .filter(|soname| {
            matches!(
                soname.as_str(),
                "libc.so.6" | "libm.so.6" | "libpthread.so.0" | "libdl.so.2" | "librt.so.1"
            )
        })
        .cloned()
        .collect();
    if !glibc_system_needed.is_empty() {
        let musl_targets = target_ids(profiles, |p| {
            p.kind == TargetKind::Os
                && p.abi.kind == AbiKind::Musl
                && p.architecture == elf.architecture
        });
        if !musl_targets.is_empty() {
            push_finding(
                findings,
                paths,
                FindingClass::LinkagePolicyViolation,
                Severity::Violation,
                format!(
                    "DT_NEEDED {} requires a glibc runtime but target ABI is musl",
                    glibc_system_needed.join(", ")
                ),
                None,
                musl_targets,
            );
        }
    }
    if object.dependencies.attempted {
        for edge in &object.dependencies.edges {
            match &edge.state {
                DependencyState::Resolved { via } => push_finding(
                    findings,
                    paths,
                    FindingClass::BundledDependency,
                    Severity::Info,
                    format!(
                        "DT_NEEDED {} resolved to a bundled member via {via}",
                        edge.soname
                    ),
                    None,
                    target_ids(profiles, |p| {
                        p.kind == TargetKind::Os && p.architecture == elf.architecture
                    }),
                ),
                DependencyState::PresentElsewhere => push_finding(
                    findings,
                    paths,
                    FindingClass::UnresolvedDependency,
                    Severity::Warning,
                    format!(
                        "DT_NEEDED {} exists in the archive but is not on the object search path (RPATH/RUNPATH/$ORIGIN)",
                        edge.soname
                    ),
                    None,
                    target_ids(profiles, |p| {
                        p.kind == TargetKind::Os
                            && p.architecture == elf.architecture
                            && !p.abi.provides_library(&edge.soname)
                    }),
                ),
                DependencyState::Unresolved => push_finding(
                    findings,
                    paths,
                    FindingClass::UnresolvedDependency,
                    Severity::Warning,
                    format!(
                        "DT_NEEDED {} is not bundled in the package and target system provisioning is not modeled",
                        edge.soname
                    ),
                    None,
                    target_ids(profiles, |p| {
                        p.kind == TargetKind::Os
                            && p.architecture == elf.architecture
                            && !p.abi.provides_library(&edge.soname)
                    }),
                ),
            }
        }
        for token in &object.dependencies.unsupported_tokens {
            push_finding(
                findings,
                paths,
                FindingClass::UnsupportedRunpathToken,
                Severity::Warning,
                format!(
                    "runpath token {token} is not supported by runpath resolution; the search path may be wider than modeled"
                ),
                None,
                target_ids(profiles, |p| {
                    p.kind == TargetKind::Os && p.architecture == elf.architecture
                }),
            );
        }
        for path in &object.dependencies.unsupported_paths {
            push_finding(
                findings,
                paths,
                FindingClass::UnsupportedRunpathToken,
                Severity::Warning,
                format!(
                    "runpath search path {path} is not supported by runpath resolution; the search path may be wider than modeled"
                ),
                None,
                target_ids(profiles, |p| {
                    p.kind == TargetKind::Os && p.architecture == elf.architecture
                }),
            );
        }
        return;
    }
    for needed in &elf.needed {
        if is_core_soname(needed) {
            continue;
        }
        push_finding(
            findings,
            paths,
            FindingClass::AnalysisLimit,
            Severity::Warning,
            format!(
                "unresolved DT_NEEDED {needed}; the target runtime model does not list it as provided"
            ),
            None,
            target_ids(profiles, |p| {
                p.kind == TargetKind::Os
                    && p.architecture == elf.architecture
                    && !p.abi.provides_library(needed)
            }),
        );
    }
}

fn evaluate_imports(
    dataset: &Dataset,
    profiles: &[TargetProfile],
    paths: &ObjectPaths,
    elf: &ElfFacts,
    findings: &mut Vec<Finding>,
) {
    let glibc_os_targets = target_ids(profiles, |p| {
        p.kind == TargetKind::Os
            && p.abi.kind == AbiKind::Glibc
            && p.architecture == elf.architecture
    });
    let musl_os_targets = target_ids(profiles, |p| {
        p.kind == TargetKind::Os
            && p.abi.kind == AbiKind::Musl
            && p.architecture == elf.architecture
    });
    for import in &elf.imports {
        let version = &import.version;
        if (import.version.namespace.as_deref() == Some("GLIBC")
            || version.kind == VersionKind::Private)
            && !musl_os_targets.is_empty()
        {
            push_finding(
                findings,
                paths,
                FindingClass::LinkagePolicyViolation,
                Severity::Violation,
                format!(
                    "{}@{} from {} uses glibc symbol versioning but target ABI is musl",
                    import.symbol, version.raw, import.soname
                ),
                None,
                musl_os_targets.clone(),
            );
        }
        match version.kind {
            VersionKind::Private => {
                push_finding(
                    findings,
                    paths,
                    FindingClass::GlibcPrivateSymbol,
                    Severity::Violation,
                    format!(
                        "{}@{} from {} uses GLIBC_PRIVATE",
                        import.symbol, version.raw, import.soname
                    ),
                    Some(Requirement::Symbol(SymbolRequirement {
                        soname: import.soname.clone(),
                        namespace: version.namespace.clone().unwrap_or_default(),
                        symbol: import.symbol.clone(),
                        version: version.version.clone().unwrap_or_default(),
                        raw_version: Some(version.raw.clone()),
                    })),
                    target_ids(profiles, |p| {
                        p.kind == TargetKind::Os
                            && p.abi.kind == AbiKind::Glibc
                            && p.architecture == elf.architecture
                    }),
                );
            }
            VersionKind::Supported => {
                let namespace = version.namespace.clone().unwrap_or_default();
                let required_version = version.version.clone().unwrap_or_default();
                let supported: Vec<String> = glibc_os_targets
                    .iter()
                    .filter(|id| {
                        profiles
                            .iter()
                            .find(|profile| &profile.id == *id)
                            .is_some_and(|profile| {
                                profile.abi.provides_symbol(
                                    &import.soname,
                                    &namespace,
                                    &required_version,
                                )
                            })
                    })
                    .cloned()
                    .collect();
                let affected: Vec<String> = glibc_os_targets
                    .iter()
                    .filter(|id| !supported.contains(id))
                    .cloned()
                    .collect();
                if !affected.is_empty() {
                    push_finding(
                        findings,
                        paths,
                        FindingClass::MissingSymbolVersion,
                        Severity::Violation,
                        format!(
                            "{}@{} from {} is not provided by target ABI",
                            import.symbol, version.raw, import.soname
                        ),
                        Some(Requirement::Symbol(SymbolRequirement {
                            soname: import.soname.clone(),
                            namespace: namespace.clone(),
                            symbol: import.symbol.clone(),
                            version: required_version.clone(),
                            raw_version: Some(version.raw.clone()),
                        })),
                        affected,
                    );
                }
                let unmodeled: Vec<String> = supported
                    .iter()
                    .filter(|id| {
                        profiles
                            .iter()
                            .find(|profile| &profile.id == *id)
                            .is_none_or(|profile| {
                                !dataset.provides_import(
                                    profile,
                                    &import.soname,
                                    &import.symbol,
                                    Some(&version.raw),
                                )
                            })
                    })
                    .cloned()
                    .collect();
                if !unmodeled.is_empty() {
                    push_finding(
                        findings,
                        paths,
                        FindingClass::AnalysisLimit,
                        Severity::Warning,
                        format!(
                            "symbol {}@{} is not in the cited symbol inventory; only its {} version requirement was checked",
                            import.symbol, version.raw, namespace
                        ),
                        None,
                        unmodeled,
                    );
                }
                if namespace != "GLIBC" && !musl_os_targets.is_empty() {
                    push_finding(
                        findings,
                        paths,
                        FindingClass::AnalysisLimit,
                        Severity::Warning,
                        format!(
                            "symbol {}@{} from {} requires {} symbol versioning, which is not modeled for musl targets; its availability is unproven",
                            import.symbol, version.raw, import.soname, namespace
                        ),
                        None,
                        musl_os_targets.clone(),
                    );
                }
            }
            VersionKind::Unsupported => {
                let unmodeled: Vec<String> = glibc_os_targets
                    .iter()
                    .chain(musl_os_targets.iter())
                    .filter(|id| {
                        profiles
                            .iter()
                            .find(|profile| &profile.id == *id)
                            .is_none_or(|profile| {
                                !dataset.provides_import(
                                    profile,
                                    &import.soname,
                                    &import.symbol,
                                    Some(&version.raw),
                                )
                            })
                    })
                    .cloned()
                    .collect();
                if !unmodeled.is_empty() {
                    push_finding(
                        findings,
                        paths,
                        FindingClass::AnalysisLimit,
                        Severity::Warning,
                        format!(
                            "unsupported symbol version namespace {} for {}@{} from {}",
                            version.namespace.as_deref().unwrap_or("<unknown>"),
                            import.symbol,
                            version.raw,
                            import.soname
                        ),
                        None,
                        unmodeled,
                    );
                }
            }
        }
    }
    if !elf.unversioned_imports.is_empty() {
        let affected = target_ids(profiles, |p| {
            p.kind == TargetKind::Os && p.architecture == elf.architecture
        });
        if !affected.is_empty() {
            for symbol in &elf.unversioned_imports {
                push_finding(
                    findings,
                    paths,
                    FindingClass::AnalysisLimit,
                    Severity::Warning,
                    format!(
                        "unversioned import {symbol} has no symbol-version evidence and target symbol availability is not modeled"
                    ),
                    None,
                    affected.clone(),
                );
            }
        }
    }
}

fn evaluate_linkage(
    profiles: &[TargetProfile],
    paths: &ObjectPaths,
    elf: &ElfFacts,
    findings: &mut Vec<Finding>,
) {
    let Some(interpreter) = elf.interpreter.as_ref() else {
        return;
    };
    let loader = classify_loader(interpreter);
    for profile in profiles {
        if profile.kind != TargetKind::Os || profile.architecture != elf.architecture {
            continue;
        }
        let violation = match (profile.abi.kind, loader) {
            (AbiKind::Glibc, LoaderKind::Musl) | (AbiKind::Musl, LoaderKind::Glibc) => true,
            (AbiKind::Glibc | AbiKind::Musl, LoaderKind::Unknown) => {
                push_finding(
                    findings,
                    paths,
                    FindingClass::AnalysisLimit,
                    Severity::Warning,
                    format!(
                        "unknown dynamic loader {interpreter} for target {}",
                        profile.id
                    ),
                    None,
                    vec![profile.id.clone()],
                );
                continue;
            }
            _ => false,
        };
        if violation {
            push_finding(
                findings,
                paths,
                FindingClass::LinkagePolicyViolation,
                Severity::Violation,
                format!(
                    "interpreter {interpreter} is {:?} but target {} expects {:?}",
                    loader, profile.id, profile.abi.kind
                ),
                None,
                vec![profile.id.clone()],
            );
        }
    }
}

fn evaluate_static_policy(
    profiles: &[TargetProfile],
    paths: &ObjectPaths,
    elf: &ElfFacts,
    findings: &mut Vec<Finding>,
    require_static: bool,
) {
    if !require_static {
        return;
    }
    let mut linkage = Vec::new();
    if let Some(interpreter) = elf.interpreter.as_ref() {
        linkage.push(format!("PT_INTERP {interpreter}"));
    }
    for needed in &elf.needed {
        linkage.push(format!("DT_NEEDED {needed}"));
    }
    if linkage.is_empty() {
        return;
    }
    push_finding(
        findings,
        paths,
        FindingClass::LinkagePolicyViolation,
        Severity::Violation,
        format!(
            "--require-static: dynamic linkage is not allowed ({})",
            linkage.join(", ")
        ),
        None,
        target_ids(profiles, |_| true),
    );
}

fn evaluate_observed_isa(
    profiles: &[TargetProfile],
    paths: &ObjectPaths,
    elf: &ElfFacts,
    findings: &mut Vec<Finding>,
    coverage: &mut AnalysisCoverage,
) {
    let Some(scan) = elf.instruction_scan.as_ref() else {
        return;
    };
    let arch_targets = target_ids(profiles, |p| p.architecture == elf.architecture);

    for feature in &scan.unmapped_features {
        push_finding(
            findings,
            paths,
            FindingClass::AnalysisLimit,
            Severity::Warning,
            format!(
                "instruction uses CPU feature {feature} outside the curated x86-64 mapping; requirement not evaluated (linear sweep of executable sections)"
            ),
            None,
            arch_targets.clone(),
        );
    }
    if scan.unknown_instructions > 0 {
        push_finding(
            findings,
            paths,
            FindingClass::AnalysisLimit,
            Severity::Warning,
            format!(
                "{} undecodable byte(s) in executable sections (linear sweep; may include non-code bytes)",
                scan.unknown_instructions
            ),
            None,
            arch_targets.clone(),
        );
    }
    if scan.truncated {
        push_finding(
            findings,
            paths,
            FindingClass::ResourceLimit,
            Severity::Warning,
            format!(
                "instruction scan truncated at decode caps ({} decoded bytes, {} instructions)",
                scan.decoded_bytes, scan.instruction_count
            ),
            None,
            arch_targets.clone(),
        );
    }
    if scan.eh_frame_truncated {
        push_finding(
            findings,
            paths,
            FindingClass::ResourceLimit,
            Severity::Warning,
            "function recovery truncated at the .eh_frame FDE cap".to_string(),
            None,
            arch_targets.clone(),
        );
    }
    if let Some(error) = &scan.eh_frame_error {
        coverage.notes.push(format!(
            "{}: malformed .eh_frame ({error}); function recovery unavailable, linear sweep only",
            paths.object_path
        ));
        push_finding(
            findings,
            paths,
            FindingClass::AnalysisLimit,
            Severity::Warning,
            format!(
                "malformed .eh_frame ({error}); function recovery unavailable, linear sweep only"
            ),
            None,
            arch_targets.clone(),
        );
    }
    if !scan.has_eh_frame && !scan.has_symtab && scan.eh_frame_error.is_none() {
        let matters = target_ids(profiles, |p| {
            p.architecture == elf.architecture
                && !p.cpu.features.is_superset(&scan.observed_features)
        });
        if !matters.is_empty() {
            coverage.notes.push(format!(
                "{}: no .eh_frame and no symbol table; function recovery unavailable, linear sweep only",
                paths.object_path
            ));
            push_finding(
                findings,
                paths,
                FindingClass::AnalysisLimit,
                Severity::Warning,
                "no .eh_frame and no symbol table: function recovery unavailable; startup classification is impossible for the unsupported instructions found"
                    .to_string(),
                None,
                matters,
            );
        }
    }

    if scan.observed_features.is_empty() {
        return;
    }
    let startup_features = &scan.startup_features;

    if !startup_features.is_empty() {
        let affected_startup = target_ids(profiles, |p| {
            p.architecture == elf.architecture && !p.cpu.features.is_superset(startup_features)
        });
        if !affected_startup.is_empty() {
            let missing_set = missing_features(profiles, &affected_startup, startup_features, None);
            let sample = scan
                .samples
                .iter()
                .find(|s| s.startup && s.features.iter().any(|f| missing_set.contains(f)));
            let (example, features_used, location) = match sample {
                Some(sample) => {
                    let reason = sample
                        .startup_reason
                        .clone()
                        .unwrap_or_else(|| "startup path".to_string());
                    let function_note = sample
                        .function
                        .clone()
                        .map(|f| format!(" in {f}"))
                        .unwrap_or_default();
                    (
                        format!(
                            "instruction {} at {:#x} in {}{} ({reason})",
                            sample.code, sample.virtual_address, sample.section, function_note
                        ),
                        sample.features.join(", "),
                        Some(Location {
                            file_offset: Some(sample.file_offset),
                            virtual_address: Some(sample.virtual_address),
                            section: Some(sample.section.clone()),
                            symbol_or_function: sample.function.clone(),
                        }),
                    )
                }
                None => ("code".to_string(), String::new(), None),
            };
            push_finding_at(
                findings,
                paths,
                FindingDraft {
                    class: FindingClass::StartupIsaUnsupported,
                    severity: Severity::Violation,
                    evidence: format!(
                        "startup-reachable {example} requires [{}] which the target lacks — incompatible with target on startup path (missing: {})",
                        features_used,
                        missing_set.iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                    requirement: Some(Requirement::Cpu(CpuRequirement {
                        features: scan.observed_features.clone(),
                        declared_level: elf.declared_isa_level.clone(),
                        observed_level: scan.observed_level.clone(),
                        effective_unguarded_level: scan.observed_level.clone(),
                    })),
                    location,
                    targets: affected_startup,
                },
            );
        }
    }

    let affected_unguarded = target_ids(profiles, |p| {
        if p.architecture != elf.architecture {
            return false;
        }
        scan.observed_features
            .difference(&p.cpu.features)
            .any(|f| !startup_features.contains(f))
    });
    if affected_unguarded.is_empty() {
        return;
    }
    let proven = proven_guarded_features(scan);
    let effective_features: BTreeSet<String> = scan
        .observed_features
        .difference(startup_features)
        .filter(|feature| !proven.contains(*feature))
        .cloned()
        .collect();
    if effective_features.is_empty() {
        return;
    }
    let missing_set = missing_features(
        profiles,
        &affected_unguarded,
        &effective_features,
        Some(startup_features),
    );
    if missing_set.is_empty() {
        return;
    }
    let missing: Vec<String> = missing_set.iter().cloned().collect();
    let effective_level = cpu::observed_level_for(&effective_features).map(str::to_string);
    // Evidence must point at an instruction that is actually unsupported on an
    // affected target, not merely the first feature-carrying instruction, and
    // never at one inside a proven guarded range.
    let sample = scan.samples.iter().find(|sample| {
        !sample.startup
            && sample
                .features
                .iter()
                .any(|feature| missing_set.contains(feature))
    });
    let (example, features_used, location) = match sample {
        Some(sample) => (
            format!(
                "{} at {:#x} in {}",
                sample.code, sample.virtual_address, sample.section
            ),
            sample.features.join(", "),
            Some(Location {
                file_offset: Some(sample.file_offset),
                virtual_address: Some(sample.virtual_address),
                section: Some(sample.section.clone()),
                symbol_or_function: sample.function.clone(),
            }),
        ),
        None => ("observed instructions".to_string(), String::new(), None),
    };
    push_finding_at(
        findings,
        paths,
        FindingDraft {
            class: FindingClass::UnguardedIsa,
            severity: Severity::Violation,
            evidence: format!(
                "observed instructions need CPU features beyond the target baseline (observed level {}; missing on some affected targets: {}); e.g. {} requires [{}] — may fault if executed (linear sweep; may include non-code bytes)",
                scan.observed_level.as_deref().unwrap_or("unknown"),
                missing.join(", "),
                example,
                features_used
            ),
            requirement: Some(Requirement::Cpu(CpuRequirement {
                features: effective_features,
                declared_level: elf.declared_isa_level.clone(),
                observed_level: scan.observed_level.clone(),
                effective_unguarded_level: effective_level,
            })),
            location,
            targets: affected_unguarded,
        },
    );
}

/// Features whose every observed use in this object is inside a proven
/// dispatch guard. A feature stays unproven when any of its uses sits in a
/// function without a proof, in a startup function, or outside every recovered
/// function range, because a partial guard proves nothing about the whole
/// object.
fn proven_guarded_features(scan: &crate::scan::InstructionScan) -> BTreeSet<String> {
    let mut proven: BTreeSet<String> = BTreeSet::new();
    for idiom in &scan.dispatch {
        let Some(proof) = idiom.proof.as_ref() else {
            continue;
        };
        for feature in &proof.covered_features {
            if proven.contains(feature)
                || scan.startup_features.contains(feature)
                || scan.linear_region_features.contains(feature)
            {
                continue;
            }
            let covered = scan.functions.iter().all(|function| {
                if !function.features.contains(feature) {
                    return true;
                }
                if function.startup {
                    return false;
                }
                scan.dispatch.iter().any(|other| {
                    other.proof.as_ref().is_some_and(|proof| {
                        proof.covered_features.contains(feature) && other.start == function.start
                    })
                })
            });
            if covered {
                proven.insert(feature.clone());
            }
        }
    }
    proven
}

fn evaluate_dispatch(
    profiles: &[TargetProfile],
    paths: &ObjectPaths,
    elf: &ElfFacts,
    findings: &mut Vec<Finding>,
) {
    let Some(scan) = elf.instruction_scan.as_ref() else {
        return;
    };
    let affected = target_ids(profiles, |p| {
        p.architecture == elf.architecture && !p.cpu.features.is_superset(&scan.observed_features)
    });
    if affected.is_empty() {
        return;
    }
    if !elf.ifunc_symbols.is_empty() {
        push_finding(
            findings,
            paths,
            FindingClass::UnknownDispatch,
            Severity::Warning,
            format!(
                "IFUNC resolver symbol(s) {} present; dispatch is not analyzed, guarded execution cannot be proven",
                elf.ifunc_symbols.join(", ")
            ),
            None,
            affected.clone(),
        );
    }
    for idiom in &scan.dispatch {
        let kind = match (idiom.cpuid, idiom.xgetbv) {
            (true, true) => "CPUID/XGETBV",
            (true, false) => "CPUID",
            (false, true) => "XGETBV",
            _ => continue,
        };
        let function = idiom
            .function
            .clone()
            .unwrap_or_else(|| format!("{:#x}", idiom.start));
        if let Some(proof) = idiom.proof.as_ref() {
            push_finding_at(
                findings,
                paths,
                FindingDraft {
                    class: FindingClass::SafeDispatched,
                    severity: Severity::Info,
                    evidence: format!(
                        "{kind} idiom in function {function} at {:#x} is guarded by {}; abigate proved every path to the guarded range {} only reaches it through that predicate, so [{}] cannot execute on a target lacking it (bounded proof: other dispatch in this object may still be unproven)",
                        idiom.start,
                        proof.predicate,
                        describe_ranges(&proof.guarded_ranges),
                        proof.covered_features.join(", ")
                    ),
                    requirement: None,
                    location: Some(Location {
                        file_offset: None,
                        virtual_address: Some(proof.guard_va),
                        section: None,
                        symbol_or_function: proof.function.clone(),
                    }),
                    targets: affected.clone(),
                },
            );
            continue;
        }
        push_finding(
            findings,
            paths,
            FindingClass::UnknownDispatch,
            Severity::Warning,
            format!(
                "{kind} idiom in function {function} at {:#x}; dispatch is not analyzed, guarded execution cannot be proven",
                idiom.start
            ),
            None,
            affected.clone(),
        );
    }
}

fn describe_ranges(ranges: &[(u64, u64)]) -> String {
    ranges
        .iter()
        .map(|(start, end)| format!("{start:#x}-{end:#x}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn build_target_verdicts(
    profiles: &[TargetProfile],
    findings: &[Finding],
) -> Result<Vec<TargetVerdict>> {
    let mut states: Vec<(Verdict, Vec<String>)> = profiles
        .iter()
        .map(|_| (Verdict::Pass, Vec::new()))
        .collect();
    for finding in findings {
        if finding.waiver.is_some() {
            continue;
        }
        for target_id in &finding.targets {
            let Some(index) = profiles.iter().position(|p| &p.id == target_id) else {
                return Err(AppError::Input(format!(
                    "evaluation produced unknown target: {target_id}"
                )));
            };
            let Some(state) = states.get_mut(index) else {
                return Err(AppError::Input(format!(
                    "evaluation produced missing target state: {target_id}"
                )));
            };
            match finding.severity {
                Severity::Violation => {
                    state.0 = Verdict::Fail;
                    state.1.push(finding.evidence.clone());
                }
                Severity::Warning => {
                    if state.0 != Verdict::Fail {
                        state.0 = Verdict::Incomplete;
                    }
                    state.1.push(finding.evidence.clone());
                }
                Severity::Info => {}
            }
        }
    }
    Ok(profiles
        .iter()
        .zip(states)
        .map(|(profile, (verdict, mut root_causes))| {
            let mut verdict = verdict;
            if profile.provisional && verdict != Verdict::Fail {
                verdict = Verdict::Incomplete;
                root_causes.push(
                    "target dataset is provisional; compatibility could not be established"
                        .to_string(),
                );
            }
            root_causes.sort();
            root_causes.dedup();
            TargetVerdict {
                target: profile.id.clone(),
                architecture: profile.architecture.clone(),
                cpu: profile.cpu.id.clone(),
                abi_kind: format!("{:?}", profile.abi.kind).to_lowercase(),
                verdict,
                root_causes,
                provisional: profile.provisional,
            }
        })
        .collect())
}

fn version_numbers(text: &str) -> Option<Vec<u64>> {
    if text.is_empty() {
        return None;
    }
    text.split('.')
        .map(|component| {
            if component.is_empty() || !component.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                component.parse::<u64>().ok()
            }
        })
        .collect()
}

fn compare_versions(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    let left = version_numbers(left)?;
    let right = version_numbers(right)?;
    Some(left.cmp(&right))
}

struct GlibcRequirement {
    version: String,
    symbol: String,
    object_path: String,
    layer: Option<String>,
}

fn max_glibc_requirement(artifact: &AnalyzedArtifact) -> Option<GlibcRequirement> {
    let mut best: Option<(Vec<u64>, GlibcRequirement)> = None;
    for object in &artifact.objects {
        for import in &object.elf.imports {
            if import.version.namespace.as_deref() != Some("GLIBC") {
                continue;
            }
            let Some(version) = import.version.version.clone() else {
                continue;
            };
            let Some(numbers) = version_numbers(&version) else {
                continue;
            };
            let replace = best
                .as_ref()
                .is_none_or(|(current, _)| numbers.as_slice() > current.as_slice());
            if replace {
                best = Some((
                    numbers,
                    GlibcRequirement {
                        version,
                        symbol: import.symbol.clone(),
                        object_path: object.object_path.clone(),
                        layer: object.layer.clone(),
                    },
                ));
            }
        }
    }
    best.map(|(_, requirement)| requirement)
}

const KNOWN_NON_LINUX_PLATFORM_PREFIXES: &[&str] = &[
    "macosx_",
    "freebsd_",
    "openbsd_",
    "netbsd_",
    "aix_",
    "sunos_",
    "cygwin_",
    "emscripten_",
    "wasi_",
    "android_",
    "ios_",
    "win_",
];

fn is_known_non_linux_platform(platform: &str) -> bool {
    let lowered = platform.to_ascii_lowercase();
    if lowered == "win32" {
        return true;
    }
    KNOWN_NON_LINUX_PLATFORM_PREFIXES
        .iter()
        .any(|prefix| lowered.starts_with(prefix))
}

fn wheel_tag_architecture_findings(
    findings: &mut Vec<Finding>,
    paths: &ObjectPaths,
    platform_tag: &str,
    tag_arch: &str,
    elf_architectures: &[String],
    all_targets: &[String],
) {
    let tag_is_x86 = tag_arch == "x86_64";
    let contains_x86 = elf_architectures.iter().any(|a| a == "x86_64");
    let foreign_arch = elf_architectures
        .iter()
        .any(|architecture| architecture != "x86_64");
    if tag_is_x86 && foreign_arch {
        push_finding(
            findings,
            paths,
            FindingClass::PackageTagMismatch,
            Severity::Violation,
            format!(
                "wheel platform tag {platform_tag} targets {tag_arch} but contains objects for other architectures"
            ),
            None,
            all_targets.to_vec(),
        );
    }
    if !tag_is_x86 && contains_x86 {
        push_finding(
            findings,
            paths,
            FindingClass::PackageTagMismatch,
            Severity::Violation,
            format!(
                "wheel platform tag {platform_tag} targets {tag_arch} but contains x86_64 ELF objects"
            ),
            None,
            all_targets.to_vec(),
        );
    }
}

fn evaluate_wheel_declarations(
    dataset: &Dataset,
    profiles: &[TargetProfile],
    artifact: &AnalyzedArtifact,
    wheel: &WheelDeclarations,
    findings: &mut Vec<Finding>,
    coverage: &mut AnalysisCoverage,
) {
    let path = artifact.path.clone();
    let paths = ObjectPaths::new(&path, &path);
    let all_targets = target_ids(profiles, |_| true);
    let arch_targets = target_ids(profiles, |p| p.architecture == "x86_64");

    if let Some(limit_path) = wheel.metadata_limit.as_deref() {
        push_finding(
            findings,
            &paths,
            FindingClass::ResourceLimit,
            Severity::Warning,
            format!(
                "wheel metadata {limit_path} exceeds the package metadata cap; wheel consistency was not evaluated"
            ),
            None,
            all_targets.clone(),
        );
        return;
    }
    if wheel.tags.is_empty() {
        push_finding(
            findings,
            &paths,
            FindingClass::AnalysisLimit,
            Severity::Warning,
            "wheel metadata lists no platform Tag entries; PEP 600 tag consistency was not evaluated"
                .to_string(),
            None,
            all_targets.clone(),
        );
    }

    let elf_architectures: Vec<String> = artifact
        .objects
        .iter()
        .map(|object| object.elf.architecture.clone())
        .collect();

    for tag in &wheel.tags {
        let platform = package::classify_platform(&tag.platform);
        match platform {
            package::PlatformClass::Any => {
                push_finding(
                    findings,
                    &paths,
                    FindingClass::PackageTagMismatch,
                    Severity::Violation,
                    format!(
                        "wheel platform tag {} declares platform-independent contents, but the wheel contains ELF objects",
                        tag.platform
                    ),
                    None,
                    all_targets.clone(),
                );
            }
            package::PlatformClass::Manylinux { major, minor, arch } => {
                if arch.is_empty() {
                    push_finding(
                        findings,
                        &paths,
                        FindingClass::AnalysisLimit,
                        Severity::Warning,
                        format!(
                            "wheel platform tag {} names no architecture; tag consistency was not evaluated",
                            tag.platform
                        ),
                        None,
                        all_targets.clone(),
                    );
                    continue;
                }
                wheel_tag_architecture_findings(
                    findings,
                    &paths,
                    &tag.platform,
                    &arch,
                    &elf_architectures,
                    &all_targets,
                );
                let ceiling = format!("{major}.{minor}");
                if let Some(requirement) = max_glibc_requirement(artifact) {
                    let exceeds = compare_versions(&requirement.version, &ceiling)
                        .is_some_and(|ordering| ordering == std::cmp::Ordering::Greater);
                    if exceeds {
                        push_finding(
                            findings,
                            &ObjectPaths::with_layer(
                                &path,
                                &requirement.object_path,
                                requirement.layer.as_deref(),
                            ),
                            FindingClass::PackageTagMismatch,
                            Severity::Violation,
                            format!(
                                "wheel platform tag {} declares a glibc {ceiling} ceiling, but a contained ELF ({}) requires {}@GLIBC_{}",
                                tag.platform, requirement.object_path, requirement.symbol, requirement.version
                            ),
                            None,
                            all_targets.clone(),
                        );
                    }
                }
            }
            package::PlatformClass::Musllinux { arch, .. } => {
                if arch.is_empty() {
                    push_finding(
                        findings,
                        &paths,
                        FindingClass::AnalysisLimit,
                        Severity::Warning,
                        format!(
                            "wheel platform tag {} names no architecture; tag consistency was not evaluated",
                            tag.platform
                        ),
                        None,
                        all_targets.clone(),
                    );
                    continue;
                }
                wheel_tag_architecture_findings(
                    findings,
                    &paths,
                    &tag.platform,
                    &arch,
                    &elf_architectures,
                    &all_targets,
                );
                for object in &artifact.objects {
                    let Some(interpreter) = object.elf.interpreter.as_ref() else {
                        continue;
                    };
                    if classify_loader(interpreter) == LoaderKind::Glibc {
                        push_finding(
                            findings,
                            &ObjectPaths::with_layer(
                                &path,
                                &object.object_path,
                                object.layer.as_deref(),
                            ),
                            FindingClass::PackageTagMismatch,
                            Severity::Violation,
                            format!(
                                "wheel platform tag {} targets musl but a contained ELF ({}) uses the glibc loader {interpreter}",
                                tag.platform, object.object_path
                            ),
                            None,
                            all_targets.clone(),
                        );
                    }
                }
            }
            package::PlatformClass::Linux { arch } => {
                if arch.is_empty() {
                    push_finding(
                        findings,
                        &paths,
                        FindingClass::AnalysisLimit,
                        Severity::Warning,
                        format!(
                            "wheel platform tag {} names no architecture; tag consistency was not evaluated",
                            tag.platform
                        ),
                        None,
                        all_targets.clone(),
                    );
                    continue;
                }
                wheel_tag_architecture_findings(
                    findings,
                    &paths,
                    &tag.platform,
                    &arch,
                    &elf_architectures,
                    &all_targets,
                );
                coverage.notes.push(format!(
                    "{}: platform tag {} declares no glibc baseline; PEP 600 tag consistency was not evaluated",
                    path, tag.platform
                ));
            }
            package::PlatformClass::Other => {
                if is_known_non_linux_platform(&tag.platform) {
                    if artifact.objects.is_empty() {
                        coverage.notes.push(format!(
                            "{}: platform tag {} declares a non-Linux platform; the wheel contains no ELF objects",
                            path, tag.platform
                        ));
                    } else {
                        push_finding(
                            findings,
                            &paths,
                            FindingClass::PackageTagMismatch,
                            Severity::Violation,
                            format!(
                                "wheel platform tag {} declares a non-Linux platform, but the wheel contains {} Linux ELF object(s)",
                                tag.platform,
                                artifact.objects.len()
                            ),
                            None,
                            all_targets.clone(),
                        );
                    }
                } else {
                    push_finding(
                        findings,
                        &paths,
                        FindingClass::AnalysisLimit,
                        Severity::Warning,
                        format!(
                            "wheel platform tag {} is not a recognized platform tag; tag consistency was not evaluated",
                            tag.platform
                        ),
                        None,
                        all_targets.clone(),
                    );
                }
            }
        }
    }

    if let Some(label) = wheel.variant_label_in_filename.as_ref() {
        let Some(variant) = wheel.variant.as_ref() else {
            push_finding(
                findings,
                &paths,
                FindingClass::PackageTagMismatch,
                Severity::Violation,
                format!(
                    "wheel filename declares variant label {label} but the wheel carries no variant metadata file"
                ),
                None,
                all_targets,
            );
            return;
        };
        if !variant.supported_schema {
            push_finding(
                findings,
                &paths,
                FindingClass::AnalysisLimit,
                Severity::Warning,
                format!(
                    "variant metadata schema {} is not a supported PEP 825 major version; variant consistency was not evaluated",
                    variant.schema_version.as_deref().unwrap_or("<missing>")
                ),
                None,
                all_targets.clone(),
            );
            return;
        }
        if !variant.declared_labels.iter().any(|key| key == label) {
            push_finding(
                findings,
                &paths,
                FindingClass::PackageTagMismatch,
                Severity::Violation,
                format!(
                    "variant metadata declares label(s) {} but the wheel filename declares variant label {label}",
                    describe_labels(&variant.declared_labels)
                ),
                None,
                all_targets.clone(),
            );
        }
        for property in &variant.unsupported_properties {
            push_finding(
                findings,
                &paths,
                FindingClass::AnalysisLimit,
                Severity::Warning,
                format!(
                    "PEP 825 property {property} is not evaluated; variant compatibility was not established"
                ),
                None,
                all_targets.clone(),
            );
        }
        if let Some(level) = package::variant_level(variant) {
            let declared = level.levels.join("/");
            if !level.uninterpreted.is_empty() {
                push_finding(
                    findings,
                    &paths,
                    FindingClass::AnalysisLimit,
                    Severity::Warning,
                    format!(
                        "variant property {} :: {} :: {} lists values that do not map to an x86-64 level; variant consistency was not evaluated for them",
                        level.namespace, level.feature, level.uninterpreted.join("/")
                    ),
                    None,
                    arch_targets.clone(),
                );
            }
            if level.levels.is_empty() {
                coverage.notes.push(format!(
                    "{path}: variant property {} :: {} carries no interpretable x86-64 level",
                    level.namespace, level.feature
                ));
                return;
            }
            let baselines: Vec<(String, BTreeSet<String>)> = level
                .levels
                .iter()
                .filter_map(|level| {
                    dataset
                        .find_cpu("x86_64", level)
                        .map(|baseline| (level.to_string(), baseline.features.clone()))
                })
                .collect();
            let Some(highest) = baselines.last().map(|(level, _)| level.clone()) else {
                push_finding(
                    findings,
                    &paths,
                    FindingClass::AnalysisLimit,
                    Severity::Warning,
                    format!(
                        "variant level {declared} has no dataset baseline for x86_64; variant consistency was not evaluated"
                    ),
                    None,
                    arch_targets,
                );
                return;
            };
            let unable = target_ids(profiles, |profile| {
                profile.architecture == "x86_64"
                    && !baselines
                        .iter()
                        .any(|(_, features)| profile.cpu.features.is_superset(features))
            });
            if !unable.is_empty() {
                push_finding(
                    findings,
                    &paths,
                    FindingClass::PackageTagMismatch,
                    Severity::Violation,
                    format!(
                        "wheel variant declares {} :: {} :: {}, which the target CPU baseline does not provide",
                        level.namespace, level.feature, declared
                    ),
                    None,
                    unable,
                );
            }
            let observed: Vec<String> = artifact
                .objects
                .iter()
                .filter_map(|object| object.elf.instruction_scan.as_ref())
                .filter_map(|scan| scan.observed_level.clone())
                .collect();
            if let Some(observed_level) = highest_level(&observed) {
                let lies = package::level_rank(&observed_level) > package::level_rank(&highest);
                if lies {
                    push_finding(
                        findings,
                        &paths,
                        FindingClass::PackageTagMismatch,
                        Severity::Violation,
                        format!(
                            "wheel variant declares {} :: {} :: {}, but contained ELF objects observe {}",
                            level.namespace, level.feature, declared, observed_level
                        ),
                        None,
                        arch_targets.clone(),
                    );
                }
            }
        }
    }
}

fn describe_labels(labels: &[String]) -> String {
    if labels.is_empty() {
        "<none>".to_string()
    } else {
        labels.join(", ")
    }
}

fn highest_level(levels: &[String]) -> Option<String> {
    levels
        .iter()
        .max_by_key(|level| package::level_rank(level))
        .cloned()
        .filter(|level| package::level_rank(level) > 0)
}

const NPM_OS_VALUES: &[&str] = &[
    "aix", "android", "cygwin", "darwin", "freebsd", "haiku", "linux", "netbsd", "openbsd",
    "sunos", "win32",
];

const NPM_CPU_VALUES: &[&str] = &[
    "arm", "arm64", "ia32", "loong64", "mips", "mipsel", "ppc", "ppc64", "riscv64", "s390",
    "s390x", "x64", "x86_64",
];

const NPM_LIBC_VALUES: &[&str] = &["glibc", "glibc-dynamic", "musl", "musl-dynamic"];

fn canonical_os(value: &str) -> &str {
    value
}

fn canonical_cpu(value: &str) -> &str {
    if value == "x86_64" {
        "x64"
    } else {
        value
    }
}

fn canonical_libc(value: &str) -> &str {
    match value {
        "glibc-dynamic" => "glibc",
        "musl-dynamic" => "musl",
        other => other,
    }
}

#[derive(Clone, Debug, Default)]
struct DeclarationValues {
    positives: Vec<String>,
    negations: Vec<String>,
    unknown: Vec<String>,
}

impl DeclarationValues {
    fn parse(values: &[String], known: &[&str], canonicalize: fn(&str) -> &str) -> Self {
        let mut declaration = DeclarationValues::default();
        for value in values {
            let (negated, name) = match value.strip_prefix('!') {
                Some(name) => (true, name),
                None => (false, value.as_str()),
            };
            if name.is_empty() || !known.contains(&name) {
                if !declaration.unknown.contains(value) {
                    declaration.unknown.push(value.clone());
                }
                continue;
            }
            let canonical = canonicalize(name).to_string();
            if negated {
                if !declaration.negations.contains(&canonical) {
                    declaration.negations.push(canonical);
                }
            } else if !declaration.positives.contains(&canonical) {
                declaration.positives.push(canonical);
            }
        }
        declaration
    }

    fn is_empty(&self) -> bool {
        self.positives.is_empty() && self.negations.is_empty() && self.unknown.is_empty()
    }

    fn excludes(&self, value: &str) -> bool {
        if self.negations.iter().any(|negated| negated == value) {
            return true;
        }
        !self.positives.is_empty() && !self.positives.iter().any(|positive| positive == value)
    }
}

fn npm_cpu_for_architecture(architecture: &str) -> Option<&'static str> {
    match architecture {
        "x86_64" => Some("x64"),
        "aarch64" => Some("arm64"),
        "i386" | "x86" => Some("ia32"),
        "arm" => Some("arm"),
        "powerpc" => Some("ppc"),
        "powerpc64" => Some("ppc64"),
        "s390x" => Some("s390x"),
        "mips" => Some("mips"),
        "loongarch64" => Some("loong64"),
        _ => None,
    }
}

fn evaluate_node_declarations(
    profiles: &[TargetProfile],
    artifact: &AnalyzedArtifact,
    node: &NodeDeclarations,
    findings: &mut Vec<Finding>,
    coverage: &mut AnalysisCoverage,
) {
    let path = artifact.path.clone();
    let paths = ObjectPaths::new(&path, &path);
    let all_targets = target_ids(profiles, |_| true);

    for note in &node.notes {
        if note.contains("declares no cpu/os/libc fields") {
            continue;
        }
        push_finding(
            findings,
            &paths,
            FindingClass::AnalysisLimit,
            Severity::Warning,
            note.clone(),
            None,
            all_targets.clone(),
        );
    }

    let os_declaration = DeclarationValues::parse(&node.declared_os, NPM_OS_VALUES, canonical_os);
    let cpu_declaration =
        DeclarationValues::parse(&node.declared_cpu, NPM_CPU_VALUES, canonical_cpu);
    let libc_declaration =
        DeclarationValues::parse(&node.declared_libc, NPM_LIBC_VALUES, canonical_libc);

    for (field, declaration) in [
        ("os", &os_declaration),
        ("cpu", &cpu_declaration),
        ("libc", &libc_declaration),
    ] {
        if !declaration.unknown.is_empty() {
            push_finding(
                findings,
                &paths,
                FindingClass::AnalysisLimit,
                Severity::Warning,
                format!(
                    "package.json declares unknown {field} value(s) {}; declaration consistency was not evaluated for them",
                    declaration.unknown.join(", ")
                ),
                None,
                all_targets.clone(),
            );
        }
    }

    for object in &artifact.objects {
        let object_paths =
            ObjectPaths::with_layer(&path, &object.object_path, object.layer.as_deref());

        if !os_declaration.is_empty()
            && os_declaration.unknown.is_empty()
            && os_declaration.excludes("linux")
        {
            push_finding(
                findings,
                &object_paths,
                FindingClass::PackageTagMismatch,
                Severity::Violation,
                format!(
                    "package.json declares os {:?}, which excludes linux, but {} contains a Linux ELF object",
                    node.declared_os, object.object_path
                ),
                None,
                all_targets.clone(),
            );
        }

        if !cpu_declaration.is_empty() && cpu_declaration.unknown.is_empty() {
            match npm_cpu_for_architecture(&object.elf.architecture) {
                Some(cpu) => {
                    if cpu_declaration.excludes(cpu) {
                        push_finding(
                            findings,
                            &object_paths,
                            FindingClass::PackageTagMismatch,
                            Severity::Violation,
                            format!(
                                "package.json declares cpu {:?}, which excludes {cpu}, but {} contains a {} ELF object",
                                node.declared_cpu, object.object_path, object.elf.architecture
                            ),
                            None,
                            all_targets.clone(),
                        );
                    }
                }
                None => {
                    push_finding(
                        findings,
                        &object_paths,
                        FindingClass::AnalysisLimit,
                        Severity::Warning,
                        format!(
                            "package.json declares cpu {:?}, but {} has architecture {}, which has no npm cpu name; declaration consistency was not evaluated",
                            node.declared_cpu, object.object_path, object.elf.architecture
                        ),
                        None,
                        all_targets.clone(),
                    );
                }
            }
        }

        if !libc_declaration.is_empty() && libc_declaration.unknown.is_empty() {
            match object.elf.interpreter.as_ref() {
                Some(interpreter) => match classify_loader(interpreter) {
                    LoaderKind::Glibc => {
                        if libc_declaration.excludes("glibc") {
                            push_finding(
                                findings,
                                &object_paths,
                                FindingClass::PackageTagMismatch,
                                Severity::Violation,
                                format!(
                                    "package.json declares libc {:?}, which excludes glibc, but {} uses the glibc loader {interpreter}",
                                    node.declared_libc, object.object_path
                                ),
                                None,
                                all_targets.clone(),
                            );
                        }
                    }
                    LoaderKind::Musl => {
                        if libc_declaration.excludes("musl") {
                            push_finding(
                                findings,
                                &object_paths,
                                FindingClass::PackageTagMismatch,
                                Severity::Violation,
                                format!(
                                    "package.json declares libc {:?}, which excludes musl, but {} uses the musl loader {interpreter}",
                                    node.declared_libc, object.object_path
                                ),
                                None,
                                all_targets.clone(),
                            );
                        }
                    }
                    LoaderKind::Unknown => {
                        push_finding(
                            findings,
                            &object_paths,
                            FindingClass::AnalysisLimit,
                            Severity::Warning,
                            format!(
                                "package.json declares libc {:?}, but the loader {interpreter} of {} is not recognized; declaration consistency was not evaluated",
                                node.declared_libc, object.object_path
                            ),
                            None,
                            all_targets.clone(),
                        );
                    }
                },
                None => {
                    coverage.notes.push(format!(
                        "{}: package.json declares libc {:?}, but {} has no PT_INTERP; no loader claim was compared",
                        path, node.declared_libc, object.object_path
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_evaluation_target_is_controlled_error() {
        let profiles = Vec::new();
        let findings = vec![Finding {
            id: "F-001".to_string(),
            class: FindingClass::UnsupportedInput,
            severity: Severity::Warning,
            artifact_path: "artifact".to_string(),
            object_path: "artifact".to_string(),
            layer: None,
            location: None,
            evidence: "evidence".to_string(),
            requirement: None,
            targets: vec!["absent".to_string()],
            waiver: None,
            acknowledged: None,
        }];

        let error = build_target_verdicts(&profiles, &findings)
            .expect_err("unknown evaluation targets must not silently pass");
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("unknown target"));
    }

    fn finding(severity: Severity, waiver: Option<&str>, target: &str) -> Finding {
        Finding {
            id: "F-001".to_string(),
            class: FindingClass::AnalysisLimit,
            severity,
            artifact_path: "artifact".to_string(),
            object_path: "artifact".to_string(),
            layer: None,
            location: None,
            evidence: "evidence".to_string(),
            requirement: None,
            targets: vec![target.to_string()],
            waiver: waiver.map(str::to_string),
            acknowledged: None,
        }
    }

    fn os_profile() -> TargetProfile {
        let dataset = Dataset::embedded().expect("embedded dataset");
        dataset
            .profiles
            .iter()
            .find(|profile| profile.kind == TargetKind::Os)
            .cloned()
            .expect("os target profile")
    }

    #[test]
    fn waived_findings_do_not_change_target_states() {
        let profile = os_profile();
        let profiles = vec![profile.clone()];
        let waived = vec![finding(Severity::Warning, Some("waiver-1"), &profile.id)];
        let verdicts = build_target_verdicts(&profiles, &waived).expect("verdicts build");
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].verdict, Verdict::Pass);
        assert_eq!(verdicts[0].root_causes, [] as [String; 0]);

        let unwaived = vec![finding(Severity::Warning, None, &profile.id)];
        let verdicts = build_target_verdicts(&profiles, &unwaived).expect("verdicts build");
        assert_eq!(verdicts[0].verdict, Verdict::Incomplete);
        assert_eq!(verdicts[0].root_causes, ["evidence".to_string()]);
    }

    #[test]
    fn waived_violations_do_not_fail_targets() {
        let profile = os_profile();
        let profiles = vec![profile.clone()];
        let waived = vec![finding(Severity::Violation, Some("waiver-1"), &profile.id)];
        let verdicts = build_target_verdicts(&profiles, &waived).expect("verdicts build");
        assert_eq!(verdicts[0].verdict, Verdict::Pass);
        assert_eq!(verdicts[0].root_causes, [] as [String; 0]);
    }

    #[test]
    fn explicit_elf_resource_caps_become_findings() {
        let dataset = Dataset::embedded().expect("embedded dataset");
        let profiles = dataset.profiles.clone();
        let object = AnalyzedObject {
            object_path: "app/test.elf".to_string(),
            size_bytes: 0,
            elf: ElfFacts {
                architecture_supported: true,
                architecture: "x86_64".to_string(),
                instruction_scan: Some(crate::scan::InstructionScan {
                    functions_capped: true,
                    call_edges_capped: true,
                    function_recovery: crate::scan::FunctionRecovery::EhFrameUnusable,
                    ..crate::scan::InstructionScan::default()
                }),
                ..ElfFacts::default()
            },
            dependencies: crate::deps::DependencyReport::default(),
            layer: None,
        };
        let artifact_path = "artifact.elf".to_string();
        let paths = ObjectPaths::new(&artifact_path, &object.object_path);
        let mut findings = Vec::new();
        let mut coverage = AnalysisCoverage::default();
        let mut totals = CoverageTotals::default();
        let policy = Policy::default();
        let context = EvaluateContext {
            dataset,
            profiles: &profiles,
            policy: &policy,
        };
        evaluate_object(
            &context,
            &paths,
            &object,
            &mut findings,
            &mut coverage,
            &mut totals,
        );
        assert!(findings
            .iter()
            .any(|finding| finding.class == FindingClass::ResourceLimit
                && finding.evidence.contains("function recovery")));
        assert!(findings
            .iter()
            .any(|finding| finding.class == FindingClass::ResourceLimit
                && finding.evidence.contains("MAX_CALL_EDGES")));
        assert!(findings
            .iter()
            .any(|finding| finding.class == FindingClass::AnalysisLimit
                && finding
                    .evidence
                    .contains(".eh_frame yielded no usable executable range")));
    }

    fn object_with_estimate(path: &str, estimate: Option<u32>) -> AnalyzedObject {
        AnalyzedObject {
            object_path: path.to_string(),
            size_bytes: 0,
            elf: ElfFacts {
                architecture: "x86_64".to_string(),
                architecture_supported: true,
                instruction_scan: Some(crate::scan::InstructionScan {
                    functions_total_estimate: estimate,
                    has_eh_frame: true,
                    ..crate::scan::InstructionScan::default()
                }),
                ..ElfFacts::default()
            },
            dependencies: crate::deps::DependencyReport::default(),
            layer: None,
        }
    }

    fn artifact_with_objects(objects: Vec<AnalyzedObject>) -> AnalyzedArtifact {
        AnalyzedArtifact {
            path: "bundle.tar".to_string(),
            size_bytes: 0,
            format: "raw-elf",
            objects,
            package: None,
            wheel: None,
            node: None,
            image: None,
            notes: Vec::new(),
            unresolved: Vec::new(),
            resource_limits: Vec::new(),
        }
    }

    #[test]
    fn mixed_objects_reset_the_aggregate_function_estimate() {
        let dataset = Dataset::embedded().expect("embedded dataset");
        let profiles = vec![os_profile()];
        let policy = Policy::default();

        let mixed = artifact_with_objects(vec![
            object_with_estimate("a.elf", Some(3)),
            object_with_estimate("b.elf", None),
        ]);
        let evaluation = evaluate(dataset, &profiles, &[mixed], &policy).expect("evaluate");
        assert_eq!(evaluation.coverage.functions_total_estimate, None);
        assert!(evaluation.coverage.notes.iter().any(|note| {
            note.contains("b.elf")
                && note.contains("aggregate function total estimate is incomplete")
        }));

        let complete = artifact_with_objects(vec![
            object_with_estimate("a.elf", Some(3)),
            object_with_estimate("b.elf", Some(4)),
        ]);
        let evaluation = evaluate(dataset, &profiles, &[complete], &policy).expect("evaluate");
        assert_eq!(evaluation.coverage.functions_total_estimate, Some(7));
        assert!(!evaluation
            .coverage
            .notes
            .iter()
            .any(|note| note.contains("aggregate function total estimate is incomplete")));
    }

    #[test]
    fn coverage_counters_saturate_and_name_the_counter_once() {
        let mut totals = CoverageTotals::default();
        let mut value = u32::MAX;
        totals.add_u32(&mut value, 1, "unknown_instructions");
        assert_eq!(value, u32::MAX);
        totals.add_u32(&mut value, 1, "unknown_instructions");
        assert_eq!(value, u32::MAX);
        assert_eq!(
            totals.saturated.iter().cloned().collect::<Vec<_>>(),
            ["unknown_instructions".to_string()]
        );

        let mut optional: Option<u32> = Some(u32::MAX);
        totals.add_optional_u32(&mut optional, 2, "archive_entries");
        assert_eq!(optional, Some(u32::MAX));
        assert_eq!(
            totals.saturated.iter().cloned().collect::<Vec<_>>(),
            [
                "archive_entries".to_string(),
                "unknown_instructions".to_string()
            ]
        );
    }

    fn policy_waiver(id: &str) -> crate::policy::Waiver {
        crate::policy::Waiver {
            id: id.to_string(),
            rule: FindingClass::MissingSymbolVersion.rule_id().to_string(),
            reason: "verified backport".to_string(),
            artifact: None,
            object: Some("app/_native.so".to_string()),
            symbol: Some("memcpy@GLIBC_2.38".to_string()),
            feature: None,
            targets: None,
        }
    }

    fn symbol_finding(target: &str) -> Finding {
        Finding {
            id: FindingClass::MissingSymbolVersion.rule_id().to_string(),
            class: FindingClass::MissingSymbolVersion,
            severity: Severity::Violation,
            artifact_path: "app.tar".to_string(),
            object_path: "app/_native.so".to_string(),
            layer: None,
            location: None,
            evidence: "memcpy@GLIBC_2.38 is not in the target symbol dataset".to_string(),
            requirement: Some(Requirement::Symbol(SymbolRequirement {
                soname: "libc.so.6".to_string(),
                namespace: "GLIBC".to_string(),
                symbol: "memcpy".to_string(),
                version: "2.38".to_string(),
                raw_version: Some("GLIBC_2.38".to_string()),
            })),
            targets: vec![target.to_string()],
            waiver: None,
            acknowledged: None,
        }
    }

    #[test]
    fn applied_waiver_marks_the_finding_and_keeps_it_visible() {
        let profiles = vec![os_profile()];
        let mut findings = vec![symbol_finding(&profiles[0].id)];
        let policy = Policy {
            waivers: vec![policy_waiver("w-1")],
            ..Policy::default()
        };
        let usage = apply_policy(&profiles, &mut findings, &policy).expect("policy applies");
        assert_eq!(findings[0].waiver.as_deref(), Some("w-1"));
        assert_eq!(findings[0].acknowledged, None);
        assert_eq!(usage.waivers_applied, 1);
        assert_eq!(usage.unused_waivers, [] as [String; 0]);
        assert_eq!(usage.unused_acknowledgments, [] as [String; 0]);
        let verdicts = build_target_verdicts(&profiles, &findings).expect("verdicts build");
        assert_eq!(verdicts[0].verdict, Verdict::Pass);
    }

    #[test]
    fn unmatched_waiver_is_reported_not_dropped() {
        let profiles = vec![os_profile()];
        let mut findings = vec![symbol_finding(&profiles[0].id)];
        let mut waiver = policy_waiver("w-1");
        waiver.symbol = Some("memcpy@GLIBC_2.28".to_string());
        let policy = Policy {
            waivers: vec![waiver],
            ..Policy::default()
        };
        let usage = apply_policy(&profiles, &mut findings, &policy).expect("policy applies");
        assert_eq!(findings[0].waiver, None);
        assert_eq!(usage.waivers_applied, 0);
        assert_eq!(usage.unused_waivers, ["w-1".to_string()]);
        assert_eq!(usage.unused_acknowledgments, [] as [String; 0]);
        let verdicts = build_target_verdicts(&profiles, &findings).expect("verdicts build");
        assert_eq!(verdicts[0].verdict, Verdict::Fail);
    }

    #[test]
    fn acknowledgment_marks_dispatch_without_waiving_it() {
        let profiles = vec![os_profile()];
        let mut dispatch = symbol_finding(&profiles[0].id);
        dispatch.id = FindingClass::UnknownDispatch.rule_id().to_string();
        dispatch.class = FindingClass::UnknownDispatch;
        dispatch.severity = Severity::Warning;
        dispatch.requirement = None;
        dispatch.location = Some(Location {
            file_offset: None,
            virtual_address: None,
            section: None,
            symbol_or_function: Some("memchr_avx2".to_string()),
        });
        let mut findings = vec![dispatch];
        let policy = Policy {
            acknowledgments: vec![crate::policy::Acknowledgment {
                id: "ack-1".to_string(),
                object: "app/*".to_string(),
                reason: "runtime CPU check".to_string(),
                artifact: None,
                function: Some("memchr_avx2".to_string()),
            }],
            ..Policy::default()
        };
        let usage = apply_policy(&profiles, &mut findings, &policy).expect("policy applies");
        assert_eq!(findings[0].acknowledged.as_deref(), Some("ack-1"));
        assert_eq!(findings[0].waiver, None);
        assert_eq!(usage.acknowledgments_applied, 1);
        assert_eq!(usage.unused_waivers, [] as [String; 0]);
        assert_eq!(usage.unused_acknowledgments, [] as [String; 0]);
    }

    #[test]
    fn waiver_for_unknown_target_is_a_controlled_error() {
        let profiles = vec![os_profile()];
        let mut findings = vec![symbol_finding(&profiles[0].id)];
        let mut waiver = policy_waiver("w-1");
        waiver.targets = Some(vec!["debian12-x86_64".to_string()]);
        let policy = Policy {
            waivers: vec![waiver],
            ..Policy::default()
        };
        let error = apply_policy(&profiles, &mut findings, &policy)
            .expect_err("unknown waiver targets must not silently pass");
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("unknown target"));
    }

    fn os_profiles(count: usize) -> Vec<TargetProfile> {
        let dataset = Dataset::embedded().expect("embedded dataset");
        dataset
            .profiles
            .iter()
            .filter(|profile| profile.kind == TargetKind::Os)
            .take(count)
            .cloned()
            .collect()
    }

    fn two_target_finding(profiles: &[TargetProfile]) -> Finding {
        let mut finding = symbol_finding(&profiles[0].id);
        finding.targets.push(profiles[1].id.clone());
        finding
    }

    #[test]
    fn target_scoped_waiver_splits_the_finding_and_leaves_other_targets_failing() {
        let profiles = os_profiles(2);
        let mut findings = vec![two_target_finding(&profiles)];
        let mut waiver = policy_waiver("w-1");
        waiver.targets = Some(vec![profiles[0].id.clone()]);
        let policy = Policy {
            waivers: vec![waiver],
            ..Policy::default()
        };
        let usage = apply_policy(&profiles, &mut findings, &policy).expect("policy applies");
        assert_eq!(findings.len(), 2);
        let suppressed = findings
            .iter()
            .find(|finding| finding.waiver.as_deref() == Some("w-1"))
            .expect("waived group");
        assert_eq!(suppressed.targets, [profiles[0].id.clone()]);
        let remaining = findings
            .iter()
            .find(|finding| finding.waiver.is_none())
            .expect("unwaived group");
        assert_eq!(remaining.targets, [profiles[1].id.clone()]);
        assert_eq!(usage.waivers_applied, 1);
        let verdicts = build_target_verdicts(&profiles, &findings).expect("verdicts build");
        assert_eq!(verdicts[0].verdict, Verdict::Pass);
        assert_eq!(verdicts[1].verdict, Verdict::Fail);
    }

    #[test]
    fn unscoped_waiver_keeps_one_aggregated_finding() {
        let profiles = os_profiles(2);
        let mut findings = vec![two_target_finding(&profiles)];
        let policy = Policy {
            waivers: vec![policy_waiver("w-1")],
            ..Policy::default()
        };
        let usage = apply_policy(&profiles, &mut findings, &policy).expect("policy applies");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].waiver.as_deref(), Some("w-1"));
        assert_eq!(findings[0].targets.len(), 2);
        assert_eq!(usage.waivers_applied, 1);
    }

    #[test]
    fn disjoint_target_scoped_waivers_partition_into_one_group_per_waiver() {
        let profiles = os_profiles(2);
        let mut findings = vec![two_target_finding(&profiles)];
        let mut first = policy_waiver("w-1");
        first.targets = Some(vec![profiles[0].id.clone()]);
        let mut second = policy_waiver("w-2");
        second.targets = Some(vec![profiles[1].id.clone()]);
        let policy = Policy {
            waivers: vec![second, first],
            ..Policy::default()
        };
        let usage = apply_policy(&profiles, &mut findings, &policy).expect("policy applies");
        assert_eq!(findings.len(), 2);
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.waiver.as_deref() == Some("w-1"))
                .count(),
            1
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.waiver.as_deref() == Some("w-2"))
                .count(),
            1
        );
        assert_eq!(usage.waivers_applied, 2);
        let verdicts = build_target_verdicts(&profiles, &findings).expect("verdicts build");
        assert!(verdicts
            .iter()
            .all(|verdict| verdict.verdict == Verdict::Pass));
    }

    #[test]
    fn waiver_target_outside_the_finding_stays_unused_and_suppresses_nothing() {
        let profiles = os_profiles(2);
        let mut findings = vec![symbol_finding(&profiles[0].id)];
        let mut waiver = policy_waiver("w-1");
        waiver.targets = Some(vec![profiles[1].id.clone()]);
        let policy = Policy {
            waivers: vec![waiver],
            ..Policy::default()
        };
        let usage = apply_policy(&profiles, &mut findings, &policy).expect("policy applies");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].waiver, None);
        assert_eq!(usage.waivers_applied, 0);
        assert_eq!(usage.unused_waivers, ["w-1".to_string()]);
    }
}
