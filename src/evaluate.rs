use std::collections::BTreeSet;

use crate::analyze::{AnalyzedArtifact, AnalyzedObject};
use crate::deps::{self, DependencyState};
use crate::elf::{ElfFacts, VersionKind};
use crate::error::{AppError, Result};
use crate::model::{
    AnalysisCoverage, CpuRequirement, Finding, FindingClass, Location, Requirement, Severity,
    SymbolRequirement, TargetVerdict, Verdict,
};
use crate::targets::{AbiKind, Dataset, TargetKind, TargetProfile};

#[derive(Clone, Debug)]
pub struct Evaluation {
    pub findings: Vec<Finding>,
    pub targets: Vec<TargetVerdict>,
    pub coverage: AnalysisCoverage,
}

/// CLI-invoked policy switches that affect evaluation. File-based policy
/// (`.abigate.toml`) is a later phase; this keeps the shape stable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub require_static: bool,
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
    let id = format!("F-{:03}", findings.len() + 1);
    findings.push(Finding {
        id,
        class: draft.class,
        severity: draft.severity,
        artifact_path: paths.artifact_path.clone(),
        object_path: paths.object_path.clone(),
        location: draft.location,
        evidence: draft.evidence,
        requirement: draft.requirement,
        targets: draft.targets,
        waiver: None,
    });
}

#[derive(Clone, Debug)]
pub struct ObjectPaths {
    pub artifact_path: String,
    pub object_path: String,
}

impl ObjectPaths {
    fn new(artifact_path: &str, object_path: &str) -> Self {
        ObjectPaths {
            artifact_path: artifact_path.to_string(),
            object_path: object_path.to_string(),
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
    policy: Policy,
) -> Result<Evaluation> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut coverage = AnalysisCoverage::default();
    for artifact in artifacts {
        for note in &artifact.notes {
            coverage.notes.push(format!("{}: {note}", artifact.path));
        }
        if let Some(package) = artifact.package.as_ref() {
            coverage.archive_entries =
                Some(coverage.archive_entries.unwrap_or(0) + package.members);
            coverage.archive_elf_objects =
                Some(coverage.archive_elf_objects.unwrap_or(0) + package.elf_objects);
        }
    }

    for artifact in artifacts {
        let path = artifact.path.clone();
        let all_targets = target_ids(profiles, |_| true);
        if artifact.objects.is_empty() {
            let evidence = if artifact.format == "raw-elf" {
                "artifact holds no ELF object".to_string()
            } else {
                format!(
                    "input format {} holds no analyzable ELF object; Phase 6 evaluates ELF objects found in raw files, tar, tar.gz, tar.zst, and zip packages",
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
                all_targets,
            );
            continue;
        }
        for object in &artifact.objects {
            evaluate_object(
                dataset,
                profiles,
                artifact,
                object,
                &mut findings,
                &mut coverage,
                policy,
            );
        }
    }

    let targets = build_target_verdicts(profiles, &findings)?;
    Ok(Evaluation {
        findings,
        targets,
        coverage,
    })
}

fn evaluate_object(
    dataset: &Dataset,
    profiles: &[TargetProfile],
    artifact: &AnalyzedArtifact,
    object: &AnalyzedObject,
    findings: &mut Vec<Finding>,
    coverage: &mut AnalysisCoverage,
    policy: Policy,
) {
    let path = artifact.path.clone();
    let paths = ObjectPaths::new(&path, &object.object_path);
    let elf = &object.elf;

    if !elf.architecture_supported {
        let targets = target_ids(profiles, |p| {
            p.architecture == elf.architecture
                || profiles.iter().all(|q| q.architecture != elf.architecture)
        });
        push_finding(
            findings,
            &paths,
            FindingClass::UnsupportedInput,
            Severity::Warning,
            format!(
                "architecture {} is not supported by Phase 6 (x86-64 only)",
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
            &paths,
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
        coverage.executable_bytes += scan.executable_bytes;
        coverage.decoded_bytes += scan.decoded_bytes;
        coverage.unknown_instructions += scan.unknown_instructions;
        coverage.functions_recovered = coverage
            .functions_recovered
            .saturating_add(u32::try_from(scan.functions.len()).unwrap_or(u32::MAX));
        coverage.unresolved_indirect_edges += scan.unresolved_indirect_edges;
        if let Some(estimate) = scan.functions_total_estimate {
            coverage.functions_total_estimate =
                Some(coverage.functions_total_estimate.unwrap_or(0) + estimate);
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

    evaluate_declared_isa(profiles, &paths, elf, findings, dataset);
    evaluate_needed(profiles, &paths, object, findings);
    evaluate_imports(profiles, &paths, elf, findings);
    evaluate_linkage(profiles, &paths, elf, findings);
    evaluate_static_policy(profiles, &paths, elf, findings, policy.require_static);
    evaluate_observed_isa(profiles, &paths, elf, findings, coverage);
    evaluate_dispatch(profiles, &paths, elf, findings);
}

fn evaluate_declared_isa(
    profiles: &[TargetProfile],
    paths: &ObjectPaths,
    elf: &ElfFacts,
    findings: &mut Vec<Finding>,
    dataset: &Dataset,
) {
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
                        p.kind == TargetKind::Os && p.architecture == elf.architecture
                    }),
                ),
                DependencyState::Unresolved => push_finding(
                    findings,
                    paths,
                    FindingClass::UnresolvedDependency,
                    Severity::Warning,
                    format!(
                        "DT_NEEDED {} is not bundled in the package and target system provisioning is not modeled in Phase 6",
                        edge.soname
                    ),
                    None,
                    target_ids(profiles, |p| {
                        p.kind == TargetKind::Os && p.architecture == elf.architecture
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
                    "runpath token {token} is not supported by Phase 6 resolution; the search path may be wider than modeled"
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
                "unresolved DT_NEEDED {needed}; raw-file dependency resolution applies to archive packages in Phase 6"
            ),
            None,
            target_ids(profiles, |p| {
                p.kind == TargetKind::Os && p.architecture == elf.architecture
            }),
        );
    }
}

fn evaluate_imports(
    profiles: &[TargetProfile],
    paths: &ObjectPaths,
    elf: &ElfFacts,
    findings: &mut Vec<Finding>,
) {
    for import in &elf.imports {
        let version = &import.version;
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
                let affected = target_ids(profiles, |p| {
                    p.kind == TargetKind::Os
                        && p.abi.kind == AbiKind::Glibc
                        && p.architecture == elf.architecture
                        && !p
                            .abi
                            .provides_symbol(&import.soname, &namespace, &required_version)
                });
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
            }
            VersionKind::Unsupported => {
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
                    target_ids(profiles, |p| {
                        p.kind == TargetKind::Os
                            && p.abi.kind == AbiKind::Glibc
                            && p.architecture == elf.architecture
                    }),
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
    let missing_set = missing_features(
        profiles,
        &affected_unguarded,
        &scan.observed_features,
        Some(startup_features),
    );
    let missing: Vec<String> = missing_set.iter().cloned().collect();
    // Evidence must point at an instruction that is actually unsupported on an
    // affected target, not merely the first feature-carrying instruction.
    let sample = scan
        .samples
        .iter()
        .find(|sample| !sample.startup && sample.features.iter().any(|f| missing_set.contains(f)));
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
                features: scan.observed_features.clone(),
                declared_level: elf.declared_isa_level.clone(),
                observed_level: scan.observed_level.clone(),
                effective_unguarded_level: scan.observed_level.clone(),
            })),
            location,
            targets: affected_unguarded,
        },
    );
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

fn build_target_verdicts(
    profiles: &[TargetProfile],
    findings: &[Finding],
) -> Result<Vec<TargetVerdict>> {
    let mut states: Vec<(Verdict, Vec<String>)> = profiles
        .iter()
        .map(|_| (Verdict::Pass, Vec::new()))
        .collect();
    for finding in findings {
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
            root_causes.sort();
            root_causes.dedup();
            TargetVerdict {
                target: profile.id.clone(),
                architecture: profile.architecture.clone(),
                cpu: profile.cpu.id.clone(),
                abi_kind: format!("{:?}", profile.abi.kind).to_lowercase(),
                verdict,
                root_causes,
            }
        })
        .collect())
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
            location: None,
            evidence: "evidence".to_string(),
            requirement: None,
            targets: vec!["absent".to_string()],
            waiver: None,
        }];

        let error = build_target_verdicts(&profiles, &findings)
            .expect_err("unknown evaluation targets must not silently pass");
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("unknown target"));
    }
}
