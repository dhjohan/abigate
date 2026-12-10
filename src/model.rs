use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub const REPORT_SCHEMA_VERSION: &str = "abigate.report/0.1.0-alpha.1";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    Fail,
    Incomplete,
}

impl Verdict {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::Incomplete => "INCOMPLETE",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingClass {
    DeclaredIsaUnsupported,
    GlibcPrivateSymbol,
    MissingSymbolVersion,
    StartupIsaUnsupported,
    UnguardedIsa,
    SafeDispatched,
    UnknownDispatch,
    LinkagePolicyViolation,
    PackageTagMismatch,
    UnsupportedInput,
    AnalysisLimit,
    ResourceLimit,
    BundledDependency,
    UnresolvedDependency,
    UnsupportedRunpathToken,
}

impl FindingClass {
    /// Every finding class in a stable, deterministic order. Phase 9 policy
    /// files map rule IDs back to classes through this table.
    pub const ALL: [FindingClass; 15] = [
        FindingClass::DeclaredIsaUnsupported,
        FindingClass::GlibcPrivateSymbol,
        FindingClass::MissingSymbolVersion,
        FindingClass::StartupIsaUnsupported,
        FindingClass::UnguardedIsa,
        FindingClass::SafeDispatched,
        FindingClass::UnknownDispatch,
        FindingClass::LinkagePolicyViolation,
        FindingClass::PackageTagMismatch,
        FindingClass::UnsupportedInput,
        FindingClass::AnalysisLimit,
        FindingClass::ResourceLimit,
        FindingClass::BundledDependency,
        FindingClass::UnresolvedDependency,
        FindingClass::UnsupportedRunpathToken,
    ];

    /// Resolve a stable rule ID back to its class. Returns `None` for unknown
    /// rule IDs so policy files can report the boundary instead of guessing.
    #[must_use]
    pub fn from_rule(rule: &str) -> Option<FindingClass> {
        Self::ALL.into_iter().find(|class| class.rule_id() == rule)
    }

    /// Whether a `[[waiver]]` entry may suppress this class. Only concrete
    /// compatibility violations are waivable; uncertainty classes
    /// (`ANALYSIS_LIMIT`, `RESOURCE_LIMIT`, `UNSUPPORTED_INPUT`) and
    /// dependency-modeling gaps can never be waived away, so no policy file
    /// can turn a silent unknown into a pass.
    #[must_use]
    pub fn is_waivable(self) -> bool {
        matches!(
            self,
            FindingClass::DeclaredIsaUnsupported
                | FindingClass::GlibcPrivateSymbol
                | FindingClass::MissingSymbolVersion
                | FindingClass::StartupIsaUnsupported
                | FindingClass::UnguardedIsa
                | FindingClass::LinkagePolicyViolation
                | FindingClass::PackageTagMismatch
        )
    }

    /// The only class a `[[acknowledged_incomplete]]` entry may acknowledge.
    /// It suppresses the exit-2 gate for a precisely identified dispatch site
    /// while the report verdict stays `INCOMPLETE`.
    #[must_use]
    pub fn is_acknowledgeable(self) -> bool {
        matches!(self, FindingClass::UnknownDispatch)
    }

    #[must_use]
    pub fn rule_id(self) -> &'static str {
        match self {
            FindingClass::DeclaredIsaUnsupported => "abigate.declared-isa-unsupported",
            FindingClass::GlibcPrivateSymbol => "abigate.glibc-private-symbol",
            FindingClass::MissingSymbolVersion => "abigate.missing-symbol-version",
            FindingClass::StartupIsaUnsupported => "abigate.startup-isa-unsupported",
            FindingClass::UnguardedIsa => "abigate.unguarded-isa",
            FindingClass::SafeDispatched => "abigate.safe-dispatched",
            FindingClass::UnknownDispatch => "abigate.unknown-dispatch",
            FindingClass::LinkagePolicyViolation => "abigate.linkage-policy-violation",
            FindingClass::PackageTagMismatch => "abigate.package-tag-mismatch",
            FindingClass::UnsupportedInput => "abigate.unsupported-input",
            FindingClass::AnalysisLimit => "abigate.analysis-limit",
            FindingClass::ResourceLimit => "abigate.resource-limit",
            FindingClass::BundledDependency => "abigate.bundled-dependency",
            FindingClass::UnresolvedDependency => "abigate.unresolved-dependency",
            FindingClass::UnsupportedRunpathToken => "abigate.unsupported-runpath-token",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Violation,
    Warning,
    Info,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuRequirement {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub features: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_unguarded_level: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolRequirement {
    pub soname: String,
    pub namespace: String,
    pub symbol: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_version: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Requirement {
    Cpu(CpuRequirement),
    Symbol(SymbolRequirement),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_address: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_or_function: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub class: FindingClass,
    pub severity: Severity,
    pub artifact_path: String,
    pub object_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement: Option<Requirement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiver: Option<String>,
    /// Phase 9 additive: names the `[[acknowledged_incomplete]]` entry that
    /// explicitly acknowledges this still-reported uncertainty. Unlike
    /// `waiver`, this never changes the report verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<String>,
}

impl Finding {
    #[must_use]
    pub fn sort_key(&self) -> (FindingClass, &str, &str, &str, &str) {
        (
            self.class,
            self.artifact_path.as_str(),
            self.object_path.as_str(),
            self.evidence.as_str(),
            self.id.as_str(),
        )
    }

    /// The owned grouping key that identifies a finding in the human and HTML
    /// renderings. A target-scoped waiver produces two groups with the same key
    /// and different `targets`, so this is what the renderers compare to decide
    /// whether a row's target list has to be restated.
    #[must_use]
    pub fn display_key(&self) -> DisplayKey {
        (
            self.class,
            self.artifact_path.clone(),
            self.object_path.clone(),
            self.evidence.clone(),
            self.id.clone(),
        )
    }
}

/// The display grouping key of a finding: class, artifact, object, evidence, and
/// rule id. Findings sharing one key are the same finding shown for different
/// target groups, so the renderers name each group's targets for exactly those.
pub type DisplayKey = (FindingClass, String, String, String, String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSummary {
    pub logical_path: String,
    pub source: String,
    pub format: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisCoverage {
    pub executable_bytes: u64,
    pub decoded_bytes: u64,
    pub functions_recovered: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functions_total_estimate: Option<u32>,
    pub unresolved_indirect_edges: u32,
    pub unknown_instructions: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_entries: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_elf_objects: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_layers: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_files: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_whiteouts: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetVerdict {
    pub target: String,
    pub architecture: String,
    pub cpu: String,
    pub abi_kind: String,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub root_causes: Vec<String>,
    /// Phase 9 additive: true when the target's dataset is provisional. A
    /// provisional target forces `INCOMPLETE` independently of any finding and
    /// cannot be suppressed by a waiver or acknowledgment.
    #[serde(default)]
    pub provisional: bool,
}

/// Phase 9 additive waiver accounting. Unmatched policy entries stay visible
/// (`unused`) instead of being silently dropped, and `--strict-waivers` turns
/// any unused entry into a configuration error.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaiverEcho {
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub applied: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unused: Vec<String>,
}

/// Phase 9 additive acknowledgment accounting for scoped `INCOMPLETE`
/// dispatch sites.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcknowledgmentEcho {
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub applied: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unused: Vec<String>,
}

impl WaiverEcho {
    #[must_use]
    fn is_empty(&self) -> bool {
        self.total == 0 && self.applied == 0 && self.unused.is_empty()
    }
}

impl AcknowledgmentEcho {
    #[must_use]
    fn is_empty(&self) -> bool {
        self.total == 0 && self.applied == 0 && self.unused.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEcho {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Phase 9 additive: SHA-256 of the loaded policy bytes, so CI logs are
    /// tamper-evident even if the file changes between commits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub allow_incomplete: bool,
    // Additive in the Phase 2 follow-up; default so older reports still parse.
    #[serde(default)]
    pub require_static: bool,
    #[serde(default, skip_serializing_if = "WaiverEcho::is_empty")]
    pub waivers: WaiverEcho,
    #[serde(default, skip_serializing_if = "AcknowledgmentEcho::is_empty")]
    pub acknowledgments: AcknowledgmentEcho,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub tool_version: String,
    pub dataset_version: String,
    pub policy: PolicyEcho,
    pub targets: Vec<TargetVerdict>,
    pub artifacts: Vec<ArtifactSummary>,
    pub findings: Vec<Finding>,
    pub coverage: AnalysisCoverage,
    verdict: Verdict,
}

impl Report {
    pub fn new(
        dataset_version: impl Into<String>,
        policy: PolicyEcho,
        targets: Vec<TargetVerdict>,
        artifacts: Vec<ArtifactSummary>,
        findings: Vec<Finding>,
        coverage: AnalysisCoverage,
    ) -> Self {
        let mut report = Report {
            schema_version: REPORT_SCHEMA_VERSION.to_string(),
            tool_version: TOOL_VERSION.to_string(),
            dataset_version: dataset_version.into(),
            policy,
            targets,
            artifacts,
            findings,
            coverage,
            verdict: Verdict::Pass,
        };
        report.finalize();
        report
    }

    /// Re-sort and recompute the verdict after any direct mutation of public
    /// report collections. JSON output also finalizes a snapshot defensively.
    pub fn finalize(&mut self) {
        self.sort();
        self.recompute_verdict();
    }

    pub fn sort(&mut self) {
        self.targets
            .sort_by(|a, b| a.target.cmp(&b.target).then(a.cpu.cmp(&b.cpu)));
        self.artifacts
            .sort_by(|a, b| a.logical_path.cmp(&b.logical_path));
        self.findings
            .sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        for finding in &mut self.findings {
            finding.targets.sort();
            finding.targets.dedup();
        }
        for target in &mut self.targets {
            target.root_causes.sort();
            target.root_causes.dedup();
        }
        self.coverage.notes.sort();
        self.coverage.notes.dedup();
    }

    /// The display keys that more than one finding shares. A target-scoped
    /// waiver splits one finding into a waived group per applied waiver plus an
    /// unwaived group, so a shared key means the same violation is being shown
    /// for different sets of targets and the human and HTML views have to restate
    /// which targets each row covers. The set is empty for every report without
    /// a split, so those renderings are byte-identical to before.
    #[must_use]
    pub fn split_display_keys(&self) -> BTreeSet<DisplayKey> {
        let mut counts: BTreeMap<DisplayKey, usize> = BTreeMap::new();
        for finding in &self.findings {
            *counts.entry(finding.display_key()).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(key, _)| key)
            .collect()
    }

    fn compute_verdict(&self) -> Verdict {
        if self
            .findings
            .iter()
            .any(|f| f.severity == Severity::Violation && f.waiver.is_none())
        {
            Verdict::Fail
        } else if self
            .targets
            .iter()
            .any(|t| t.verdict == Verdict::Incomplete)
            || self
                .findings
                .iter()
                .any(|f| f.severity == Severity::Warning && f.waiver.is_none())
        {
            Verdict::Incomplete
        } else {
            Verdict::Pass
        }
    }

    fn recompute_verdict(&mut self) {
        self.verdict = self.compute_verdict();
    }

    /// Current effective verdict. Waived violations/warnings do not fail the
    /// gate, but remain present in `findings` for auditability.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        self.compute_verdict()
    }

    #[must_use]
    pub fn display_verdict(&self) -> String {
        if self.verdict() == Verdict::Pass && self.findings.iter().any(|f| f.waiver.is_some()) {
            "PASS_WITH_WAIVERS".to_string()
        } else {
            self.verdict().as_str().to_string()
        }
    }

    /// True when at least one warning still blocks the gate: a warning that is
    /// neither waived nor explicitly acknowledged. Phase 9 acknowledgments
    /// stop a precisely audited uncertainty from forcing exit 2 without
    /// changing the report verdict, which stays `INCOMPLETE`.
    #[must_use]
    pub fn has_blocking_warnings(&self) -> bool {
        self.findings.iter().any(|finding| {
            finding.severity == Severity::Warning
                && finding.waiver.is_none()
                && finding.acknowledged.is_none()
        })
    }

    #[must_use]
    pub fn exit_code(&self, allow_incomplete: bool) -> i32 {
        match self.verdict() {
            Verdict::Fail => 1,
            Verdict::Incomplete => {
                let unsuppressible = self
                    .targets
                    .iter()
                    .any(|target| target.verdict == Verdict::Incomplete && target.provisional);
                if allow_incomplete || (!self.has_blocking_warnings() && !unsuppressible) {
                    0
                } else {
                    2
                }
            }
            Verdict::Pass => 0,
        }
    }

    pub fn to_json(&self) -> serde_json::Result<String> {
        let mut snapshot = self.clone();
        snapshot.finalize();
        serde_json::to_string_pretty(&snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_concrete_violation_classes_are_waivable() {
        assert!(FindingClass::MissingSymbolVersion.is_waivable());
        assert!(FindingClass::UnguardedIsa.is_waivable());
        assert!(FindingClass::StartupIsaUnsupported.is_waivable());
        assert!(FindingClass::DeclaredIsaUnsupported.is_waivable());
        assert!(FindingClass::GlibcPrivateSymbol.is_waivable());
        assert!(FindingClass::LinkagePolicyViolation.is_waivable());
        assert!(FindingClass::PackageTagMismatch.is_waivable());
        assert!(!FindingClass::AnalysisLimit.is_waivable());
        assert!(!FindingClass::ResourceLimit.is_waivable());
        assert!(!FindingClass::UnsupportedInput.is_waivable());
        assert!(!FindingClass::UnknownDispatch.is_waivable());
        assert!(!FindingClass::UnresolvedDependency.is_waivable());
        assert!(!FindingClass::UnsupportedRunpathToken.is_waivable());
    }

    #[test]
    fn every_class_round_trips_through_its_rule_id() {
        for class in FindingClass::ALL {
            let resolved = FindingClass::from_rule(class.rule_id())
                .expect("every class maps back from its rule id");
            assert_eq!(resolved, class);
        }
        assert_eq!(FindingClass::from_rule("abigate.not-a-rule"), None);
        assert_eq!(FindingClass::from_rule(""), None);
    }

    #[test]
    fn only_unknown_dispatch_is_acknowledgeable() {
        assert!(FindingClass::UnknownDispatch.is_acknowledgeable());
        assert!(!FindingClass::AnalysisLimit.is_acknowledgeable());
        assert!(!FindingClass::ResourceLimit.is_acknowledgeable());
        assert!(!FindingClass::UnsupportedInput.is_acknowledgeable());
        assert!(!FindingClass::UnguardedIsa.is_acknowledgeable());
    }

    #[test]
    fn acknowledged_warning_keeps_incomplete_verdict_but_stops_blocking_exit() {
        let report = Report::new(
            "test-dataset",
            PolicyEcho {
                path: None,
                sha256: None,
                allow_incomplete: false,
                require_static: false,
                waivers: WaiverEcho::default(),
                acknowledgments: AcknowledgmentEcho::default(),
            },
            vec![TargetVerdict {
                target: "rhel8-x86_64".into(),
                architecture: "x86_64".into(),
                cpu: "x86-64-v1".into(),
                abi_kind: "glibc".into(),
                verdict: Verdict::Incomplete,
                root_causes: vec![],
                provisional: false,
            }],
            vec![ArtifactSummary {
                logical_path: "app".into(),
                source: "input".into(),
                format: "raw".into(),
                size_bytes: 1,
            }],
            vec![Finding {
                id: FindingClass::UnknownDispatch.rule_id().to_string(),
                class: FindingClass::UnknownDispatch,
                severity: Severity::Warning,
                artifact_path: "app".into(),
                object_path: "app".into(),
                layer: None,
                location: None,
                evidence: "CPUID idiom".into(),
                requirement: None,
                targets: vec!["rhel8-x86_64".into()],
                waiver: None,
                acknowledged: Some("ack-1".into()),
            }],
            AnalysisCoverage::default(),
        );
        assert_eq!(report.verdict(), Verdict::Incomplete);
        assert!(!report.has_blocking_warnings());
        assert_eq!(report.exit_code(false), 0);

        let mut mutable_report = report;
        mutable_report.findings[0].acknowledged = None;
        assert!(mutable_report.has_blocking_warnings());
        assert_eq!(mutable_report.exit_code(false), 2);
    }

    #[test]
    fn finding_rule_ids_are_stable_and_class_scoped() {
        assert_eq!(
            FindingClass::UnguardedIsa.rule_id(),
            "abigate.unguarded-isa"
        );
        assert_eq!(
            FindingClass::UnguardedIsa.rule_id(),
            FindingClass::UnguardedIsa.rule_id()
        );
        assert_ne!(
            FindingClass::UnguardedIsa.rule_id(),
            FindingClass::StartupIsaUnsupported.rule_id()
        );
    }

    #[test]
    fn split_display_keys_name_only_a_split_group() {
        let split = Finding {
            id: FindingClass::MissingSymbolVersion.rule_id().to_string(),
            class: FindingClass::MissingSymbolVersion,
            severity: Severity::Violation,
            artifact_path: "app.tar".to_string(),
            object_path: "app/_native.so".to_string(),
            layer: None,
            location: None,
            evidence: "memcpy@GLIBC_2.38".to_string(),
            requirement: None,
            targets: vec!["rhel8-x86_64".to_string()],
            waiver: None,
            acknowledged: None,
        };
        let mut waived = split.clone();
        waived.targets = vec!["ubuntu24.04-x86_64".to_string()];
        waived.waiver = Some("w-1".to_string());
        let unsplit = Finding {
            id: FindingClass::UnknownDispatch.rule_id().to_string(),
            class: FindingClass::UnknownDispatch,
            evidence: "CPUID idiom".to_string(),
            ..split.clone()
        };
        let report = Report::new(
            "test-dataset",
            PolicyEcho {
                path: None,
                sha256: None,
                allow_incomplete: false,
                require_static: false,
                waivers: WaiverEcho::default(),
                acknowledgments: AcknowledgmentEcho::default(),
            },
            vec![TargetVerdict {
                target: "rhel8-x86_64".into(),
                architecture: "x86_64".into(),
                cpu: "x86-64-v1".into(),
                abi_kind: "glibc".into(),
                verdict: Verdict::Fail,
                root_causes: vec![],
                provisional: false,
            }],
            vec![ArtifactSummary {
                logical_path: "app".into(),
                source: "input".into(),
                format: "raw".into(),
                size_bytes: 1,
            }],
            vec![split, waived, unsplit],
            AnalysisCoverage::default(),
        );
        let keys = report.split_display_keys();
        assert_eq!(
            keys.len(),
            1,
            "only the two groups that share a display key are split"
        );
        assert!(keys.contains(&report.findings[0].display_key()));
    }

    #[test]
    fn report_json_is_stable_after_sort() {
        let report = Report::new(
            "test-dataset",
            PolicyEcho {
                path: None,
                sha256: None,
                allow_incomplete: false,
                require_static: false,
                waivers: WaiverEcho::default(),
                acknowledgments: AcknowledgmentEcho::default(),
            },
            vec![TargetVerdict {
                target: "b".into(),
                architecture: "x86_64".into(),
                cpu: "x86-64-v1".into(),
                abi_kind: "glibc".into(),
                verdict: Verdict::Incomplete,
                root_causes: vec!["z".into(), "a".into(), "a".into()],
                provisional: false,
            }],
            vec![ArtifactSummary {
                logical_path: "app".into(),
                source: "input".into(),
                format: "raw".into(),
                size_bytes: 1,
            }],
            vec![Finding {
                id: "X".into(),
                class: FindingClass::UnsupportedInput,
                severity: Severity::Warning,
                artifact_path: "app".into(),
                object_path: "-".into(),
                layer: None,
                location: None,
                evidence: "unsupported".into(),
                requirement: None,
                targets: vec!["b".into(), "a".into(), "a".into()],
                waiver: None,
                acknowledged: None,
            }],
            AnalysisCoverage::default(),
        );
        let first = report.to_json().unwrap();
        let second = report.to_json().unwrap();
        assert_eq!(first, second);
        assert!(first.contains("\"schema_version\": \"abigate.report/0.1.0-alpha.1\""));
        assert_eq!(report.verdict, Verdict::Incomplete);
        assert_eq!(report.exit_code(false), 2);
        assert_eq!(report.exit_code(true), 0);
    }

    #[test]
    fn waived_findings_do_not_fail_gate_and_json_recomputes_after_mutation() {
        let mut report = Report::new(
            "test-dataset",
            PolicyEcho {
                path: None,
                sha256: None,
                allow_incomplete: false,
                require_static: false,
                waivers: WaiverEcho::default(),
                acknowledgments: AcknowledgmentEcho::default(),
            },
            vec![TargetVerdict {
                target: "rhel8-x86_64".into(),
                architecture: "x86_64".into(),
                cpu: "x86-64-v1".into(),
                abi_kind: "glibc".into(),
                verdict: Verdict::Pass,
                root_causes: vec![],
                provisional: false,
            }],
            vec![ArtifactSummary {
                logical_path: "app".into(),
                source: "input".into(),
                format: "raw".into(),
                size_bytes: 1,
            }],
            vec![Finding {
                id: "ABI001".into(),
                class: FindingClass::MissingSymbolVersion,
                severity: Severity::Violation,
                artifact_path: "app".into(),
                object_path: "app".into(),
                layer: None,
                location: None,
                evidence: "memcpy@GLIBC_2.38".into(),
                requirement: None,
                targets: vec!["rhel8-x86_64".into()],
                waiver: Some("waiver-1".into()),
                acknowledged: None,
            }],
            AnalysisCoverage::default(),
        );
        assert_eq!(report.verdict(), Verdict::Pass);
        assert_eq!(report.display_verdict(), "PASS_WITH_WAIVERS");
        assert_eq!(report.exit_code(false), 0);

        report.findings[0].waiver = None;
        assert_eq!(report.verdict(), Verdict::Fail);
        assert_eq!(report.exit_code(false), 1);
        let json = report.to_json().unwrap();
        assert!(json.contains("\"verdict\": \"FAIL\""));
    }
}
