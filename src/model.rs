use std::collections::BTreeSet;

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
}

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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEcho {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub allow_incomplete: bool,
    // Additive in the Phase 2 follow-up; default so older reports still parse.
    #[serde(default)]
    pub require_static: bool,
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

    #[must_use]
    pub fn exit_code(&self, allow_incomplete: bool) -> i32 {
        match self.verdict() {
            Verdict::Fail => 1,
            Verdict::Incomplete => {
                if allow_incomplete {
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
    fn report_json_is_stable_after_sort() {
        let report = Report::new(
            "test-dataset",
            PolicyEcho {
                path: None,
                allow_incomplete: false,
                require_static: false,
            },
            vec![TargetVerdict {
                target: "b".into(),
                architecture: "x86_64".into(),
                cpu: "x86-64-v1".into(),
                abi_kind: "glibc".into(),
                verdict: Verdict::Incomplete,
                root_causes: vec!["z".into(), "a".into(), "a".into()],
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
                allow_incomplete: false,
                require_static: false,
            },
            vec![TargetVerdict {
                target: "rhel8-x86_64".into(),
                architecture: "x86_64".into(),
                cpu: "x86-64-v1".into(),
                abi_kind: "glibc".into(),
                verdict: Verdict::Pass,
                root_causes: vec![],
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
