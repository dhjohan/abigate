use std::fmt::Write;

use crate::model::Report;

#[must_use]
pub fn render_human(report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "abigate {} | dataset {} | verdict {}\n",
        report.tool_version,
        report.dataset_version,
        report.display_verdict()
    );
    for artifact in &report.artifacts {
        let source = if artifact.source == artifact.logical_path {
            String::new()
        } else {
            format!(" in {}", artifact.source)
        };
        let _ = writeln!(
            out,
            "artifact: {}{} ({}, {} bytes)\n",
            artifact.logical_path, source, artifact.format, artifact.size_bytes
        );
    }
    for target in &report.targets {
        let root_causes = if target.root_causes.is_empty() {
            "-".to_string()
        } else {
            target.root_causes.join("; ")
        };
        let _ = writeln!(
            out,
            "target: {} arch={} cpu={} abi={} status={} root_cause={}\n",
            target.target,
            target.architecture,
            target.cpu,
            target.abi_kind,
            target.verdict.as_str(),
            root_causes
        );
    }
    for finding in &report.findings {
        let object = if finding.object_path == finding.artifact_path {
            String::new()
        } else {
            format!(" object={}", finding.object_path)
        };
        let layer = finding
            .layer
            .as_deref()
            .map(|layer| format!(" layer={layer}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "finding: {:?} severity={:?} artifact={}{}{} evidence={}\n",
            finding.class, finding.severity, finding.artifact_path, object, layer, finding.evidence
        );
    }
    out
}
