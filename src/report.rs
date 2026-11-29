use crate::model::Report;

/// Minimal deterministic human renderer. Later phases replace the placeholder
/// columns with real CPU/ABI requirement summaries.
pub fn render_human(report: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "abigate {} | dataset {} | verdict {}\n",
        report.tool_version,
        report.dataset_version,
        report.display_verdict()
    ));
    for artifact in &report.artifacts {
        out.push_str(&format!(
            "artifact: {} ({}, {} bytes)\n",
            artifact.logical_path, artifact.format, artifact.size_bytes
        ));
    }
    for target in &report.targets {
        let root_causes = if target.root_causes.is_empty() {
            "-".to_string()
        } else {
            target.root_causes.join("; ")
        };
        out.push_str(&format!(
            "target: {} arch={} cpu={} abi={} status={} root_cause={}\n",
            target.target,
            target.architecture,
            target.cpu,
            target.abi_kind,
            target.verdict.as_str(),
            root_causes
        ));
    }
    for finding in &report.findings {
        out.push_str(&format!(
            "finding: {:?} severity={:?} artifact={} evidence={}\n",
            finding.class, finding.severity, finding.artifact_path, finding.evidence
        ));
    }
    out
}
