use std::collections::BTreeSet;
use std::fmt::Write;

use crate::model::{
    AnalysisCoverage, CpuRequirement, Finding, Report, Requirement, SymbolRequirement,
    TargetVerdict, Verdict,
};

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
    render_scorecard(report, &mut out);
    render_coverage(&report.coverage, &mut out);
    let split_keys = report.split_display_keys();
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
        let policy_state = match (&finding.waiver, &finding.acknowledged) {
            (Some(waiver), _) => format!(" waiver={waiver}"),
            (None, Some(acknowledged)) => format!(" ack={acknowledged}"),
            (None, None) => String::new(),
        };
        // A target-scoped waiver shows the same violation for two different sets
        // of targets, so those rows name their targets. Every other row is
        // unchanged, which keeps a policy-free report byte-identical.
        let target_state = if split_keys.contains(&finding.display_key()) {
            format!(" targets={}", finding.targets.join(","))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "finding: {:?} severity={:?} artifact={}{}{}{}{} evidence={}\n",
            finding.class,
            finding.severity,
            finding.artifact_path,
            object,
            layer,
            policy_state,
            target_state,
            finding.evidence
        );
    }
    out
}

const SCORECARD_HEADER: [&str; 5] = [
    "Target",
    "CPU required / baseline",
    "Runtime required / provided",
    "Status",
    "Root cause",
];

fn render_scorecard(report: &Report, out: &mut String) {
    if report.targets.is_empty() {
        return;
    }
    let mut rows: Vec<Vec<String>> = Vec::new();
    for target in &report.targets {
        rows.push(vec![
            target.target.clone(),
            cpu_column(target, &report.findings),
            runtime_column(target, &report.findings),
            status_column(target, &report.findings),
            root_cause_column(target),
        ]);
    }
    let mut widths: Vec<usize> = SCORECARD_HEADER
        .iter()
        .map(|cell| cell.chars().count())
        .collect();
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let header: Vec<String> = SCORECARD_HEADER
        .iter()
        .map(|cell| (*cell).to_string())
        .collect();
    write_scorecard_row(out, &header, &widths);
    for row in &rows {
        write_scorecard_row(out, row, &widths);
    }
    let _ = writeln!(out);
}

fn write_scorecard_row(out: &mut String, cells: &[String], widths: &[usize]) {
    let mut remaining = cells.len();
    for (cell, width) in cells.iter().zip(widths) {
        remaining = remaining.saturating_sub(1);
        if remaining == 0 {
            let _ = write!(out, "{cell}");
        } else {
            let _ = write!(out, "{cell:<width$}  ");
        }
    }
    let _ = writeln!(out);
}

fn finding_applies(finding: &Finding, target: &TargetVerdict) -> bool {
    finding.targets.iter().any(|id| id == &target.target)
}

fn cpu_column(target: &TargetVerdict, findings: &[Finding]) -> String {
    let mut declared: Option<&str> = None;
    let mut observed: Option<&str> = None;
    let mut effective: Option<&str> = None;
    for finding in findings {
        if !finding_applies(finding, target) {
            continue;
        }
        let Some(Requirement::Cpu(requirement)) = finding.requirement.as_ref() else {
            continue;
        };
        let CpuRequirement {
            declared_level,
            observed_level,
            effective_unguarded_level,
            ..
        } = requirement;
        declared = max_level(declared, declared_level.as_deref());
        observed = max_level(observed, observed_level.as_deref());
        effective = max_level(effective, effective_unguarded_level.as_deref());
    }
    if let Some(observed_level) = observed {
        if let Some(effective_level) = effective {
            if observed_level != effective_level {
                return format!("observed {observed_level}; effective {effective_level}");
            }
        }
    }
    let required = declared.or(observed).or(effective);
    match required {
        None => target.cpu.clone(),
        Some(level) if level == target.cpu => level.to_string(),
        Some(level) => format!("{level} > {}", baseline_suffix(level, &target.cpu)),
    }
}

fn max_level<'a>(current: Option<&'a str>, candidate: Option<&'a str>) -> Option<&'a str> {
    match (current, candidate) {
        (_, None) => current,
        (None, Some(level)) => Some(level),
        (Some(current), Some(level)) if level > current => Some(level),
        (Some(current), _) => Some(current),
    }
}

fn baseline_suffix<'a>(required: &str, baseline: &'a str) -> &'a str {
    let common = required
        .bytes()
        .zip(baseline.bytes())
        .take_while(|(left, right)| left == right)
        .count();
    let start = baseline
        .bytes()
        .take(common)
        .rposition(|byte| byte == b'-')
        .map_or(0, |position| position + 1);
    baseline.get(start..).unwrap_or(baseline)
}

fn runtime_column(target: &TargetVerdict, findings: &[Finding]) -> String {
    let mut versions: BTreeSet<String> = BTreeSet::new();
    for finding in findings {
        if !finding_applies(finding, target) {
            continue;
        }
        let Some(Requirement::Symbol(requirement)) = finding.requirement.as_ref() else {
            continue;
        };
        versions.insert(symbol_token(requirement));
    }
    if versions.is_empty() {
        return "-".to_string();
    }
    versions.into_iter().collect::<Vec<_>>().join(", ")
}

fn symbol_token(requirement: &SymbolRequirement) -> String {
    if let Some(raw) = requirement.raw_version.as_deref() {
        return raw.to_string();
    }
    if !requirement.version.is_empty() {
        if requirement.namespace.is_empty() {
            return requirement.version.clone();
        }
        return format!("{}_{}", requirement.namespace, requirement.version);
    }
    format!("{}: {}", requirement.soname, requirement.symbol)
}

fn status_column(target: &TargetVerdict, findings: &[Finding]) -> String {
    let waived = findings
        .iter()
        .any(|finding| finding.waiver.is_some() && finding_applies(finding, target));
    if waived && target.verdict == Verdict::Pass {
        return "PASS_WITH_WAIVERS".to_string();
    }
    target.verdict.as_str().to_string()
}

fn root_cause_column(target: &TargetVerdict) -> String {
    if target.root_causes.is_empty() {
        return "-".to_string();
    }
    target.root_causes.join("; ")
}

fn render_coverage(coverage: &AnalysisCoverage, out: &mut String) {
    let mut lines: Vec<String> = Vec::new();
    let mut code: Vec<String> = Vec::new();
    if coverage.executable_bytes > 0
        || coverage.decoded_bytes > 0
        || coverage.unknown_instructions > 0
        || coverage.functions_recovered > 0
    {
        let uncovered = coverage
            .executable_bytes
            .saturating_sub(coverage.decoded_bytes);
        code.push(format!("executable {} B", coverage.executable_bytes));
        code.push(format!("decoded {} B", coverage.decoded_bytes));
        code.push(format!("uncovered {uncovered} B"));
        code.push(format!(
            "unknown instructions {}",
            coverage.unknown_instructions
        ));
        code.push(match coverage.functions_total_estimate {
            Some(total) => format!("functions {}/{}", coverage.functions_recovered, total),
            None => format!("functions {}", coverage.functions_recovered),
        });
        code.push(format!(
            "unresolved indirect edges {}",
            coverage.unresolved_indirect_edges
        ));
    }
    if !code.is_empty() {
        lines.push(code.join("; "));
    }
    if coverage.archive_entries.is_some() || coverage.archive_elf_objects.is_some() {
        lines.push(format!(
            "archive entries {}; ELF objects {}",
            option_count(coverage.archive_entries),
            option_count(coverage.archive_elf_objects)
        ));
    }
    if coverage.image_layers.is_some()
        || coverage.image_files.is_some()
        || coverage.image_whiteouts.is_some()
    {
        lines.push(format!(
            "image layers {}; files {}; whiteouts {}",
            option_count(coverage.image_layers),
            option_count(coverage.image_files),
            option_count(coverage.image_whiteouts)
        ));
    }
    for note in &coverage.notes {
        lines.push(format!("note: {note}"));
    }
    if lines.is_empty() {
        lines.push("none recorded".to_string());
    }
    for line in &lines {
        let _ = writeln!(out, "coverage: {line}");
    }
    let _ = writeln!(out);
}

fn option_count(value: Option<u32>) -> String {
    value.map_or("-".to_string(), |count| count.to_string())
}
