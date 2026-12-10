//! Self-contained HTML rendering for abigate reports.
//!
//! The renderer produces exactly one document with no external assets: the
//! stylesheet is inline, there is no script, and nothing in the output
//! references the network. Every interpolated value is HTML-escaped, so a
//! hostile artifact path or evidence string cannot break out of the text or
//! the attribute it is written into. Rendering is deterministic -- the same
//! report always produces the same bytes, with no timestamps.

use std::collections::BTreeSet;
use std::fmt::Write;

use crate::model::{
    AnalysisCoverage, CpuRequirement, Finding, FindingClass, PolicyEcho, Report, Requirement,
    Severity, SymbolRequirement, TargetVerdict, Verdict,
};

const TOOL_NAME: &str = "abigate";

/// HTML entities for the five characters that can end a text node or an
/// attribute value. The apostrophe uses the numeric form so the escaper is
/// safe inside single-quoted attributes too.
const AMP: &str = concat!("&", "amp;");
const LT: &str = concat!("&", "lt;");
const GT: &str = concat!("&", "gt;");
const QUOT: &str = concat!("&", "quot;");
const APOS: &str = concat!("&", "#39;");

/// The single inline stylesheet. No `@import`, no `url(...)`, no remote
/// font, and no JavaScript: the document must render identically when it is
/// uploaded as a CI artifact and opened without a network.
const STYLE: &str = r#"body { margin: 0; padding: 1.5rem; font-family: system-ui, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.45; color: #1b1f23; background: #ffffff; }
h1 { font-size: 1.35rem; margin: 0 0 .75rem 0; }
h2 { font-size: 1.05rem; margin: 1.75rem 0 .5rem 0; padding-bottom: .2rem; border-bottom: 1px solid #d0d7de; }
table { border-collapse: collapse; width: 100%; margin-bottom: 1rem; }
th, td { border: 1px solid #d0d7de; padding: .35rem .5rem; text-align: left; vertical-align: top; }
th { background: #f6f8fa; font-weight: 600; }
tbody tr:nth-child(even) { background: #fbfcfd; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .92em; word-break: break-all; }
.verdict { display: inline-block; padding: .1rem .45rem; border-radius: .25rem; font-weight: 700; }
.status-pass { color: #116329; background: #dafbe1; }
.status-pass-with-waivers { color: #116329; background: #dafbe1; }
.status-fail { color: #a40e26; background: #ffebe9; }
.status-incomplete { color: #7d4e00; background: #fff8c5; }
.status-unknown { color: #57606a; background: #eef1f4; }
.severity-violation { color: #a40e26; }
.severity-warning { color: #7d4e00; }
.severity-info { color: #57606a; }
.muted { color: #57606a; }
"#;

/// Render a report as one self-contained HTML document.
///
/// The report is finalized (sorted) exactly like the JSON rendering, so both
/// outputs agree on finding order and on the verdict they show.
#[must_use]
pub fn to_html(report: &Report) -> String {
    let mut snapshot = report.clone();
    snapshot.finalize();

    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let title = format!("{TOOL_NAME} report - {}", snapshot.display_verdict());
    let _ = writeln!(out, "<title>{}</title>", escape_html(&title));
    out.push_str("<style>\n");
    out.push_str(STYLE);
    out.push_str("</style>\n</head>\n<body>\n");
    render_header(&snapshot, &mut out);
    render_scorecard(&snapshot, &mut out);
    render_findings(&snapshot, &mut out);
    render_coverage(&snapshot.coverage, &mut out);
    render_policy(&snapshot.policy, &mut out);
    out.push_str("</body>\n</html>\n");
    out
}

/// Escape every character that could end a text node or an attribute value.
fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str(AMP),
            '<' => escaped.push_str(LT),
            '>' => escaped.push_str(GT),
            '"' => escaped.push_str(QUOT),
            '\'' => escaped.push_str(APOS),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn render_header(report: &Report, out: &mut String) {
    let verdict = report.display_verdict();
    let verdict_css = escape_html(status_class(&verdict));
    let _ = writeln!(out, "<header id=\"header\">");
    let _ = writeln!(
        out,
        "<h1>{} {}</h1>",
        TOOL_NAME,
        escape_html(&report.tool_version)
    );
    let _ = writeln!(out, "<table class=\"meta\">");
    let _ = writeln!(out, "<tbody>");
    header_row(out, "Tool", TOOL_NAME);
    header_row(out, "Tool version", &report.tool_version);
    header_row(out, "Dataset version", &report.dataset_version);
    header_row(out, "Report schema", &report.schema_version);
    if let Some(path) = report.policy.path.as_deref() {
        header_row(out, "Policy path", path);
    }
    if let Some(sha256) = report.policy.sha256.as_deref() {
        header_row(out, "Policy SHA-256", sha256);
    }
    header_row(
        out,
        "allow_incomplete",
        if report.policy.allow_incomplete {
            "true"
        } else {
            "false"
        },
    );
    header_row(
        out,
        "require_static",
        if report.policy.require_static {
            "true"
        } else {
            "false"
        },
    );
    let _ = writeln!(
        out,
        "<tr><th scope=\"row\">Verdict</th><td><span class=\"verdict {verdict_css}\">{}</span></td></tr>",
        escape_html(&verdict)
    );
    let _ = writeln!(out, "</tbody>");
    let _ = writeln!(out, "</table>");
    let _ = writeln!(out, "</header>");
}

fn header_row(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "<tr><th scope=\"row\">{}</th><td class=\"mono\">{}</td></tr>",
        escape_html(label),
        escape_html(value)
    );
}

fn render_scorecard(report: &Report, out: &mut String) {
    let _ = writeln!(out, "<section id=\"scorecard\">");
    let _ = writeln!(out, "<h2>Scorecard</h2>");
    let _ = writeln!(out, "<table class=\"scorecard\">");
    let _ = writeln!(
        out,
        "<thead><tr><th>Target</th><th>CPU required / baseline</th><th>Runtime required / provided</th><th>Status</th><th>Root cause</th></tr></thead>"
    );
    let _ = writeln!(out, "<tbody>");
    if report.targets.is_empty() {
        let _ = writeln!(
            out,
            "<tr><td colspan=\"5\" class=\"muted\">no targets evaluated</td></tr>"
        );
    }
    for target in &report.targets {
        let cpu = cpu_column(target, &report.findings);
        let runtime = runtime_column(target, &report.findings);
        let status = status_column(target, &report.findings);
        let root_cause = root_cause_column(target);
        let status_css = escape_html(status_class(&status));
        let target_id = escape_html(&target.target);
        let _ = writeln!(
            out,
            "<tr class=\"scorecard-row\" data-target=\"{target_id}\"><td class=\"mono\">{target_id}</td><td>{}</td><td class=\"mono\">{}</td><td><span class=\"verdict {status_css}\">{}</span></td><td>{}</td></tr>",
            escape_html(&cpu),
            escape_html(&runtime),
            escape_html(&status),
            escape_html(&root_cause)
        );
    }
    let _ = writeln!(out, "</tbody>");
    let _ = writeln!(out, "</table>");
    let _ = writeln!(out, "</section>");
}

fn render_findings(report: &Report, out: &mut String) {
    let _ = writeln!(out, "<section id=\"findings\">");
    let _ = writeln!(out, "<h2>Findings</h2>");
    let _ = writeln!(out, "<table class=\"findings\">");
    let _ = writeln!(
        out,
        "<thead><tr><th>Rule ID</th><th>Class</th><th>Severity</th><th>Artifact</th><th>Object</th><th>Layer</th><th>Evidence</th><th>Requirement</th><th>Waiver / acknowledgment</th></tr></thead>"
    );
    let _ = writeln!(out, "<tbody>");
    if report.findings.is_empty() {
        let _ = writeln!(
            out,
            "<tr><td colspan=\"9\" class=\"muted\">no findings</td></tr>"
        );
    }
    let split_keys = report.split_display_keys();
    for finding in &report.findings {
        let rule = escape_html(&finding.id);
        let class = escape_html(&class_name(finding.class));
        let severity = escape_html(&severity_name(finding.severity));
        let artifact = escape_html(&finding.artifact_path);
        let object = escape_html(&finding.object_path);
        let layer = escape_html(finding.layer.as_deref().unwrap_or("-"));
        let evidence = escape_html(&finding.evidence);
        let requirement = escape_html(&requirement_summary(finding.requirement.as_ref()));
        let policy = escape_html(&policy_summary(
            finding,
            split_keys.contains(&finding.display_key()),
        ));
        let severity_css = escape_html(severity_class(finding.severity));
        let _ = writeln!(
            out,
            "<tr class=\"finding\" data-rule-id=\"{rule}\"><td class=\"mono\">{rule}</td><td>{class}</td><td class=\"{severity_css}\">{severity}</td><td class=\"mono\">{artifact}</td><td class=\"mono\">{object}</td><td class=\"mono\">{layer}</td><td>{evidence}</td><td>{requirement}</td><td>{policy}</td></tr>"
        );
    }
    let _ = writeln!(out, "</tbody>");
    let _ = writeln!(out, "</table>");
    let _ = writeln!(out, "</section>");
}

/// Coverage counters. The groups mirror the human coverage block exactly, so
/// the same counter phrases appear in both renderings.
fn render_coverage(coverage: &AnalysisCoverage, out: &mut String) {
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

    let _ = writeln!(out, "<section id=\"coverage\">");
    let _ = writeln!(out, "<h2>Coverage</h2>");
    let _ = writeln!(out, "<table class=\"coverage\">");
    let _ = writeln!(out, "<tbody>");
    let mut recorded = false;
    if !code.is_empty() {
        coverage_row(out, "Code coverage", &code.join("; "));
        recorded = true;
    }
    if coverage.archive_entries.is_some() || coverage.archive_elf_objects.is_some() {
        coverage_row(
            out,
            "Archives",
            &format!(
                "archive entries {}; ELF objects {}",
                option_count(coverage.archive_entries),
                option_count(coverage.archive_elf_objects)
            ),
        );
        recorded = true;
    }
    if coverage.image_layers.is_some()
        || coverage.image_files.is_some()
        || coverage.image_whiteouts.is_some()
    {
        coverage_row(
            out,
            "Image",
            &format!(
                "image layers {}; files {}; whiteouts {}",
                option_count(coverage.image_layers),
                option_count(coverage.image_files),
                option_count(coverage.image_whiteouts)
            ),
        );
        recorded = true;
    }
    for note in &coverage.notes {
        coverage_row(out, "Note", &format!("note: {note}"));
        recorded = true;
    }
    if !recorded {
        coverage_row(out, "Coverage", "none recorded");
    }
    let _ = writeln!(out, "</tbody>");
    let _ = writeln!(out, "</table>");
    let _ = writeln!(out, "</section>");
}

fn coverage_row(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "<tr><th scope=\"row\">{}</th><td>{}</td></tr>",
        escape_html(label),
        escape_html(value)
    );
}

fn render_policy(policy: &PolicyEcho, out: &mut String) {
    let _ = writeln!(out, "<section id=\"policy\">");
    let _ = writeln!(out, "<h2>Policy accounting</h2>");
    let _ = writeln!(out, "<table class=\"policy\">");
    let _ = writeln!(
        out,
        "<thead><tr><th>Entry kind</th><th>Total</th><th>Applied</th><th>Unused</th></tr></thead>"
    );
    let _ = writeln!(out, "<tbody>");
    policy_row(
        out,
        "waivers",
        policy.waivers.total,
        policy.waivers.applied,
        &policy.waivers.unused,
    );
    policy_row(
        out,
        "acknowledgments",
        policy.acknowledgments.total,
        policy.acknowledgments.applied,
        &policy.acknowledgments.unused,
    );
    let _ = writeln!(out, "</tbody>");
    let _ = writeln!(out, "</table>");
    let _ = writeln!(out, "</section>");
}

fn policy_row(out: &mut String, label: &str, total: usize, applied: usize, unused: &[String]) {
    let mut escaped_unused: Vec<String> = Vec::new();
    for entry in unused {
        escaped_unused.push(escape_html(entry));
    }
    let unused = if escaped_unused.is_empty() {
        "0".to_string()
    } else {
        format!("{} ({})", escaped_unused.len(), escaped_unused.join(", "))
    };
    let _ = writeln!(
        out,
        "<tr><th scope=\"row\">{}</th><td>{total}</td><td>{applied}</td><td>{unused}</td></tr>",
        escape_html(label)
    );
}

/// The CSS class that colors a status label.
fn status_class(status: &str) -> &'static str {
    match status {
        "PASS" => "status-pass",
        "FAIL" => "status-fail",
        "INCOMPLETE" => "status-incomplete",
        "PASS_WITH_WAIVERS" => "status-pass-with-waivers",
        _ => "status-unknown",
    }
}

/// The CSS class that colors a severity label.
fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Violation => "severity-violation",
        Severity::Warning => "severity-warning",
        Severity::Info => "severity-info",
    }
}

/// The serialized name of a finding class, matching the JSON output.
fn class_name(class: FindingClass) -> String {
    match serde_json::to_value(class) {
        Ok(serde_json::Value::String(name)) => name,
        _ => String::new(),
    }
}

/// The serialized name of a severity, matching the JSON output.
fn severity_name(severity: Severity) -> String {
    match serde_json::to_value(severity) {
        Ok(serde_json::Value::String(name)) => name,
        _ => String::new(),
    }
}

/// One-line summary of the requirement a finding violates.
fn requirement_summary(requirement: Option<&Requirement>) -> String {
    match requirement {
        None => "-".to_string(),
        Some(Requirement::Cpu(cpu)) => cpu_summary(cpu),
        Some(Requirement::Symbol(symbol)) => symbol_summary(symbol),
    }
}

/// CPU levels and feature set, in the same token style as the human
/// scorecard: `effective X; observed Y; declared Z; features: a, b`.
fn cpu_summary(cpu: &CpuRequirement) -> String {
    let effective = cpu.effective_unguarded_level.as_deref().unwrap_or("-");
    let observed = cpu.observed_level.as_deref().unwrap_or("-");
    let declared = cpu.declared_level.as_deref().unwrap_or("-");
    let features = if cpu.features.is_empty() {
        "-".to_string()
    } else {
        cpu.features
            .iter()
            .map(String::as_str)
            .collect::<Vec<&str>>()
            .join(", ")
    };
    format!("effective {effective}; observed {observed}; declared {declared}; features: {features}")
}

/// Symbol requirement, in the `soname: symbol@VERSION` token style.
fn symbol_summary(symbol: &SymbolRequirement) -> String {
    let version = symbol_version(symbol);
    if version.is_empty() {
        format!("{}: {}", symbol.soname, symbol.symbol)
    } else {
        format!("{}: {}@{}", symbol.soname, symbol.symbol, version)
    }
}

/// The version token of a symbol requirement: the raw version when the
/// artifact spells one out, otherwise the namespaced version.
fn symbol_version(symbol: &SymbolRequirement) -> String {
    if let Some(raw) = symbol.raw_version.as_deref() {
        if !raw.is_empty() {
            return raw.to_string();
        }
    }
    if symbol.version.is_empty() {
        return String::new();
    }
    if symbol.namespace.is_empty() {
        return symbol.version.clone();
    }
    format!("{}_{}", symbol.namespace, symbol.version)
}

/// The waiver and acknowledgment ids attached to a finding. When a
/// target-scoped waiver split this finding, the group's target list is part of
/// the same cell: without it the two rows are indistinguishable except for the
/// presence of a waiver.
fn policy_summary(finding: &Finding, split: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(waiver) = finding.waiver.as_deref() {
        parts.push(format!("waiver: {waiver}"));
    }
    if let Some(acknowledged) = finding.acknowledged.as_deref() {
        parts.push(format!("acknowledgment: {acknowledged}"));
    }
    if split {
        parts.push(format!("targets: {}", finding.targets.join(", ")));
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join("; ")
    }
}

fn option_count(value: Option<u32>) -> String {
    match value {
        Some(count) => count.to_string(),
        None => "-".to_string(),
    }
}

fn finding_applies(finding: &Finding, target: &TargetVerdict) -> bool {
    finding.targets.iter().any(|id| id == &target.target)
}

/// CPU required / baseline column, with the same semantics as the human
/// scorecard.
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

/// Runtime required / provided column, with the same semantics as the human
/// scorecard.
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
    versions.into_iter().collect::<Vec<String>>().join(", ")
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

/// Status column, including the `PASS_WITH_WAIVERS` state.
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

#[cfg(test)]
mod tests {
    use super::*;

    use crate::model::{AcknowledgmentEcho, ArtifactSummary, Location, PolicyEcho, WaiverEcho};

    const HOSTILE: &str = "<script>alert(1)</script> & \" ' < >";

    fn policy_echo() -> PolicyEcho {
        PolicyEcho {
            path: Some(".abigate.toml".into()),
            sha256: Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into()),
            allow_incomplete: false,
            require_static: true,
            waivers: WaiverEcho {
                total: 2,
                applied: 1,
                unused: vec!["w-stale".into()],
            },
            acknowledgments: AcknowledgmentEcho {
                total: 1,
                applied: 1,
                unused: vec![],
            },
        }
    }

    fn symbol_finding() -> Finding {
        Finding {
            id: FindingClass::MissingSymbolVersion.rule_id().to_string(),
            class: FindingClass::MissingSymbolVersion,
            severity: Severity::Violation,
            artifact_path: "app".into(),
            object_path: "app".into(),
            layer: None,
            location: Some(Location {
                file_offset: Some(0x14280),
                virtual_address: Some(0x0040_1000),
                section: Some(".text".into()),
                symbol_or_function: Some("parse_header".into()),
            }),
            evidence: "memcpy@GLIBC_2.38 from libc.so.6 is not provided by target ABI".into(),
            requirement: Some(Requirement::Symbol(SymbolRequirement {
                soname: "libc.so.6".into(),
                namespace: "GLIBC".into(),
                symbol: "memcpy".into(),
                version: "2.38".into(),
                raw_version: Some("GLIBC_2.38".into()),
            })),
            targets: vec!["rhel8-x86_64".into()],
            waiver: None,
            acknowledged: None,
        }
    }

    fn cpu_finding() -> Finding {
        Finding {
            id: FindingClass::UnguardedIsa.rule_id().to_string(),
            class: FindingClass::UnguardedIsa,
            severity: Severity::Warning,
            artifact_path: "app".into(),
            object_path: "objects/libapp.so".into(),
            layer: Some("sha256:abc123 [2/3]".into()),
            location: None,
            evidence: "vpbroadcastb at .text+0x14280".into(),
            requirement: Some(Requirement::Cpu(CpuRequirement {
                features: ["avx2".to_string()].into_iter().collect(),
                declared_level: Some("x86-64-v3".into()),
                observed_level: Some("x86-64-v3".into()),
                effective_unguarded_level: Some("x86-64-v1".into()),
            })),
            targets: vec!["ubuntu24.04-x86_64".into()],
            waiver: Some("w-1".into()),
            acknowledged: None,
        }
    }

    fn dispatch_finding() -> Finding {
        Finding {
            id: FindingClass::UnknownDispatch.rule_id().to_string(),
            class: FindingClass::UnknownDispatch,
            severity: Severity::Warning,
            artifact_path: "app".into(),
            object_path: "app".into(),
            layer: None,
            location: None,
            evidence: "CPUID idiom at .text+0x2000".into(),
            requirement: None,
            targets: vec!["rhel8-x86_64".into()],
            waiver: None,
            acknowledged: Some("ack-1".into()),
        }
    }

    fn sample_report() -> Report {
        Report::new(
            "2026-11-28.1",
            policy_echo(),
            vec![
                TargetVerdict {
                    target: "rhel8-x86_64".into(),
                    architecture: "x86_64".into(),
                    cpu: "x86-64-v1".into(),
                    abi_kind: "glibc".into(),
                    verdict: Verdict::Fail,
                    root_causes: vec!["libc.so.6: memcpy@GLIBC_2.38".into()],
                    provisional: false,
                },
                TargetVerdict {
                    target: "ubuntu24.04-x86_64".into(),
                    architecture: "x86_64".into(),
                    cpu: "x86-64-v1".into(),
                    abi_kind: "glibc".into(),
                    verdict: Verdict::Pass,
                    root_causes: vec![],
                    provisional: false,
                },
            ],
            vec![ArtifactSummary {
                logical_path: "app".into(),
                source: "app".into(),
                format: "raw-elf".into(),
                size_bytes: 4096,
            }],
            vec![symbol_finding(), cpu_finding(), dispatch_finding()],
            AnalysisCoverage {
                executable_bytes: 4096,
                decoded_bytes: 4000,
                functions_recovered: 12,
                functions_total_estimate: Some(20),
                unresolved_indirect_edges: 3,
                unknown_instructions: 1,
                archive_entries: Some(12),
                archive_elf_objects: Some(2),
                image_layers: None,
                image_files: None,
                image_whiteouts: None,
                notes: vec!["partial disassembly coverage".into()],
            },
        )
    }

    fn hostile_report() -> Report {
        let mut report = sample_report();
        report.findings[0].id = HOSTILE.to_string();
        report.findings[0].evidence = HOSTILE.to_string();
        report.findings[0].artifact_path = HOSTILE.to_string();
        report.findings[0].object_path = HOSTILE.to_string();
        report.targets[0].root_causes = vec![HOSTILE.to_string()];
        report.coverage.notes = vec![HOSTILE.to_string()];
        report.policy.path = Some(HOSTILE.to_string());
        report.policy.waivers.unused = vec![HOSTILE.to_string()];
        report
    }

    /// The scorecard row that belongs to one target.
    fn scorecard_row(html: &str, target: &str) -> String {
        let marker = format!("data-target=\"{target}\"");
        let start = html.find(&marker).expect("scorecard row for the target");
        let rest = html
            .get(start..)
            .expect("scorecard row starts at a boundary");
        let end = rest.find("</tr>").expect("scorecard row terminator");
        rest.get(..end).unwrap_or(rest).to_string()
    }

    #[test]
    fn html_is_self_contained() {
        let html = to_html(&sample_report());
        for forbidden in [
            "http://", "https://", "<script", "@import", "url(", "<link", "<img",
        ] {
            assert!(
                !html.contains(forbidden),
                "self-contained output must not contain {forbidden}: {html}"
            );
        }
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.trim_end().ends_with("</html>"));
    }

    #[test]
    fn hostile_strings_are_escaped() {
        let html = to_html(&hostile_report());
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "raw hostile text must never appear: {html}"
        );
        assert!(
            !html.to_lowercase().contains("<script"),
            "no unescaped script tag may appear: {html}"
        );
        assert!(
            html.contains(&escape_html(HOSTILE)),
            "hostile text must be escaped: {html}"
        );
        for entity in [AMP, LT, GT, QUOT, APOS] {
            assert!(
                html.contains(entity),
                "escaped entity {entity} must be present: {html}"
            );
        }
        assert!(
            !html.contains("data-rule-id=\"<script"),
            "attributes must not be broken out of: {html}"
        );
        assert!(
            html.contains("data-rule-id=\"\u{26}lt;script"),
            "attribute values must be escaped: {html}"
        );
    }

    #[test]
    fn html_matches_json_findings_and_verdicts() {
        let report = sample_report();
        let html = to_html(&report);
        for finding in &report.findings {
            assert!(
                html.contains(&escape_html(&finding.id)),
                "rule id {} missing from the HTML",
                finding.id
            );
            assert!(
                html.contains(&escape_html(&finding.evidence)),
                "evidence missing from the HTML: {}",
                finding.evidence
            );
        }
        assert!(html.contains(&report.display_verdict()));
        for target in &report.targets {
            let row = scorecard_row(&html, &target.target);
            assert!(row.contains(&escape_html(&target.target)));
            assert!(row.contains(target.verdict.as_str()));
        }
        assert!(html.contains(&report.tool_version));
        assert!(html.contains(&report.dataset_version));
        assert_eq!(
            html.matches("class=\"finding\"").count(),
            report.findings.len(),
            "one findings row per finding"
        );
    }

    #[test]
    fn output_is_deterministic() {
        let report = sample_report();
        let first = to_html(&report);
        let second = to_html(&report);
        assert_eq!(first, second);
    }

    #[test]
    fn split_findings_name_their_targets_and_unsplit_findings_do_not() {
        let mut report = sample_report();
        let base = report.findings[0].clone();
        let mut other_group = base.clone();
        other_group.targets = vec!["ubuntu24.04-x86_64".to_string()];
        other_group.waiver = Some("w-1".to_string());
        report.findings.push(other_group);
        report.findings[0].targets = vec!["rhel8-x86_64".to_string()];
        report.finalize();

        let html = to_html(&report);
        assert_eq!(
            html.matches("class=\"finding\"").count(),
            report.findings.len(),
            "one findings row per finding"
        );
        assert!(
            html.contains("targets: rhel8-x86_64"),
            "the unwaived group must name its targets: {html}"
        );
        assert!(
            html.contains("targets: ubuntu24.04-x86_64"),
            "the waived group must name its targets: {html}"
        );

        let unsplit = sample_report();
        let plain = to_html(&unsplit);
        assert!(
            !plain.contains("targets: "),
            "a report without a split keeps its existing policy cell: {plain}"
        );
    }

    #[test]
    fn scorecard_and_coverage_sections_exist() {
        let report = sample_report();
        let html = to_html(&report);
        assert!(html.contains("id=\"scorecard\""));
        assert!(html.contains("id=\"coverage\""));
        assert_eq!(
            html.matches("class=\"scorecard-row\"").count(),
            report.targets.len(),
            "one scorecard row per target"
        );
        for target in &report.targets {
            assert!(html.contains(&escape_html(&target.target)));
        }
        assert!(html.contains("PASS_WITH_WAIVERS"));
        assert!(html.contains("observed x86-64-v3; effective x86-64-v1"));
        assert!(html.contains("executable 4096 B"));
        assert!(html.contains("decoded 4000 B"));
        assert!(html.contains("uncovered 96 B"));
        assert!(html.contains("unknown instructions 1"));
        assert!(html.contains("functions 12/20"));
        assert!(html.contains("unresolved indirect edges 3"));
        assert!(html.contains("archive entries 12"));
        assert!(html.contains("ELF objects 2"));
        assert!(html.contains("note: partial disassembly coverage"));
        assert!(html.contains("id=\"policy\""));
        assert!(html.contains("waivers"));
        assert!(html.contains("acknowledgments"));
        assert!(html.contains("w-stale"));
    }
}
