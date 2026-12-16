//! SARIF 2.1.0 rendering for abigate reports.
//!
//! The renderer is total: it never panics and never indexes into slices.
//! Output is deterministic -- the same `Report` always serializes to the same
//! SARIF bytes, with no timestamps.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::model::{Finding, FindingClass, Location, Report, Severity};

const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const TOOL_NAME: &str = "abigate";
const TOOL_INFORMATION_URI: &str = "https://github.com/dhjohan/abigate";

/// Render a report as a SARIF 2.1.0 document with exactly one run.
#[must_use]
pub fn to_sarif(report: &Report) -> Value {
    json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [build_run(report)],
    })
}

fn build_run(report: &Report) -> Value {
    let results: Vec<Value> = report.findings.iter().map(build_result).collect();
    json!({
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": &report.tool_version,
                "informationUri": TOOL_INFORMATION_URI,
                "rules": build_rules(&report.findings),
            },
        },
        "results": results,
        "properties": build_run_properties(report),
    })
}

/// One rule per distinct `finding.id`, sorted by rule ID. Rule IDs are stable
/// because `Finding.id` is `FindingClass::rule_id()`.
fn build_rules(findings: &[Finding]) -> Vec<Value> {
    let mut classes: BTreeMap<&str, FindingClass> = BTreeMap::new();
    for finding in findings {
        classes.entry(finding.id.as_str()).or_insert(finding.class);
    }
    classes
        .into_iter()
        .map(|(id, class)| {
            json!({
                "id": id,
                "shortDescription": { "text": class_description(class) },
            })
        })
        .collect()
}

/// Map finding severity and policy suppressions to a SARIF result level:
/// violations are `error` unless waived (`warning`), warnings are `warning`
/// unless waived or acknowledged (`note`), and informational findings are
/// always `note`.
fn result_level(finding: &Finding) -> &'static str {
    match finding.severity {
        Severity::Violation => {
            if finding.waiver.is_some() {
                "warning"
            } else {
                "error"
            }
        }
        Severity::Warning => {
            if finding.waiver.is_some() || finding.acknowledged.is_some() {
                "note"
            } else {
                "warning"
            }
        }
        Severity::Info => "note",
    }
}

/// Self-describing result message: the object (and layer) prefix plus the
/// evidence text, so the message reads correctly outside the findings table.
fn result_message(finding: &Finding) -> String {
    match finding.layer.as_deref() {
        Some(layer) => format!(
            "object={} layer={}: {}",
            finding.object_path, layer, finding.evidence
        ),
        None => format!("object={}: {}", finding.object_path, finding.evidence),
    }
}

fn severity_as_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Violation => "violation",
        Severity::Warning => "warning",
        Severity::Info => "info",
    }
}

/// Result properties: classification plus policy suppressions. Keys that do
/// not apply (waiver, acknowledgment, layer) are omitted entirely.
fn result_properties(finding: &Finding) -> Value {
    let mut properties = Map::new();
    properties.insert(
        "severity".to_string(),
        json!(severity_as_str(finding.severity)),
    );
    properties.insert("artifact_path".to_string(), json!(&finding.artifact_path));
    properties.insert("object_path".to_string(), json!(&finding.object_path));
    properties.insert("targets".to_string(), json!(&finding.targets));
    if let Some(waiver) = finding.waiver.as_deref() {
        properties.insert("waived".to_string(), json!(true));
        properties.insert("waiver".to_string(), json!(waiver));
    }
    if let Some(acknowledged) = finding.acknowledged.as_deref() {
        properties.insert("acknowledged".to_string(), json!(true));
        properties.insert("acknowledgment".to_string(), json!(acknowledged));
    }
    Value::Object(properties)
}

/// One location per result: a physical location on the object (artifact
/// relative URI plus optional region) and logical locations for the object
/// and, when known, the image layer it survives in.
fn build_location(finding: &Finding) -> Value {
    let uri = artifact_uri(&finding.object_path);
    let mut logical_locations = vec![json!({
        "name": &finding.object_path,
        "fullyQualifiedName": &finding.object_path,
    })];
    if let Some(layer) = finding.layer.as_deref() {
        logical_locations.push(json!({
            "name": layer,
            "fullyQualifiedName": layer,
        }));
    }
    let mut physical = Map::new();
    physical.insert("artifactLocation".to_string(), json!({ "uri": uri }));
    if let Some(region) = build_region(finding.location.as_ref()) {
        physical.insert("region".to_string(), region);
    }
    let mut entry = Map::new();
    entry.insert("physicalLocation".to_string(), Value::Object(physical));
    entry.insert(
        "logicalLocations".to_string(),
        Value::Array(logical_locations),
    );
    Value::Object(entry)
}

/// Region from the finding location; omitted when the location carries
/// neither a file offset nor a symbol.
fn build_region(location: Option<&Location>) -> Option<Value> {
    let location = location?;
    let mut region = Map::new();
    if let Some(offset) = location.file_offset {
        region.insert("byteOffset".to_string(), json!(offset));
    }
    if let Some(symbol) = location.symbol_or_function.as_deref() {
        region.insert("snippet".to_string(), json!({ "text": symbol }));
    }
    if region.is_empty() {
        None
    } else {
        Some(Value::Object(region))
    }
}

/// Convert an object path to a deterministic artifact-relative URI:
/// backslashes become forward slashes and every byte outside the RFC 3986
/// path character set (including spaces, `#`, `?`, `%`, control bytes, and
/// all non-ASCII bytes) is percent-encoded as UTF-8.
fn artifact_uri(object_path: &str) -> String {
    let normalized = object_path.replace('\\', "/");
    let mut uri = String::with_capacity(normalized.len());
    for byte in normalized.bytes() {
        if is_uri_path_byte(byte) {
            uri.push(byte as char);
        } else {
            uri.push('%');
            uri.push(hex_digit(byte >> 4));
            uri.push(hex_digit(byte & 0x0F));
        }
    }
    uri
}

/// Bytes allowed literally in a URI path: RFC 3986 `pchar` plus the `/`
/// separator. Everything else is percent-encoded.
fn is_uri_path_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b':'
            | b'@'
            | b'/'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
    )
}

fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        _ => char::from(b'A' + (nibble % 10)),
    }
}

fn build_run_properties(report: &Report) -> Value {
    let mut properties = Map::new();
    properties.insert("schema_version".to_string(), json!(&report.schema_version));
    properties.insert("tool_version".to_string(), json!(&report.tool_version));
    properties.insert(
        "dataset_version".to_string(),
        json!(&report.dataset_version),
    );
    properties.insert("verdict".to_string(), json!(report.display_verdict()));
    if let Some(path) = report.policy.path.as_deref() {
        properties.insert("policy_path".to_string(), json!(path));
    }
    if let Some(sha256) = report.policy.sha256.as_deref() {
        properties.insert("policy_sha256".to_string(), json!(sha256));
    }
    properties.insert(
        "exit_code".to_string(),
        json!(report.exit_code(report.policy.allow_incomplete)),
    );
    Value::Object(properties)
}

fn build_result(finding: &Finding) -> Value {
    json!({
        "ruleId": &finding.id,
        "level": result_level(finding),
        "message": { "text": result_message(finding) },
        "properties": result_properties(finding),
        "locations": [build_location(finding)],
    })
}

/// A short human description for every finding class, including the
/// informational classes whose results are evidence rather than defects.
fn class_description(class: FindingClass) -> &'static str {
    match class {
        FindingClass::DeclaredIsaUnsupported => {
            "artifact declares an instruction-set requirement above the target CPU baseline"
        }
        FindingClass::GlibcPrivateSymbol => {
            "artifact requires a `GLIBC_PRIVATE` symbol that is not a stable cross-version interface"
        }
        FindingClass::MissingSymbolVersion => {
            "artifact requires a symbol version the target runtime does not provide"
        }
        FindingClass::StartupIsaUnsupported => {
            "startup code requires instructions above the target CPU baseline with no dispatch guard"
        }
        FindingClass::UnguardedIsa => {
            "instructions above the target CPU baseline are reachable without a runtime dispatch guard"
        }
        FindingClass::SafeDispatched => {
            "informational evidence of a recognized dispatch guard"
        }
        FindingClass::UnknownDispatch => {
            "dispatch site the analysis could not prove guarded against unsupported instructions"
        }
        FindingClass::LinkagePolicyViolation => {
            "artifact linkage violates the policy, for example dynamic linking where static is required"
        }
        FindingClass::PackageTagMismatch => {
            "package platform tags do not match the policy requirements"
        }
        FindingClass::UnsupportedInput => {
            "input or a required feature is outside the supported analysis surface"
        }
        FindingClass::AnalysisLimit => {
            "analysis stopped at a configured limit, leaving coverage incomplete"
        }
        FindingClass::ResourceLimit => {
            "analysis stopped at a resource limit, leaving coverage incomplete"
        }
        FindingClass::BundledDependency => {
            "informational evidence that a `DT_NEEDED` dependency resolved to a bundled member"
        }
        FindingClass::UnresolvedDependency => {
            "a `DT_NEEDED` dependency resolved to neither a bundled member nor a target runtime library"
        }
        FindingClass::UnsupportedRunpathToken => {
            "a runpath token cannot be expanded against the target environment"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::model::{
        AcknowledgmentEcho, AnalysisCoverage, ArtifactSummary, Location, PolicyEcho, TargetVerdict,
        Verdict, WaiverEcho,
    };

    fn policy_echo() -> PolicyEcho {
        PolicyEcho {
            path: Some(".abigate.toml".into()),
            sha256: Some("0123456789abcdef".into()),
            allow_incomplete: false,
            require_static: false,
            waivers: WaiverEcho::default(),
            acknowledgments: AcknowledgmentEcho::default(),
        }
    }

    fn sample_report(findings: Vec<Finding>) -> Report {
        Report::new(
            "test-dataset",
            policy_echo(),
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
            findings,
            AnalysisCoverage::default(),
        )
    }

    fn sample_finding(class: FindingClass, severity: Severity) -> Finding {
        Finding {
            id: class.rule_id().to_string(),
            class,
            severity,
            artifact_path: "app".into(),
            object_path: "objects/libapp.so".into(),
            layer: None,
            location: None,
            evidence: "evidence text".into(),
            requirement: None,
            targets: vec!["rhel8-x86_64".into()],
            waiver: None,
            acknowledged: None,
        }
    }

    fn first_run(document: &Value) -> &Value {
        document
            .get("runs")
            .and_then(|runs| runs.as_array())
            .and_then(|runs| runs.first())
            .expect("exactly one run")
    }

    fn driver_of(document: &Value) -> &Value {
        first_run(document)
            .get("tool")
            .and_then(|tool| tool.get("driver"))
            .expect("tool.driver object")
    }

    fn results_of(document: &Value) -> &[Value] {
        first_run(document)
            .get("results")
            .and_then(|results| results.as_array())
            .map(Vec::as_slice)
            .expect("results array")
    }

    #[test]
    fn sarif_document_is_valid_2_1_0() {
        let report = sample_report(vec![sample_finding(
            FindingClass::MissingSymbolVersion,
            Severity::Violation,
        )]);
        let document = to_sarif(&report);
        assert_eq!(
            document.get("$schema").and_then(Value::as_str),
            Some("https://json.schemastore.org/sarif-2.1.0.json")
        );
        assert_eq!(
            document.get("version").and_then(Value::as_str),
            Some("2.1.0")
        );
        let runs = document
            .get("runs")
            .and_then(Value::as_array)
            .expect("runs array");
        assert_eq!(runs.len(), 1);
        let driver = driver_of(&document);
        assert_eq!(driver.get("name").and_then(Value::as_str), Some("abigate"));
        assert_eq!(
            driver.get("version").and_then(Value::as_str),
            Some(report.tool_version.as_str())
        );
        assert_eq!(
            driver.get("informationUri").and_then(Value::as_str),
            Some("https://github.com/dhjohan/abigate")
        );
    }

    #[test]
    fn rule_ids_are_stable_and_sorted() {
        let findings = vec![
            sample_finding(FindingClass::UnknownDispatch, Severity::Warning),
            sample_finding(FindingClass::MissingSymbolVersion, Severity::Violation),
            sample_finding(FindingClass::SafeDispatched, Severity::Info),
        ];
        let report = sample_report(findings);
        let document = to_sarif(&report);
        let rules = driver_of(&document)
            .get("rules")
            .and_then(|rules| rules.as_array())
            .expect("rules array");
        let rule_ids: Vec<&str> = rules
            .iter()
            .filter_map(|rule| rule.get("id").and_then(Value::as_str))
            .collect();
        assert_eq!(
            rule_ids,
            vec![
                "abigate.missing-symbol-version",
                "abigate.safe-dispatched",
                "abigate.unknown-dispatch",
            ]
        );
        for rule in rules {
            let text = rule
                .get("shortDescription")
                .and_then(|description| description.get("text"))
                .and_then(Value::as_str)
                .expect("rule short description");
            assert_ne!(text, "");
        }
        for result in results_of(&document) {
            let rule_id = result
                .get("ruleId")
                .and_then(Value::as_str)
                .expect("ruleId");
            assert!(rule_ids.contains(&rule_id));
            let class = FindingClass::from_rule(rule_id).expect("rule id resolves to a class");
            assert_eq!(class.rule_id(), rule_id);
        }
    }

    #[test]
    fn severity_maps_to_levels() {
        let mut waived_violation =
            sample_finding(FindingClass::GlibcPrivateSymbol, Severity::Violation);
        waived_violation.waiver = Some("waiver-1".into());
        let mut waived_warning = sample_finding(FindingClass::UnguardedIsa, Severity::Warning);
        waived_warning.waiver = Some("waiver-2".into());
        let mut acknowledged_warning =
            sample_finding(FindingClass::UnknownDispatch, Severity::Warning);
        acknowledged_warning.acknowledged = Some("ack-1".into());
        let findings = vec![
            sample_finding(FindingClass::MissingSymbolVersion, Severity::Violation),
            waived_violation,
            sample_finding(FindingClass::UnsupportedRunpathToken, Severity::Warning),
            waived_warning,
            acknowledged_warning,
            sample_finding(FindingClass::SafeDispatched, Severity::Info),
        ];
        let report = sample_report(findings);
        let document = to_sarif(&report);
        let results = results_of(&document);
        let mut observed: Vec<(String, String)> = results
            .iter()
            .filter_map(|result| {
                let rule_id = result.get("ruleId").and_then(Value::as_str)?;
                let level = result.get("level").and_then(Value::as_str)?;
                Some((rule_id.to_string(), level.to_string()))
            })
            .collect();
        let mut expected = vec![
            (
                "abigate.missing-symbol-version".to_string(),
                "error".to_string(),
            ),
            (
                "abigate.glibc-private-symbol".to_string(),
                "warning".to_string(),
            ),
            (
                "abigate.unsupported-runpath-token".to_string(),
                "warning".to_string(),
            ),
            ("abigate.unguarded-isa".to_string(), "note".to_string()),
            ("abigate.unknown-dispatch".to_string(), "note".to_string()),
            ("abigate.safe-dispatched".to_string(), "note".to_string()),
        ];
        observed.sort();
        expected.sort();
        assert_eq!(observed, expected);
        for result in results {
            if result.get("ruleId").and_then(Value::as_str) == Some("abigate.unknown-dispatch") {
                let properties = result.get("properties").expect("result properties");
                assert_eq!(properties.get("acknowledged"), Some(&json!(true)));
                assert_eq!(
                    properties.get("acknowledgment").and_then(Value::as_str),
                    Some("ack-1")
                );
                assert_eq!(
                    properties.get("severity").and_then(Value::as_str),
                    Some("warning")
                );
                assert_eq!(
                    properties.get("object_path").and_then(Value::as_str),
                    Some("objects/libapp.so")
                );
                let targets = properties
                    .get("targets")
                    .and_then(|targets| targets.as_array())
                    .expect("targets array");
                assert_eq!(targets.len(), 1);
            }
        }
    }

    #[test]
    fn physical_location_uses_object_uri_and_byte_offset() {
        let mut layered = sample_finding(FindingClass::UnguardedIsa, Severity::Warning);
        layered.object_path = r"objects\usr\lib\libapp.so".into();
        layered.layer = Some("sha256:abc123 [2/3]".into());
        layered.location = Some(Location {
            file_offset: Some(4192),
            virtual_address: Some(0x1000),
            section: Some(".text".into()),
            symbol_or_function: Some("parse_header".into()),
        });
        let report = sample_report(vec![layered]);
        let document = to_sarif(&report);
        let location = results_of(&document)
            .first()
            .and_then(|result| result.get("locations"))
            .and_then(|locations| locations.as_array())
            .and_then(|locations| locations.first())
            .expect("one location per result");
        let physical = location.get("physicalLocation").expect("physical location");
        assert_eq!(
            physical
                .get("artifactLocation")
                .and_then(|artifact| artifact.get("uri"))
                .and_then(Value::as_str),
            Some("objects/usr/lib/libapp.so")
        );
        assert_eq!(
            physical
                .get("region")
                .and_then(|region| region.get("byteOffset"))
                .and_then(Value::as_u64),
            Some(4192)
        );
        assert_eq!(
            physical
                .get("region")
                .and_then(|region| region.get("snippet"))
                .and_then(|snippet| snippet.get("text"))
                .and_then(Value::as_str),
            Some("parse_header")
        );
        let logical = location
            .get("logicalLocations")
            .and_then(|locations| locations.as_array())
            .expect("logical locations");
        assert_eq!(logical.len(), 2);
        assert_eq!(
            logical
                .first()
                .and_then(|entry| entry.get("fullyQualifiedName"))
                .and_then(Value::as_str),
            Some(r"objects\usr\lib\libapp.so")
        );
        assert_eq!(
            logical
                .get(1)
                .and_then(|entry| entry.get("name"))
                .and_then(Value::as_str),
            Some("sha256:abc123 [2/3]")
        );
    }

    #[test]
    fn run_properties_carry_versions_and_policy() {
        let report = sample_report(vec![]);
        let document = to_sarif(&report);
        let properties = first_run(&document)
            .get("properties")
            .expect("run properties object");
        assert_eq!(
            properties.get("schema_version").and_then(Value::as_str),
            Some(report.schema_version.as_str())
        );
        assert_eq!(
            properties.get("tool_version").and_then(Value::as_str),
            Some(report.tool_version.as_str())
        );
        assert_eq!(
            properties.get("dataset_version").and_then(Value::as_str),
            Some(report.dataset_version.as_str())
        );
        assert_eq!(
            properties.get("verdict").and_then(Value::as_str),
            Some(report.display_verdict().as_str())
        );
        assert_eq!(
            properties.get("policy_path").and_then(Value::as_str),
            Some(".abigate.toml")
        );
        assert_eq!(
            properties.get("policy_sha256").and_then(Value::as_str),
            Some("0123456789abcdef")
        );
        assert_eq!(
            properties.get("exit_code").and_then(Value::as_i64),
            Some(i64::from(report.exit_code(false)))
        );

        let mut bare_policy = policy_echo();
        bare_policy.path = None;
        bare_policy.sha256 = None;
        let bare = Report::new(
            "test-dataset",
            bare_policy,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            AnalysisCoverage::default(),
        );
        let bare_document = to_sarif(&bare);
        let bare_properties = first_run(&bare_document)
            .get("properties")
            .expect("run properties object");
        assert!(bare_properties.get("policy_path").is_none());
        assert!(bare_properties.get("policy_sha256").is_none());
    }

    #[test]
    fn run_exit_code_property_honors_allow_incomplete() {
        let mut report = sample_report(vec![sample_finding(
            FindingClass::AnalysisLimit,
            Severity::Warning,
        )]);
        report.policy.allow_incomplete = true;
        assert_eq!(report.exit_code(false), 2);
        assert_eq!(report.exit_code(true), 0);
        let document = to_sarif(&report);
        let properties = first_run(&document)
            .get("properties")
            .expect("run properties object");
        assert_eq!(properties.get("exit_code").and_then(Value::as_i64), Some(0));
    }

    #[test]
    fn output_is_deterministic() {
        let findings = vec![
            sample_finding(FindingClass::MissingSymbolVersion, Severity::Violation),
            sample_finding(FindingClass::SafeDispatched, Severity::Info),
        ];
        let report = sample_report(findings);
        let first = serde_json::to_string(&to_sarif(&report)).unwrap();
        let second = serde_json::to_string(&to_sarif(&report)).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn empty_findings_still_produce_valid_results_array() {
        let report = sample_report(Vec::new());
        let document = to_sarif(&report);
        let results = first_run(&document)
            .get("results")
            .and_then(|results| results.as_array())
            .expect("results array present");
        assert_eq!(results.len(), 0);
        let rules = driver_of(&document)
            .get("rules")
            .and_then(|rules| rules.as_array())
            .expect("rules array present");
        assert_eq!(rules.len(), 0);
    }

    #[test]
    fn artifact_uri_encodes_unsafe_bytes_deterministically() {
        assert_eq!(artifact_uri("objects/libapp.so"), "objects/libapp.so");
        assert_eq!(
            artifact_uri(r"objects\App Library\v1.so"),
            "objects/App%20Library/v1.so"
        );
        assert_eq!(artifact_uri("a#b?c%d.bin"), "a%23b%3Fc%25d.bin");
        assert_eq!(
            artifact_uri("\u{fc}n\u{ef}code/lib.so"),
            "%C3%BCn%C3%AFcode/lib.so"
        );
    }

    #[test]
    fn every_finding_class_has_a_rule_description() {
        for class in FindingClass::ALL {
            assert_ne!(class_description(class), "");
        }
    }
}
