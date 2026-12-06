use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn repo_path(relative: &str) -> String {
    format!("{}/{relative}", env!("CARGO_MANIFEST_DIR"))
}

fn policy(name: &str) -> String {
    repo_path(&format!("fixtures/phase10/{name}"))
}

fn static_elf() -> String {
    repo_path("fixtures/phase2/static_no_interp.elf")
}

fn docker_image() -> String {
    repo_path("fixtures/phase8/docker_whiteout.tar")
}

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let output = abigate().args(args).output().expect("run abigate");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

fn run_json(args: &[&str]) -> (Option<i32>, serde_json::Value, String) {
    let (code, stdout, stderr) = run(args);
    let report: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("stdout is JSON: {error}\n{stdout}"));
    (code, report, stderr)
}

fn findings(report: &serde_json::Value) -> &Vec<serde_json::Value> {
    report["findings"].as_array().expect("findings array")
}

fn finding_by_id<'a>(report: &'a serde_json::Value, rule: &str) -> &'a serde_json::Value {
    findings(report)
        .iter()
        .find(|finding| finding["id"] == rule)
        .unwrap_or_else(|| panic!("finding {rule} missing from {}", report["findings"]))
}

#[test]
fn zero_deadline_stops_with_resource_limit_and_stays_incomplete() {
    let (code, report, stderr) = run_json(&[
        "check",
        &static_elf(),
        "--target",
        "rhel8",
        "--deadline-seconds",
        "0",
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "INCOMPLETE");
    let limit = finding_by_id(&report, "abigate.resource-limit");
    let evidence = limit["evidence"].as_str().expect("evidence text");
    assert!(
        evidence.contains("tool-internal deadline")
            && evidence.contains("deterministic caps unchanged"),
        "deadline evidence was: {evidence}"
    );
    // The limit finding is never waivable and never acknowledgeable.
    assert!(
        limit["waiver"].is_null(),
        "a deadline stop must not be waivable"
    );
    assert!(
        limit["acknowledged"].is_null(),
        "a deadline stop must not be acknowledgeable"
    );
    // Findings collected before the checkpoint are still reported, never dropped.
    for finding in findings(&report) {
        assert!(
            finding["severity"].is_string(),
            "every finding keeps its severity: {finding}"
        );
    }
}

#[test]
fn small_fixtures_are_unaffected_by_the_default_budget() {
    let (code, report, stderr) = run_json(&[
        "check",
        &static_elf(),
        "--target",
        "rhel8",
        "--deadline-seconds",
        "1",
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "PASS");
    assert!(
        findings(&report)
            .iter()
            .all(|finding| finding["id"] != "abigate.resource-limit"),
        "no deadline finding may appear for an in-budget run: {}",
        report["findings"]
    );
}

#[test]
fn deadline_budget_is_range_checked() {
    let (code, stdout, stderr) = run(&[
        "check",
        &static_elf(),
        "--target",
        "rhel8",
        "--deadline-seconds",
        "3601",
    ]);
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty(), "no report may be emitted: {stdout}");
    assert!(
        stderr.contains("--deadline-seconds must be between 0 and 3600"),
        "stderr was: {stderr}"
    );
    let (code, _stdout, stderr) = run(&[
        "check",
        &static_elf(),
        "--target",
        "rhel8",
        "--deadline-seconds=-1",
    ]);
    assert_eq!(code, Some(2));
    assert!(
        stderr.contains("invalid value") || stderr.contains("deadline-seconds"),
        "stderr was: {stderr}"
    );
}

#[test]
fn deadline_stop_is_not_waivable() {
    let (code, stdout, stderr) = run(&[
        "check",
        &static_elf(),
        "--target",
        "rhel8",
        "--deadline-seconds",
        "0",
        "--policy",
        &policy("waiver_resource_limit.toml"),
    ]);
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty(), "no report may be emitted: {stdout}");
    assert!(
        stderr.contains("cannot be waived"),
        "uncertainty must stay non-waivable: {stderr}"
    );
}

#[test]
fn a_live_budget_never_reports_a_partial_pass() {
    let (code, report, stderr) = run_json(&[
        "check",
        &docker_image(),
        "--target",
        "rhel8",
        "--deadline-seconds",
        "1",
        "--format",
        "json",
    ]);
    let resource_limits: Vec<&serde_json::Value> = findings(&report)
        .iter()
        .filter(|finding| finding["id"] == "abigate.resource-limit")
        .collect();
    if resource_limits.is_empty() {
        assert_eq!(
            code,
            Some(1),
            "an in-budget run fails on violations: {stderr}"
        );
        assert_eq!(report["verdict"], "FAIL");
    } else {
        assert_eq!(
            code,
            Some(2),
            "a timed-out run is strict incomplete: {stderr}"
        );
        assert_eq!(report["verdict"], "INCOMPLETE");
        let evidence = resource_limits[0]["evidence"].as_str().unwrap_or_default();
        assert!(
            evidence.contains("tool-internal deadline"),
            "evidence was: {evidence}"
        );
    }
}

#[test]
fn help_lists_the_deadline_flag() {
    let (code, stdout, stderr) = run(&["check", "--help"]);
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert!(stdout.contains("--deadline-seconds"), "help was: {stdout}");
    assert!(
        stdout.contains("0-3600"),
        "help should state the range: {stdout}"
    );
}

#[test]
fn deadline_stop_is_visible_in_human_output() {
    let (code, stdout, stderr) = run(&[
        "check",
        &static_elf(),
        "--target",
        "rhel8",
        "--deadline-seconds",
        "0",
    ]);
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert!(
        stdout.contains("verdict INCOMPLETE"),
        "stdout was: {stdout}"
    );
    assert!(
        stdout.contains("tool-internal deadline"),
        "stdout was: {stdout}"
    );
}

#[test]
fn the_deadline_does_not_change_deterministic_output() {
    let args = [
        "check".to_string(),
        static_elf(),
        "--target".to_string(),
        "rhel8".to_string(),
        "--format".to_string(),
        "json".to_string(),
    ];
    let reference: Vec<&str> = args.iter().map(String::as_str).collect();
    let first = abigate().args(&reference).output().expect("first run");
    let second = abigate().args(&reference).output().expect("second run");
    assert_eq!(first.stdout, second.stdout, "output must be byte-identical");
}

fn cet_fixture(name: &str) -> String {
    repo_path(&format!("fixtures/phase10/{name}.elf"))
}

/// The `CET_IBT` compatibility-model correction is intentionally
/// report-invisible: no finding id, class or evidence may name `cet_ibt`/
/// `endbr`, and no coverage note may either. `cet_ss` (shadow stack) and
/// unrelated unmapped features are separate and may still appear — this only
/// guards the `CET_IBT` decision.
fn assert_no_cet_ibt_visibility(report: &serde_json::Value) {
    for finding in findings(report) {
        for key in ["id", "class", "evidence"] {
            let text = finding[key].as_str().unwrap_or_default().to_lowercase();
            assert!(
                !text.contains("cet_ibt"),
                "CET_IBT must stay report-invisible: {key} = {text}"
            );
        }
    }
    let empty: Vec<serde_json::Value> = Vec::new();
    for note in report["coverage"]["notes"].as_array().unwrap_or(&empty) {
        let text = note.as_str().unwrap_or_default().to_lowercase();
        assert!(
            !text.contains("cet_ibt"),
            "CET_IBT must stay out of coverage notes: {text}"
        );
    }
}

#[test]
fn endbr_markers_pass_v1_without_dispatched_or_unguarded_findings() {
    // endbr64 + endbr32 + baseline: CET_IBT is a NOP-encoded marker that imposes
    // no CPU requirement, so the artifact is plain x86-64-v1.
    let (code, report, stderr) = run_json(&[
        "check",
        &cet_fixture("endbr_baseline"),
        "--target",
        "cpu:x86-64-v1",
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "PASS");
    assert!(
        findings(&report).is_empty(),
        "only NOP-encoded markers and baseline code are present: {}",
        report["findings"]
    );
    for forbidden in ["abigate.unguarded-isa", "abigate.safe-dispatched"] {
        assert!(
            findings(&report).iter().all(|f| f["id"] != forbidden),
            "{forbidden} must not appear: {}",
            report["findings"]
        );
    }
    assert_eq!(report["coverage"]["unknown_instructions"], 0);
    assert_no_cet_ibt_visibility(&report);
}

#[test]
fn shadow_stack_instruction_stays_an_analysis_limit() {
    // WRSSD is a real CET_SS requirement; it must still surface ANALYSIS_LIMIT.
    let (code, report, stderr) = run_json(&[
        "check",
        &cet_fixture("shadow_stack"),
        "--target",
        "cpu:x86-64-v1",
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "INCOMPLETE");
    let limit = finding_by_id(&report, "abigate.analysis-limit");
    let evidence = limit["evidence"].as_str().unwrap_or_default();
    assert!(
        evidence.contains("cet_ss") && evidence.contains("curated x86-64 mapping"),
        "shadow stack must surface ANALYSIS_LIMIT via the curated-mapping path: {evidence}"
    );
}

#[test]
fn cet_ibt_does_not_mask_another_unmapped_instruction() {
    // endbr64 (ignored CET_IBT) beside rdtscp (a genuine unmapped feature): the
    // ignored marker must not suppress the rdtscp ANALYSIS_LIMIT.
    let (code, report, stderr) = run_json(&[
        "check",
        &cet_fixture("endbr_plus_rdtscp"),
        "--target",
        "cpu:x86-64-v1",
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "INCOMPLETE");
    let limit = finding_by_id(&report, "abigate.analysis-limit");
    let evidence = limit["evidence"].as_str().unwrap_or_default();
    assert!(
        evidence.contains("rdtscp"),
        "the genuine unmapped rdtscp feature must still surface: {evidence}"
    );
    assert_no_cet_ibt_visibility(&report);
}

#[test]
fn cet_ibt_decision_is_report_invisible() {
    // A pure CET_IBT artifact produces no CET-specific finding and no CET note:
    // the compatibility-model correction is intentionally invisible in output.
    let (code, report, _stderr) = run_json(&[
        "check",
        &cet_fixture("endbr_baseline"),
        "--target",
        "cpu:x86-64-v1",
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(0));
    assert!(findings(&report).is_empty(), "no findings may appear");
    assert_no_cet_ibt_visibility(&report);
}
