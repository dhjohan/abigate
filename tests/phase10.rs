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
