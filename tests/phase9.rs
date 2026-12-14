use std::path::Path;
use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn repo_path(relative: &str) -> String {
    format!("{}/{relative}", env!("CARGO_MANIFEST_DIR"))
}

fn policy(name: &str) -> String {
    repo_path(&format!("fixtures/phase9/{name}"))
}

fn wheel() -> String {
    repo_path("fixtures/phase7/wheelpkg_lie-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl")
}

fn cpuid_dispatch() -> String {
    repo_path("fixtures/phase5/cpuid_dispatch.elf")
}

fn static_elf() -> String {
    repo_path("fixtures/phase2/static_no_interp.elf")
}

fn run(args: &[&str], current_dir: Option<&str>) -> (Option<i32>, String, String) {
    let mut command = abigate();
    command.args(args);
    if let Some(dir) = current_dir {
        command.current_dir(Path::new(dir));
    }
    let output = command.output().expect("run abigate");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

fn run_json(args: &[&str], current_dir: Option<&str>) -> (Option<i32>, serde_json::Value, String) {
    let (code, stdout, stderr) = run(args, current_dir);
    let report: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("stdout is JSON: {error}\n{stdout}"));
    (code, report, stderr)
}

fn finding<'a>(report: &'a serde_json::Value, rule: &str) -> &'a serde_json::Value {
    report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .find(|finding| finding["id"] == rule)
        .unwrap_or_else(|| panic!("finding {rule} missing from {}", report["findings"]))
}

#[test]
fn policy_file_is_discovered_in_the_working_directory() {
    let (code, report, stderr) = run_json(
        &["check", &wheel(), "--format", "json"],
        Some(&policy("discovered")),
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["policy"]["path"], ".abigate.toml");
    let sha = report["policy"]["sha256"]
        .as_str()
        .expect("policy sha256 echo");
    assert_eq!(sha.len(), 64, "sha256 hex digest, got {sha}");
    assert!(
        sha.chars().all(|character| character.is_ascii_hexdigit()),
        "sha256 must be hex: {sha}"
    );
    // Policy defaults supplied the target, so no --target was needed.
    assert_eq!(report["targets"].as_array().map(Vec::len), Some(1));
    assert_eq!(report["targets"][0]["target"], "rhel8-x86_64");
}

#[test]
fn explicit_policy_flag_replaces_discovery() {
    let (code, report, stderr) = run_json(
        &[
            "check",
            &wheel(),
            "--policy",
            &policy("waived_wheel.toml"),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert_eq!(report["policy"]["path"], policy("waived_wheel.toml"));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["policy"]["waivers"]["total"], 3);
    assert_eq!(report["policy"]["waivers"]["applied"], 3);
}

#[test]
fn policy_format_default_is_used_when_the_flag_is_absent() {
    let (code, stdout, stderr) = run(
        &[
            "check",
            &wheel(),
            "--policy",
            &policy("policy_format_json.toml"),
        ],
        None,
    );
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|error| panic!("policy format json: {error}"));
    assert_eq!(parsed["verdict"], "FAIL");
}

#[test]
fn cli_target_replaces_policy_targets() {
    let (code, report, stderr) = run_json(
        &[
            "check",
            &wheel(),
            "--policy",
            &policy("waived_wheel.toml"),
            "--target",
            "debian12",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    let targets = report["targets"].as_array().expect("targets array");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0]["target"], "debian12-x86_64");
}

#[test]
fn no_policy_flag_ignores_auto_discovery() {
    let (code, report, stderr) = run_json(
        &[
            "check",
            &wheel(),
            "--target",
            "rhel8",
            "--no-policy",
            "--format",
            "json",
        ],
        Some(&policy("discovered")),
    );
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "FAIL");
    assert!(
        report["policy"]["path"].is_null(),
        "no policy must be echoed: {}",
        report["policy"]
    );
    assert!(
        finding(&report, "abigate.missing-symbol-version")["waiver"].is_null(),
        "waivers must not apply without a policy"
    );
}

#[test]
fn no_policy_flag_cannot_be_combined_with_policy() {
    let (code, _stdout, stderr) = run(
        &[
            "check",
            &wheel(),
            "--no-policy",
            "--policy",
            &policy("waived_wheel.toml"),
        ],
        None,
    );
    assert_eq!(code, Some(2));
    assert!(
        stderr.contains("--no-policy cannot be combined with --policy"),
        "stderr was: {stderr}"
    );
}

#[test]
fn missing_target_without_policy_is_a_config_error() {
    let (code, _stdout, stderr) = run(&["check", &static_elf()], None);
    assert_eq!(code, Some(2));
    // The message must send a first-time user forward, not just refuse: name
    // the all-matrix form and the target-free inspection path.
    assert!(
        stderr.contains("no targets given") && stderr.contains("--target all"),
        "stderr was: {stderr}"
    );
    assert!(stderr.contains("abigate inspect"), "stderr was: {stderr}");
}

#[test]
fn malformed_discovered_policy_is_a_controlled_error() {
    let (code, stdout, stderr) = run(
        &["check", &static_elf(), "--target", "rhel8"],
        Some(&policy("invalid/broken_discovered")),
    );
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty(), "no report may be emitted: {stdout}");
    assert!(
        stderr.contains("policy file .abigate.toml"),
        "stderr was: {stderr}"
    );
}

#[test]
fn parent_directories_are_not_searched_for_policy() {
    // `discovered/` holds a policy; running from a sibling directory with no
    // policy of its own must not inherit it.
    let sibling = policy("waived_wheel.toml");
    let (code, _stdout, stderr) = run(
        &["check", &wheel(), "--target", "rhel8"],
        Some(
            Path::new(&sibling)
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_str()
                .unwrap_or("."),
        ),
    );
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    assert!(
        stderr.contains("verdict FAIL") || stderr.is_empty(),
        "stderr was: {stderr}"
    );
}

#[test]
fn waived_findings_stay_visible_and_exit_zero() {
    let (code, report, stderr) = run_json(
        &[
            "check",
            &wheel(),
            "--policy",
            &policy("waived_wheel.toml"),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "PASS");
    let waiver_ids: Vec<String> = report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter_map(|finding| finding["waiver"].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        waiver_ids,
        vec![
            "w-isoc23-helper".to_string(),
            "w-isoc23-native".to_string(),
            "w-manylinux-ceiling".to_string(),
        ]
    );
}

#[test]
fn waived_verdict_is_displayed_as_pass_with_waivers_in_human_output() {
    let (code, stdout, stderr) = run(
        &["check", &wheel(), "--policy", &policy("waived_wheel.toml")],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert!(
        stdout.contains("verdict PASS_WITH_WAIVERS"),
        "stdout was: {stdout}"
    );
    assert!(
        stdout.contains("waiver=w-manylinux-ceiling"),
        "stdout was: {stdout}"
    );
}

#[test]
fn unmatched_policy_entries_are_reported_not_dropped() {
    let (code, report, stderr) = run_json(
        &[
            "check",
            &wheel(),
            "--policy",
            &policy("strict_unused.toml"),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert_eq!(report["policy"]["waivers"]["total"], 4);
    assert_eq!(report["policy"]["waivers"]["applied"], 3);
    assert_eq!(report["policy"]["waivers"]["unused"][0], "w-stale");
}

#[test]
fn strict_waivers_fails_on_unmatched_policy_entries() {
    let (code, stdout, stderr) = run(
        &[
            "check",
            &wheel(),
            "--policy",
            &policy("strict_unused.toml"),
            "--strict-waivers",
        ],
        None,
    );
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty(), "no report may be emitted: {stdout}");
    assert!(stderr.contains("w-stale"), "stderr was: {stderr}");
}

#[test]
fn strict_waivers_passes_when_every_entry_applies() {
    let (code, _stdout, stderr) = run(
        &[
            "check",
            &wheel(),
            "--policy",
            &policy("waived_wheel.toml"),
            "--strict-waivers",
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
}

#[test]
fn acknowledged_dispatch_exits_zero_but_reports_incomplete() {
    let (code, report, stderr) = run_json(
        &[
            "check",
            &cpuid_dispatch(),
            "--target",
            "rhel8",
            "--policy",
            &policy("cpuid_reviewed.toml"),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(
        finding(&report, "abigate.startup-isa-unsupported")["waiver"],
        "w-startup-avx2"
    );
    assert_eq!(
        finding(&report, "abigate.unknown-dispatch")["acknowledged"],
        "ack-cpuid-dispatch"
    );
    assert_eq!(report["policy"]["acknowledgments"]["applied"], 1);
}

#[test]
fn unacknowledged_dispatch_still_exits_two() {
    let (code, report, stderr) = run_json(
        &[
            "check",
            &cpuid_dispatch(),
            "--target",
            "rhel8",
            "--policy",
            &policy("cpuid_waiver_only.toml"),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(
        finding(&report, "abigate.unknown-dispatch")["acknowledged"].is_null(),
        "the dispatch site is not acknowledged here"
    );
    // No acknowledgment block was declared, so the echo omits it entirely.
    assert!(report["policy"]["acknowledgments"].is_null());
}

#[test]
fn split_findings_name_their_targets_in_human_output() {
    let scoped_policy = write_temp_policy(
        "scoped-waiver-human",
        r#"[[waiver]]
id = "w-startup-rhel8"
rule = "abigate.startup-isa-unsupported"
object = "**/cpuid_dispatch.elf"
feature = "avx2"
targets = ["rhel8-x86_64"]
reason = "audited: startup AVX2 use is behind a verified CPU check on the RHEL 8 deployment"
"#,
    );
    let (code, stdout, stderr) = run(
        &[
            "check",
            &cpuid_dispatch(),
            "--target",
            "rhel8,ubuntu24.04",
            "--policy",
            &scoped_policy,
        ],
        None,
    );
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|line| line.starts_with("finding: StartupIsaUnsupported"))
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "one waived and one unwaived group: {stdout}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("targets=ubuntu24.04-x86_64") && !line.contains("waiver=")),
        "the unwaived group must name its targets: {stdout}"
    );
    assert!(
        lines.iter().any(|line| {
            line.contains("waiver=w-startup-rhel8") && line.contains("targets=rhel8-x86_64")
        }),
        "the waived group must name its targets: {stdout}"
    );
}

#[test]
fn unscoped_waiver_human_output_names_no_targets() {
    let (code, stdout, stderr) = run(
        &[
            "check",
            &cpuid_dispatch(),
            "--target",
            "rhel8,ubuntu24.04",
            "--policy",
            &policy("cpuid_reviewed.toml"),
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    for line in stdout.lines().filter(|line| line.starts_with("finding:")) {
        assert!(
            !line.contains("targets="),
            "an unscoped waiver keeps the aggregated finding line: {line}"
        );
    }
}

#[test]
fn target_scoped_waiver_does_not_hide_other_targets_violations() {
    let scoped_policy = write_temp_policy(
        "scoped-waiver",
        r#"[[waiver]]
id = "w-startup-rhel8"
rule = "abigate.startup-isa-unsupported"
object = "**/cpuid_dispatch.elf"
feature = "avx2"
targets = ["rhel8-x86_64"]
reason = "audited: startup AVX2 use is behind a verified CPU check on the RHEL 8 deployment"
"#,
    );
    let (code, report, stderr) = run_json(
        &[
            "check",
            &cpuid_dispatch(),
            "--target",
            "rhel8,ubuntu24.04",
            "--policy",
            &scoped_policy,
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    assert_eq!(report["verdict"], "FAIL");
    let startup: Vec<&serde_json::Value> = report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|finding| finding["class"] == "STARTUP_ISA_UNSUPPORTED")
        .collect();
    assert_eq!(startup.len(), 2, "one waived and one unwaived group");
    let suppressed = startup
        .iter()
        .find(|finding| finding["waiver"] == "w-startup-rhel8")
        .expect("waived group");
    assert_eq!(suppressed["targets"], serde_json::json!(["rhel8-x86_64"]));
    let remaining = startup
        .iter()
        .find(|finding| finding["waiver"].is_null())
        .expect("unwaived group");
    assert_eq!(
        remaining["targets"],
        serde_json::json!(["ubuntu24.04-x86_64"])
    );
    let target = |id: &str| {
        report["targets"]
            .as_array()
            .expect("targets array")
            .iter()
            .find(|target| target["target"] == id)
            .unwrap_or_else(|| panic!("target {id} missing"))
    };
    assert_eq!(target("ubuntu24.04-x86_64")["verdict"], "FAIL");
    assert_eq!(target("rhel8-x86_64")["verdict"], "INCOMPLETE");
}

#[test]
fn waiver_for_unknown_target_is_a_controlled_error() {
    let (code, stdout, stderr) = run(
        &[
            "check",
            &cpuid_dispatch(),
            "--target",
            "rhel8",
            "--policy",
            &policy("waiver_unknown_target.toml"),
        ],
        None,
    );
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty(), "no report may be emitted: {stdout}");
    assert!(
        stderr.contains("unknown target") && stderr.contains("not-a-target-x86_64"),
        "stderr was: {stderr}"
    );
}

#[test]
fn every_invalid_policy_file_is_a_controlled_error() {
    let invalid_dir = policy("invalid");
    let directory = Path::new(&invalid_dir);
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("invalid policy directory")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    assert!(
        names.len() >= 8,
        "expected a corpus of invalid policies, got {names:?}"
    );
    for name in names {
        let path = format!("{}/{}", policy("invalid"), name);
        let (code, stdout, stderr) = run(
            &[
                "check",
                &cpuid_dispatch(),
                "--target",
                "rhel8",
                "--policy",
                &path,
            ],
            None,
        );
        assert_eq!(code, Some(2), "{name} must be a controlled error");
        assert!(stdout.is_empty(), "{name} must not emit a report: {stdout}");
        assert!(
            stderr.contains("policy file") && stderr.contains("line"),
            "{name} must name the policy and line: {stderr}"
        );
    }
}

#[test]
fn policy_report_is_deterministic() {
    let args = [
        "check".to_string(),
        wheel(),
        "--policy".to_string(),
        policy("waived_wheel.toml"),
        "--format".to_string(),
        "json".to_string(),
    ];
    let reference: Vec<&str> = args.iter().map(String::as_str).collect();
    let first = abigate().args(&reference).output().expect("first run");
    let second = abigate().args(&reference).output().expect("second run");
    assert_eq!(
        first.stdout, second.stdout,
        "policy output must be byte-identical"
    );
}

fn write_temp(label: &str) -> String {
    let dir = std::env::temp_dir().join(format!("abigate-phase9-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temporary directory is created");
    dir.join("report.sarif").to_string_lossy().to_string()
}

fn write_temp_policy(label: &str, contents: &str) -> String {
    let dir = std::env::temp_dir().join(format!("abigate-phase9-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temporary directory is created");
    let path = dir.join("policy.toml");
    std::fs::write(&path, contents).expect("temporary policy is written");
    path.to_string_lossy().to_string()
}

fn read_report_bytes(path: &str) -> Vec<u8> {
    abigate::input::read_bounded(Path::new(path), abigate::input::MAX_RAW_INPUT_BYTES)
        .unwrap_or_else(|error| panic!("read {path}: {error}"))
}

fn read_json(path: &str) -> serde_json::Value {
    let bytes = read_report_bytes(path);
    serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("{path} is JSON: {error}"))
}

#[test]
fn sarif_report_matches_the_json_contract() {
    let sarif_path = write_temp("report");
    let (code, _stdout, stderr) = run(
        &[
            "check",
            &wheel(),
            "--target",
            "rhel8",
            "--policy",
            &policy("waived_wheel.toml"),
            "--sarif",
            &sarif_path,
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    let sarif = read_json(&sarif_path);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let runs = sarif["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1, "one run per invocation");
    let sarif_run = &runs[0];
    assert_eq!(sarif_run["tool"]["driver"]["name"], "abigate");
    assert_eq!(sarif_run["tool"]["driver"]["version"], abigate_version());

    let results = sarif_run["results"].as_array().expect("results array");
    assert_eq!(
        results.len(),
        4,
        "all findings, waived and informational included"
    );
    let rule_ids: Vec<&str> = results
        .iter()
        .map(|result| result["ruleId"].as_str().expect("ruleId"))
        .collect();
    assert_eq!(
        rule_ids,
        vec![
            "abigate.missing-symbol-version",
            "abigate.missing-symbol-version",
            "abigate.package-tag-mismatch",
            "abigate.bundled-dependency",
        ]
    );
    // Informational evidence stays in the report as a note-level result.
    let informational = results
        .iter()
        .find(|result| result["ruleId"] == "abigate.bundled-dependency")
        .expect("bundled dependency evidence");
    assert_eq!(informational["level"], "note");
    // Waived violation is a warning-level result, never an error.
    let waived = results
        .iter()
        .find(|result| result["ruleId"] == "abigate.package-tag-mismatch")
        .expect("waived tag mismatch");
    assert_eq!(waived["level"], "warning");
    assert_eq!(waived["properties"]["waived"], true);
    assert_eq!(waived["properties"]["waiver"], "w-manylinux-ceiling");
    // Unwaived findings keep error level. The waived policy above suppresses
    // every violation, so this uses an unwaived run of the same artifact.
    let unwaived_path = write_temp("sarif/unwaived.sarif");
    let (code, _stdout, stderr) = run(
        &[
            "check",
            &wheel(),
            "--target",
            "rhel8",
            "--sarif",
            &unwaived_path,
        ],
        None,
    );
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    let unwaived_doc = read_json(&unwaived_path);
    let unwaived_results = unwaived_doc["runs"][0]["results"]
        .as_array()
        .expect("results array");
    for result in unwaived_results {
        let rule = result["ruleId"].as_str().unwrap_or_default();
        let expected = if rule == "abigate.bundled-dependency" {
            "note"
        } else {
            "error"
        };
        assert_eq!(result["level"], expected, "{rule} level: {result}");
        assert!(
            result["properties"]["waived"].is_null(),
            "{rule} must not be waived"
        );
    }
    assert_eq!(unwaived_doc["runs"][0]["properties"]["verdict"], "FAIL");

    let properties = &sarif_run["properties"];
    assert_eq!(properties["schema_version"], "abigate.report/0.1.0-alpha.1");
    assert_eq!(properties["tool_version"], abigate_version());
    assert_eq!(properties["verdict"], "PASS_WITH_WAIVERS");
    assert!(properties["policy_path"].is_string());
    assert!(properties["policy_sha256"].is_string());

    let rules = sarif_run["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    let rule_ids: Vec<&str> = rules
        .iter()
        .map(|rule| rule["id"].as_str().expect("rule id"))
        .collect();
    assert_eq!(
        rule_ids,
        vec![
            "abigate.bundled-dependency",
            "abigate.missing-symbol-version",
            "abigate.package-tag-mismatch",
        ]
    );
    for rule in rules {
        assert!(
            rule["shortDescription"]["text"]
                .as_str()
                .is_some_and(|text| !text.is_empty()),
            "every rule needs a description: {rule}"
        );
    }
}

#[test]
fn sarif_locations_carry_object_uri_and_byte_offset() {
    let sarif_path = write_temp("locations");
    let (_code, _stdout, stderr) = run(
        &[
            "check",
            &cpuid_dispatch(),
            "--target",
            "rhel8",
            "--sarif",
            &sarif_path,
        ],
        None,
    );
    assert!(
        stderr.is_empty() || !stderr.contains("ERROR"),
        "stderr was: {stderr}"
    );
    let sarif = read_json(&sarif_path);
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    let startup = results
        .iter()
        .find(|result| result["ruleId"] == "abigate.startup-isa-unsupported")
        .expect("startup ISA finding");
    let location = &startup["locations"][0];
    assert!(location["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .is_some_and(|uri| !uri.contains('\\')));
    assert!(
        location["physicalLocation"]["region"]["byteOffset"].is_number(),
        "byteOffset from file_offset: {location}"
    );
    assert!(location["logicalLocations"]
        .as_array()
        .is_some_and(|locations| locations.iter().any(|entry| entry["name"]
            .as_str()
            .is_some_and(|name| name.contains("cpuid_dispatch")))));
}

#[test]
fn sarif_output_is_deterministic() {
    let first_path = write_temp("first");
    let second_path = write_temp("second");
    let args = vec![
        "check".to_string(),
        wheel(),
        "--target".to_string(),
        "rhel8".to_string(),
        "--sarif".to_string(),
    ];
    for path in [&first_path, &second_path] {
        let mut invocation = args.clone();
        invocation.push(path.clone());
        let (code, _stdout, stderr) = run(&reference_of(&invocation), None);
        assert_eq!(code, Some(1), "stderr was: {stderr}");
    }
    let first = read_report_bytes(&first_path);
    let second = read_report_bytes(&second_path);
    assert_eq!(first, second, "sarif output must be byte-identical");
}

#[test]
fn sarif_written_into_a_missing_directory() {
    let sarif_path = format!(
        "{}/nested/deeper/report.sarif",
        std::env::temp_dir()
            .join(format!("abigate-phase9-sarif-{}", std::process::id()))
            .display()
    );
    let (code, _stdout, stderr) = run(
        &[
            "check",
            &static_elf(),
            "--target",
            "rhel8",
            "--sarif",
            &sarif_path,
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    let sarif = read_json(&sarif_path);
    assert_eq!(
        sarif["runs"][0]["results"].as_array().map(Vec::len),
        Some(0),
        "a passing artifact has no results"
    );
}

#[test]
fn sarif_is_not_written_when_the_flag_is_absent() {
    let sarif_path = write_temp("absent");
    let (code, _stdout, stderr) = run(&["check", &static_elf(), "--target", "rhel8"], None);
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert!(
        !Path::new(&sarif_path).exists(),
        "no sarif file without --sarif"
    );
}

fn abigate_version() -> String {
    let output = abigate().arg("--version").output().expect("run --version");
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    text.split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_string()
}

fn reference_of(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}
// ---------------------------------------------------------------------------
// HTML report integration
// ---------------------------------------------------------------------------

fn html_temp(label: &str) -> String {
    let dir = std::env::temp_dir().join(format!(
        "abigate-phase9-html-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temporary directory is created");
    dir.join("report.html").to_string_lossy().to_string()
}

fn read_html(path: &str) -> String {
    let bytes = abigate::input::read_bounded(Path::new(path), abigate::input::MAX_RAW_INPUT_BYTES)
        .unwrap_or_else(|error| panic!("read {path}: {error}"));
    String::from_utf8_lossy(&bytes).to_string()
}

// HTML entity sequences are built from pieces because the entity text is
// normalized away in some tool payloads; the result is identical.
const HTML_AMP: &str = concat!("&", "amp;");
const HTML_LT: &str = concat!("&", "lt;");
const HTML_GT: &str = concat!("&", "gt;");

fn html_escape(text: &str) -> String {
    text.replace('&', HTML_AMP)
        .replace('<', HTML_LT)
        .replace('>', HTML_GT)
        .replace('"', concat!("&", "quot;"))
        .replace('\'', concat!("&", "#39;"))
}

#[test]
fn html_report_is_self_contained() {
    let path = html_temp("self-contained");
    let (code, _stdout, stderr) = run(
        &[
            "check",
            &wheel(),
            "--target",
            "rhel8",
            "--policy",
            &policy("waived_wheel.toml"),
            "--html",
            &path,
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    let html = read_html(&path);
    assert!(html.starts_with("<!DOCTYPE html>"), "document type: {html}");
    assert!(html.contains("<meta charset=\"utf-8\">"), "charset: {html}");
    assert!(html.contains("</html>"), "closing html: {html}");
    for forbidden in [
        "http://", "https://", "<script", "<link", "<img", "@import", "url(",
    ] {
        assert!(
            !html.contains(forbidden),
            "self-contained HTML must not contain {forbidden}"
        );
    }
    assert!(html.contains("<style>"), "inline style block: {html}");
}

#[test]
fn html_matches_the_json_findings_and_verdicts() {
    let path = html_temp("matches-json");
    let (code, stdout, stderr) = run(
        &[
            "check",
            &wheel(),
            "--target",
            "rhel8",
            "--policy",
            &policy("waived_wheel.toml"),
            "--format",
            "json",
            "--html",
            &path,
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is JSON");
    let html = read_html(&path);

    assert!(html.contains("PASS_WITH_WAIVERS"), "verdict badge: {html}");
    for finding in report["findings"].as_array().expect("findings") {
        let rule = finding["id"].as_str().expect("rule id");
        assert!(html.contains(rule), "rule {rule} missing from HTML");
        if let Some(waiver) = finding["waiver"].as_str() {
            assert!(html.contains(waiver), "waiver {waiver} missing from HTML");
        }
        let evidence = finding["evidence"].as_str().expect("evidence");
        let escaped = html_escape(evidence);
        assert!(
            html.contains(&escaped),
            "evidence missing from HTML: {evidence}"
        );
    }
    for target in report["targets"].as_array().expect("targets") {
        assert!(
            html.contains(target["target"].as_str().expect("target id")),
            "target {} missing from HTML",
            target["target"]
        );
    }
    let dataset_version = report["dataset_version"].as_str().expect("dataset version");
    assert!(
        html.contains(dataset_version),
        "dataset version {dataset_version} missing from HTML"
    );
}

// Windows forbids the characters `<>:"|?*` in file names, so a hostile path
// that exists on every platform uses the still-dangerous ones: `&`, quotes,
// `%`, `#`, and spaces. The escaper's `<`/`>` handling is covered by the
// `hostile_strings_are_escaped` unit test in `src/html.rs`.
#[test]
fn html_escapes_hostile_artifact_paths() {
    let hostile_name = "odd & 'quoted' #1 %.elf";
    let directory =
        std::env::temp_dir().join(format!("abigate-phase9-hostile-{}", std::process::id()));
    let artifact = directory.join(hostile_name);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("hostile directory is created");
    std::fs::copy(static_elf(), &artifact).expect("hostile artifact is written");
    let path = html_temp("hostile");
    let (code, _stdout, stderr) = run(
        &[
            "check",
            artifact.to_str().expect("hostile path"),
            "--target",
            "rhel8",
            "--html",
            &path,
        ],
        None,
    );
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    let html = read_html(&path);
    let escaped_name = html_escape(hostile_name);
    assert!(
        html.contains(&escaped_name),
        "escaped artifact name expected: {escaped_name}"
    );
    // The raw name must never appear as an attribute value; only its escaped
    // form does.
    assert!(
        !html.contains(&format!("data-target=\"{hostile_name}\"")),
        "raw artifact name leaked into an attribute: {html}"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn html_output_is_deterministic() {
    let first = html_temp("first");
    let second = html_temp("second");
    for path in [&first, &second] {
        let (code, _stdout, stderr) = run(
            &["check", &wheel(), "--target", "rhel8", "--html", path],
            None,
        );
        assert_eq!(code, Some(1), "stderr was: {stderr}");
    }
    assert_eq!(
        read_html(&first),
        read_html(&second),
        "HTML must be byte-identical"
    );
}

#[test]
fn html_scorecard_and_coverage_sections_exist() {
    let path = html_temp("sections");
    let (code, _stdout, stderr) = run(
        &[
            "check",
            &cpuid_dispatch(),
            "--target",
            "rhel8",
            "--html",
            &path,
        ],
        None,
    );
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    let html = read_html(&path);
    assert!(
        html.contains("rhel8-x86_64"),
        "scorecard target row: {html}"
    );
    assert!(
        html.contains("FAIL") && html.contains("x86-64-v3"),
        "scorecard status and cpu column: {html}"
    );
    assert!(
        html.contains("decoded") || html.contains("coverage"),
        "coverage counters: {html}"
    );
    assert!(
        html.contains("abigate.unguarded-isa") || html.contains("abigate.startup-isa-unsupported"),
        "findings table: {html}"
    );
}

#[test]
fn html_is_not_written_without_the_flag() {
    let path = html_temp("absent");
    let (code, _stdout, stderr) = run(&["check", &static_elf(), "--target", "rhel8"], None);
    assert_eq!(code, Some(0), "stderr was: {stderr}");
    assert!(!Path::new(&path).exists(), "no HTML file without --html");
}
