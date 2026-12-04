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
    assert!(
        stderr.contains("--target is required unless a policy file supplies defaults"),
        "stderr was: {stderr}"
    );
}

#[test]
fn malformed_discovered_policy_is_a_controlled_error() {
    let (code, stdout, stderr) = run(
        &["check", &static_elf(), "--target", "rhel8"],
        Some(&policy("broken_discovered")),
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
fn waiver_for_unknown_target_is_a_controlled_error() {
    let (code, stdout, stderr) = run(
        &[
            "check",
            &cpuid_dispatch(),
            "--target",
            "rhel8",
            "--policy",
            &policy("invalid/invalid_bad_target.toml"),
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
        .map(|entry| {
            entry
                .expect("directory entry")
                .file_name()
                .to_string_lossy()
                .to_string()
        })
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
            stderr.contains("configuration error"),
            "{name} must be a configuration error: {stderr}"
        );
        if name == "invalid_bad_target.toml" {
            // This one fails at evaluation time, not at parse time, so it names
            // the offending target instead of a line number.
            assert!(
                stderr.contains("unknown target") && stderr.contains("not-a-target-x86_64"),
                "{name} must name the bad target: {stderr}"
            );
        } else {
            assert!(
                stderr.contains("policy file") && stderr.contains("line"),
                "{name} must name the policy and line: {stderr}"
            );
        }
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
