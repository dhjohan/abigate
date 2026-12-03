use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture() -> String {
    // Phase 2 analyzes raw ELF; this unsupported input keeps the generic CLI
    // tests focused on INCOMPLETE handling rather than ELF verdicts.
    format!("{}/fixtures/phase2/not_elf.bin", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn unknown_target_exits_2() {
    let output = abigate()
        .args(["check", &fixture(), "--target", "nope"])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown target"), "stderr was: {stderr}");
}

#[test]
fn missing_artifact_exits_2() {
    let output = abigate()
        .args(["check", "does-not-exist.bin", "--target", "rhel8"])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("does not exist"), "stderr was: {stderr}");
}

#[test]
fn strict_incomplete_exits_2_and_allow_incomplete_exits_0() {
    let strict = abigate()
        .args(["check", &fixture(), "--target", "rhel8", "--format", "json"])
        .output()
        .expect("run abigate");
    assert_eq!(strict.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&strict.stdout).expect("stdout is JSON");
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(report["schema_version"], "abigate.report/0.1.0-alpha.1");

    let allowed = abigate()
        .args([
            "check",
            &fixture(),
            "--target",
            "rhel8",
            "--format",
            "json",
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(allowed.status.code(), Some(0));
    let report: serde_json::Value =
        serde_json::from_slice(&allowed.stdout).expect("stdout is JSON");
    assert_eq!(report["verdict"], "INCOMPLETE");
}

#[test]
fn cpu_override_is_visible_in_json() {
    let output = abigate()
        .args([
            "check",
            &fixture(),
            "--target",
            "ubuntu24.04,x86-64-v2",
            "--cpu",
            "x86-64-v3",
            "--format",
            "json",
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("stdout is JSON");
    let targets = report["targets"].as_array().expect("targets array");
    let ubuntu = targets
        .iter()
        .find(|t| t["target"] == "ubuntu24.04-x86_64")
        .expect("ubuntu target present");
    assert_eq!(ubuntu["cpu"], "x86-64-v3");
    assert_eq!(ubuntu["abi_kind"], "glibc");
    let cpu_only = targets
        .iter()
        .find(|t| t["target"] == "cpu:x86-64-v2")
        .expect("cpu target present");
    assert_eq!(cpu_only["cpu"], "x86-64-v2");
}

#[test]
fn multiple_artifacts_have_separate_findings() {
    let output = abigate()
        .args([
            "check",
            &fixture(),
            &fixture(),
            "--target",
            "rhel8",
            "--format",
            "json",
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("stdout is JSON");
    let findings = report["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .all(|finding| finding["artifact_path"] == fixture()));
}

#[test]
fn unknown_cpu_for_os_target_exits_2() {
    let output = abigate()
        .args(["check", &fixture(), "--target", "rhel8", "--cpu", "nope"])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown CPU baseline"),
        "stderr was: {stderr}"
    );
}

#[test]
fn invalid_output_format_exits_2_with_diagnostic_only_on_stderr() {
    let output = abigate()
        .args([
            "check",
            &fixture(),
            "--target",
            "rhel8",
            "--format",
            "bogus",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.is_empty(),
        "stdout was: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid value") && stderr.contains("--format"),
        "stderr was: {stderr}"
    );
}

#[test]
fn duplicate_cli_targets_are_deduplicated() {
    let output = abigate()
        .args([
            "check",
            &fixture(),
            "--target",
            "rhel8,rhel8-x86_64,rhel8",
            "--format",
            "json",
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("stdout is JSON");
    let targets = report["targets"].as_array().expect("targets array");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0]["target"], "rhel8-x86_64");
}

#[test]
fn json_file_is_created_and_matches_stdout() {
    let path = std::env::temp_dir().join(format!("abigate-cli-json-{}.json", std::process::id()));
    if path.exists() {
        std::fs::remove_file(&path).expect("remove stale temporary report");
    }
    let output = abigate()
        .args([
            "check",
            &fixture(),
            "--target",
            "rhel8",
            "--format",
            "json",
            "--json",
            path.to_str().unwrap(),
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(0));
    let stdout_json = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    let file_bytes = abigate::input::read_bounded(
        std::path::Path::new(&path),
        abigate::input::MAX_RAW_INPUT_BYTES,
    )
    .expect("json file exists");
    let file_json = String::from_utf8(file_bytes).expect("json file is UTF-8");
    assert_eq!(stdout_json.trim_end(), file_json);
    let parsed: serde_json::Value = serde_json::from_str(&file_json).expect("file is JSON");
    assert_eq!(parsed["verdict"], "INCOMPLETE");
    std::fs::remove_file(&path).expect("remove temporary report");
}

#[test]
fn identical_cli_invocations_produce_byte_identical_json() {
    let args = [
        "check",
        &fixture(),
        "--target",
        "rhel8,x86-64-v2",
        "--format",
        "json",
        "--allow-incomplete",
    ];
    let first = abigate().args(args).output().expect("run abigate");
    let second = abigate().args(args).output().expect("run abigate again");
    assert_eq!(first.status.code(), Some(0));
    assert_eq!(second.status.code(), Some(0));
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(first.stderr, second.stderr);
}

#[test]
fn human_output_and_diagnostics_use_correct_streams() {
    let success = abigate()
        .args([
            "check",
            &fixture(),
            "--target",
            "rhel8",
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(success.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&success.stdout);
    assert!(stdout.starts_with("abigate "), "stdout was: {stdout}");
    assert!(
        stdout.contains("target: rhel8-x86_64"),
        "stdout was: {stdout}"
    );
    assert!(
        !stdout.trim_start().starts_with('{'),
        "stdout was: {stdout}"
    );
    assert!(
        success.stderr.is_empty(),
        "stderr was: {}",
        String::from_utf8_lossy(&success.stderr)
    );

    let failure = abigate()
        .args(["check", &fixture(), "--target", "nope"])
        .output()
        .expect("run abigate with bad target");
    assert_eq!(failure.status.code(), Some(2));
    assert!(
        failure.stdout.is_empty(),
        "stdout was: {}",
        String::from_utf8_lossy(&failure.stdout)
    );
    let stderr = String::from_utf8_lossy(&failure.stderr);
    assert!(stderr.contains("unknown target"), "stderr was: {stderr}");
}

#[test]
fn root_help_and_version_exit_0_with_expected_stdout() {
    let help = abigate().arg("--help").output().expect("run abigate help");
    assert_eq!(help.status.code(), Some(0));
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("Usage:"), "stdout was: {help_stdout}");
    assert!(help_stdout.contains("check"), "stdout was: {help_stdout}");
    assert!(
        help.stderr.is_empty(),
        "stderr was: {}",
        String::from_utf8_lossy(&help.stderr)
    );

    let version = abigate()
        .arg("--version")
        .output()
        .expect("run abigate version");
    assert_eq!(version.status.code(), Some(0));
    let version_stdout = String::from_utf8_lossy(&version.stdout);
    assert!(
        version_stdout.starts_with("abigate "),
        "stdout was: {version_stdout}"
    );
    assert!(
        version.stderr.is_empty(),
        "stderr was: {}",
        String::from_utf8_lossy(&version.stderr)
    );
}

#[test]
fn check_help_exits_0_with_options() {
    let output = abigate()
        .args(["check", "--help"])
        .output()
        .expect("run abigate check help");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Usage:"), "stdout was: {stdout}");
    assert!(stdout.contains("--target"), "stdout was: {stdout}");
    assert!(stdout.contains("--format"), "stdout was: {stdout}");
    assert!(
        output.stderr.is_empty(),
        "stderr was: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
