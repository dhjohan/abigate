use std::path::Path;
use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture() -> String {
    // Phase 2 analyzes raw ELF; this unsupported input keeps the generic CLI
    // tests focused on INCOMPLETE handling rather than ELF verdicts.
    format!("{}/fixtures/phase2/not_elf.bin", env!("CARGO_MANIFEST_DIR"))
}

fn fixture_path(relative: &str) -> String {
    format!("{}/fixtures/{relative}", env!("CARGO_MANIFEST_DIR"))
}

fn read_fixture_bytes(relative: &str) -> Vec<u8> {
    let path = fixture_path(relative);
    abigate::input::read_bounded(Path::new(&path), abigate::input::MAX_RAW_INPUT_BYTES)
        .expect("fixture bytes are bounded")
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("abigate-cli-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temporary directory is created");
    dir
}

fn tar_header(name: &str, size: usize) -> Vec<u8> {
    let mut header = vec![0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    let size_text = format!("{size:011o}\0");
    header[124..124 + size_text.len()].copy_from_slice(size_text.as_bytes());
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[148..156].copy_from_slice(b"        ");
    let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    let field = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(field.as_bytes());
    header
}

fn single_member_tar(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = tar_header(name, data.len());
    out.extend_from_slice(data);
    let padding = (512 - (data.len() % 512)) % 512;
    out.extend(std::iter::repeat_n(0u8, padding));
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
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
fn target_all_expands_to_verified_profiles() {
    let output = abigate()
        .args([
            "check",
            &fixture_path("phase2/static_no_interp.elf"),
            "--target",
            "all",
            "--format",
            "json",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr was: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("stdout is JSON");
    let targets = report["targets"].as_array().expect("targets array");
    let ids: Vec<&str> = targets
        .iter()
        .map(|target| target["target"].as_str().expect("target id"))
        .collect();
    assert!(ids.contains(&"rhel8-x86_64"));
    assert!(ids.contains(&"alpine-x86_64"));
    assert!(ids.contains(&"cpu:x86-64-v1"));
    assert!(ids.contains(&"cpu:x86-64-v4"));
    assert!(!ids.contains(&"rhel10-x86_64"));
    assert!(!ids.contains(&"ubuntu26.04-x86_64"));
    assert!(targets.iter().all(|target| target["verdict"] == "PASS"));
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
    assert!(stdout.contains("rhel8-x86_64"), "stdout was: {stdout}");
    assert!(
        stdout.contains("CPU required / baseline"),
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

#[test]
fn readme_documents_every_public_check_flag() {
    let output = abigate()
        .args(["check", "--help"])
        .output()
        .expect("run abigate check help");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let readme = include_str!("../README.md");

    for command in [
        "abigate --help",
        "abigate --version",
        "abigate check --help",
        "abigate check <artifact...> --target <target...> [options]",
    ] {
        assert!(readme.contains(command), "README.md is missing: {command}");
    }

    let mut missing = Vec::new();
    for token in stdout.split_whitespace() {
        if !token.starts_with("--")
            || !token
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
        {
            continue;
        }
        if !readme.contains(token) {
            missing.push(token.to_string());
        }
    }
    assert!(
        missing.is_empty(),
        "README.md does not document public check flags: {}",
        missing.join(", ")
    );
}

#[test]
fn human_scorecard_shows_required_and_provided_columns() {
    let output = abigate()
        .args([
            "check",
            &fixture_path("phase2/dynamic_glibc_2_38.elf"),
            "--target",
            "rhel8",
            "--format",
            "human",
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Target"), "stdout was: {stdout}");
    assert!(
        stdout.contains("CPU required / baseline"),
        "stdout was: {stdout}"
    );
    assert!(
        stdout.contains("Runtime required / provided"),
        "stdout was: {stdout}"
    );
    assert!(stdout.contains("Status"), "stdout was: {stdout}");
    assert!(stdout.contains("Root cause"), "stdout was: {stdout}");
    assert!(
        stdout.contains("rhel8-x86_64  x86-64-v1  "),
        "stdout was: {stdout}"
    );
    assert!(stdout.contains(" GLIBC_2.38 "), "stdout was: {stdout}");
    assert!(stdout.contains(" FAIL "), "stdout was: {stdout}");
}

#[test]
fn human_scorecard_shows_cpu_requirement_above_baseline() {
    let output = abigate()
        .args([
            "check",
            &fixture_path("phase3/avx2_text.elf"),
            "--target",
            "rhel8",
            "--format",
            "human",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("x86-64-v3 > v1"), "stdout was: {stdout}");
    let cpu_only = abigate()
        .args([
            "check",
            &fixture_path("phase3/avx2_text.elf"),
            "--target",
            "cpu:x86-64-v1,x86-64-v3",
            "--format",
            "human",
        ])
        .output()
        .expect("run abigate");
    let stdout = String::from_utf8_lossy(&cpu_only.stdout);
    assert!(stdout.contains("v3 > v1"), "stdout was: {stdout}");
    assert!(stdout.contains("x86-64-v3"), "stdout was: {stdout}");
}

#[test]
fn human_coverage_section_renders_counts_and_notes() {
    let image = abigate()
        .args([
            "check",
            &fixture_path("phase8/docker_whiteout.tar"),
            "--target",
            "rhel8",
            "--format",
            "human",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(image.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&image.stdout);
    assert!(
        stdout.contains("coverage: executable "),
        "stdout was: {stdout}"
    );
    assert!(stdout.contains("decoded "), "stdout was: {stdout}");
    assert!(stdout.contains("uncovered "), "stdout was: {stdout}");
    assert!(
        stdout.contains("unknown instructions "),
        "stdout was: {stdout}"
    );
    assert!(stdout.contains("functions "), "stdout was: {stdout}");
    assert!(
        stdout.contains("coverage: image layers 3; files 5; whiteouts 1"),
        "stdout was: {stdout}"
    );
    assert!(stdout.contains("coverage: note: "), "stdout was: {stdout}");

    let archive = abigate()
        .args([
            "check",
            &fixture_path("phase6/bundle_minimal.tar"),
            "--target",
            "rhel8",
            "--format",
            "human",
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(archive.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&archive.stdout);
    assert!(
        stdout.contains("coverage: archive entries "),
        "stdout was: {stdout}"
    );
    assert!(stdout.contains("ELF objects "), "stdout was: {stdout}");
}

#[test]
fn human_output_keeps_layer_provenance_and_artifact_summaries() {
    let path = fixture_path("phase8/docker_whiteout.tar");
    let output = abigate()
        .args(["check", &path, "--target", "rhel8", "--format", "human"])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(&format!("artifact: {path} (docker-image,")),
        "stdout was: {stdout}"
    );
    assert!(
        stdout.contains(&format!("artifact: app/server in {path} (raw-elf,")),
        "stdout was: {stdout}"
    );
    assert!(
        stdout.contains("layer=l3/layer.tar [3/3]"),
        "stdout was: {stdout}"
    );
    assert!(
        stdout.contains("finding: MissingSymbolVersion"),
        "stdout was: {stdout}"
    );
}

#[test]
fn json_stdout_stays_pure_json_when_json_path_is_set() {
    let dir = temp_dir("json-path");
    let path = dir.join("report.json");
    let output = abigate()
        .args([
            "check",
            &fixture(),
            "--target",
            "rhel8",
            "--format",
            "json",
            "--json",
            path.to_str().expect("temporary path is UTF-8"),
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        serde_json::from_str::<serde_json::Value>(stdout.trim_end()).is_ok(),
        "stdout was: {stdout}"
    );
    assert!(!stdout.contains("artifact:"), "stdout was: {stdout}");
    assert!(!stdout.contains("coverage:"), "stdout was: {stdout}");
    assert!(!stdout.contains("Target"), "stdout was: {stdout}");
    let file_bytes =
        abigate::input::read_bounded(Path::new(&path), abigate::input::MAX_RAW_INPUT_BYTES)
            .expect("json file exists");
    let file_text = String::from_utf8(file_bytes).expect("json file is UTF-8");
    assert_eq!(stdout.trim_end(), file_text);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nested_member_path_collision_still_reports_object_row() {
    let dir = temp_dir("collision");
    let archive = dir.join("collide.tar");
    let elf = read_fixture_bytes("phase2/static_no_interp.elf");
    std::fs::write(&archive, single_member_tar("collide.tar", &elf))
        .expect("temporary tar is written");
    let output = abigate()
        .args([
            "check",
            "collide.tar",
            "--target",
            "rhel8",
            "--format",
            "json",
            "--allow-incomplete",
        ])
        .current_dir(&dir)
        .output()
        .expect("run abigate from the temporary directory");
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("stdout is JSON");
    let artifacts = report["artifacts"].as_array().expect("artifacts array");
    assert!(
        artifacts
            .iter()
            .any(|row| row["format"] == "tar" && row["source"] == "collide.tar"),
        "artifacts were: {artifacts:?}"
    );
    assert!(
        artifacts
            .iter()
            .any(|row| row["format"] == "raw-elf" && row["logical_path"] == "collide.tar"),
        "nested member row must survive a member-path collision; artifacts were: {artifacts:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn json_file_write_failure_maps_to_io_error_without_panic() {
    let dir = temp_dir("write-failure");
    let output = abigate()
        .args([
            "check",
            &fixture(),
            "--target",
            "rhel8",
            "--format",
            "json",
            "--json",
            dir.to_str().expect("temporary path is UTF-8"),
            "--allow-incomplete",
        ])
        .output()
        .expect("run abigate");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("io error"), "stderr was: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr was: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}
