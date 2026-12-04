use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture(name: &str) -> String {
    format!("{}/fixtures/phase6/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn check(args: &[&str]) -> (Option<i32>, String, String) {
    let output = abigate().args(args).output().expect("run abigate");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn check_json(args: &[&str]) -> (Option<i32>, serde_json::Value, String) {
    let mut args = args.to_vec();
    args.push("--format");
    args.push("json");
    let (code, stdout, stderr) = check(&args);
    let report = serde_json::from_str(&stdout).expect("stdout is JSON");
    (code, report, stderr)
}

fn finding_classes(report: &serde_json::Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["class"].as_str().unwrap())
        .collect()
}

fn find_finding<'a>(report: &'a serde_json::Value, class: &str) -> Option<&'a serde_json::Value> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == class)
}

fn object_paths(report: &serde_json::Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["object_path"].as_str().unwrap())
        .collect()
}

fn has_member(report: &serde_json::Value, needle: &str) -> bool {
    report["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|artifact| {
            artifact["logical_path"]
                .as_str()
                .is_some_and(|path| path.contains(needle))
        })
}

#[test]
fn tar_avx2_violation_names_the_nested_object() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_violation.tar"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"UNGUARDED_ISA"));
    assert!(object_paths(&report).contains(&"app/bin/app.elf"));
    assert!(object_paths(&report).contains(&"app/lib/libhelper.so.1"));
}

#[test]
fn tar_artifacts_and_coverage_record_package_shape() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_minimal.tar"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let artifacts = report["artifacts"].as_array().unwrap();
    assert!(artifacts
        .iter()
        .any(|a| a["format"] == "tar" && a["logical_path"] == fixture("bundle_minimal.tar")));
    assert!(artifacts
        .iter()
        .any(|a| a["source"] == fixture("bundle_minimal.tar")
            && a["logical_path"] == "app/bin/app.elf"));
    assert_eq!(report["coverage"]["archive_entries"], 2);
    assert_eq!(report["coverage"]["archive_elf_objects"], 2);
}

#[test]
fn gzip_and_zstd_tars_analyze_like_tar() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_minimal.tar.gz"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(report["artifacts"][0]["format"], "tar.gz");

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_minimal.tar.zst"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(report["artifacts"][0]["format"], "tar.zst");
}

#[test]
fn bundled_dependency_resolves_via_origin() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_origin.tar"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "BUNDLED_DEPENDENCY").expect("resolved dependency finding");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(evidence.contains("libhelper.so.1"), "evidence: {evidence}");
    assert!(
        evidence.contains("app/lib/libhelper.so.1"),
        "evidence: {evidence}"
    );
    assert!(evidence.contains("$ORIGIN"), "evidence: {evidence}");
}

#[test]
fn unresolved_dependency_is_incomplete_not_silent_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_missing_dep.tar"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"UNRESOLVED_DEPENDENCY"));

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_missing_dep.tar"),
        "--target",
        "rhel8",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "INCOMPLETE");
}

#[test]
fn unsupported_runpath_token_is_incomplete_not_silent_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_runpath_token.tar"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding =
        find_finding(&report, "UNSUPPORTED_RUNPATH_TOKEN").expect("runpath token finding");
    assert!(finding["evidence"].as_str().unwrap().contains("$CAPS"));
}

#[test]
fn lib_and_platform_tokens_resolve_on_the_supported_architecture() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_lib64.tar"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "BUNDLED_DEPENDENCY").expect("resolved dependency finding");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("app/bin/lib64/libhelper.so.1"),
        "evidence: {evidence}"
    );

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_platform.tar"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "BUNDLED_DEPENDENCY").expect("resolved dependency finding");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("app/bin/x86_64/libhelper.so.1"),
        "evidence: {evidence}"
    );
}

#[test]
fn runpath_replaces_rpath_like_the_dynamic_loader() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_rpath_and_runpath.tar"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"UNRESOLVED_DEPENDENCY"));
    assert!(!finding_classes(&report).contains(&"BUNDLED_DEPENDENCY"));
}

#[test]
fn pax_long_member_paths_are_preserved() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_pax.tar"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let artifacts = report["artifacts"].as_array().unwrap();
    let long_name = artifacts
        .iter()
        .map(|a| a["logical_path"].as_str().unwrap_or_default())
        .find(|path| path.contains("deep-module.elf"))
        .expect("pax-extended member path is present");
    assert!(
        long_name.contains("app/bin/nnnn"),
        "long name was {long_name}"
    );
    assert!(long_name.len() > 110, "long name was {long_name}");
}

#[test]
fn zip64_markers_are_reported_not_silently_empty() {
    let (code, report, _stderr) =
        check_json(&["check", &fixture("bundle_zip64.zip"), "--target", "rhel8"]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let notes = report["coverage"]["notes"].as_array().unwrap();
    assert!(
        notes.iter().any(|note| note
            .as_str()
            .unwrap_or_default()
            .contains("zip64 entries are not analyzed")),
        "notes were {notes:?}"
    );
}

#[test]
fn nested_library_symbol_version_violation_names_the_object() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_symbol_version.tar"),
        "--target",
        "rhel8,ubuntu24.04",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "MISSING_SYMBOL_VERSION").expect("symbol version finding");
    assert_eq!(finding["object_path"], "app/bin/app.elf");
    assert_eq!(finding["targets"][0], "rhel8-x86_64");
}

#[test]
fn zip_objects_are_detected_by_magic() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_origin.zip"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(report["artifacts"][0]["format"], "zip");
    assert_eq!(report["coverage"]["archive_elf_objects"], 2);
    assert!(find_finding(&report, "BUNDLED_DEPENDENCY").is_some());
}

#[test]
fn archive_without_elf_objects_is_incomplete() {
    let (code, report, _stderr) =
        check_json(&["check", &fixture("bundle_noelf.tar"), "--target", "rhel8"]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"UNSUPPORTED_INPUT"));

    let (code, _report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_noelf.zip"),
        "--target",
        "rhel8",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(0));
}

#[test]
fn truncated_tar_is_a_controlled_error_even_with_allow_incomplete() {
    let (code, _stdout, stderr) =
        check(&["check", &fixture("bundle_broken.tar"), "--target", "rhel8"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("malformed archive"), "stderr was: {stderr}");

    let (code, _stdout, stderr) = check(&[
        "check",
        &fixture("bundle_broken.tar"),
        "--target",
        "rhel8",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("malformed archive"), "stderr was: {stderr}");
}

#[test]
fn archive_with_omitted_content_is_resource_limited_not_a_silent_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_incomplete.tar"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"RESOURCE_LIMIT"));
    assert!(has_member(&report, "app/bin/app.elf"));
}

#[test]
fn non_elf_member_does_not_resolve_a_bundled_dependency() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_non_elf_dependency.tar"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"UNRESOLVED_DEPENDENCY"));
    assert!(!finding_classes(&report).contains(&"BUNDLED_DEPENDENCY"));
}

#[test]
fn require_static_applies_to_nested_objects() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_minimal.tar"),
        "--target",
        "rhel8",
        "--require-static",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"LINKAGE_POLICY_VIOLATION"));
    assert!(object_paths(&report).contains(&"app/bin/app.elf"));
    assert!(object_paths(&report).contains(&"app/lib/libhelper.so.1"));

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("bundle_static.tar"),
        "--target",
        "rhel8",
        "--require-static",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
}

#[test]
fn phase6_output_is_deterministic() {
    let args = [
        "check",
        &fixture("bundle_violation.tar"),
        "--target",
        "cpu:x86-64-v2,rhel8",
        "--format",
        "json",
    ];
    let (code_a, stdout_a, stderr_a) = check(&args);
    let (code_b, stdout_b, stderr_b) = check(&args);
    assert_eq!(code_a, code_b);
    assert_eq!(stdout_a, stdout_b);
    assert_eq!(stderr_a, stderr_b);
}
