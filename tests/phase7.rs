use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture(name: &str) -> String {
    format!("{}/fixtures/phase7/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn wheel(name: &str) -> String {
    fixture(&format!("{name}.whl"))
}

fn node(name: &str) -> String {
    fixture(&format!("{name}.tar.gz"))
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

#[test]
fn wheel_is_recognized_and_nested_objects_are_named() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(report["artifacts"][0]["format"], "wheel");
    let paths: Vec<&str> = report["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["logical_path"].as_str().unwrap())
        .collect();
    assert!(
        paths.contains(&"wheelpkg/_native.so"),
        "paths were {paths:?}"
    );
    assert!(
        paths.contains(&"wheelpkg.libs/libhelper.so.1"),
        "paths were {paths:?}"
    );
    assert!(find_finding(&report, "BUNDLED_DEPENDENCY").is_some());
}

#[test]
fn manylinux_tag_ceiling_violation_is_a_package_tag_mismatch() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg_lie-1.2.3-cp311-cp311-manylinux_2_17_x86_64"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    let finding = find_finding(&report, "PACKAGE_TAG_MISMATCH").expect("tag mismatch finding");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("glibc 2.17 ceiling"),
        "evidence: {evidence}"
    );
    assert!(evidence.contains("GLIBC_2.38"), "evidence: {evidence}");
}

#[test]
fn wheel_architecture_tag_rejects_foreign_objects() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg_arch-1.2.3-cp311-cp311-manylinux_2_17_x86_64"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"PACKAGE_TAG_MISMATCH"));
    let finding = find_finding(&report, "PACKAGE_TAG_MISMATCH").expect("arch mismatch finding");
    assert!(finding["evidence"]
        .as_str()
        .unwrap()
        .contains("targets x86_64 but contains objects for other architectures"));
}

#[test]
fn musllinux_tag_rejects_glibc_loader_objects() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg-1.2.3-cp311-cp311-musllinux_1_2_x86_64"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "PACKAGE_TAG_MISMATCH").expect("loader mismatch finding");
    assert!(finding["evidence"]
        .as_str()
        .unwrap()
        .contains("targets musl but a contained ELF uses the glibc loader"));
}

#[test]
fn variant_declared_level_must_be_provided_by_the_target() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "PACKAGE_TAG_MISMATCH").expect("variant level finding");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("x86_64 :: level :: x86-64-v3"),
        "evidence: {evidence}"
    );
    assert!(
        evidence.contains("does not provide"),
        "evidence: {evidence}"
    );

    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
}

#[test]
fn variant_level_below_observed_isa_is_a_mismatch() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v2"),
        "--target",
        "cpu:x86-64-v3",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "PACKAGE_TAG_MISMATCH").expect("variant lie finding");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("declares x86_64 :: level :: x86-64-v2"),
        "evidence: {evidence}"
    );
    assert!(
        evidence.contains("observe x86-64-v3"),
        "evidence: {evidence}"
    );
}

#[test]
fn variant_label_without_metadata_is_a_violation() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v4"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "PACKAGE_TAG_MISMATCH").expect("missing metadata finding");
    assert!(finding["evidence"]
        .as_str()
        .unwrap()
        .contains("declares variant label x86_64_v4"));
}

#[test]
fn unsupported_variant_schema_major_is_incomplete_not_a_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg-1.2.3-1-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("schema warning");
    assert!(finding["evidence"]
        .as_str()
        .unwrap()
        .contains("not a supported PEP 825 major version"));
}

#[test]
fn node_package_is_recognized_and_declarations_are_consistent() {
    let (code, report, _stderr) = check_json(&["check", &node("node_native"), "--target", "rhel8"]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(report["artifacts"][0]["format"], "node-package");
    assert!(object_paths(&report).contains(&"prebuilds/linux-x64/addon.node"));
    assert!(find_finding(&report, "BUNDLED_DEPENDENCY").is_some());
}

#[test]
fn node_declaration_mismatch_is_reported_per_object() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &node("node_declaration_mismatch"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"PACKAGE_TAG_MISMATCH"));
    let cpu_finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| {
            f["class"] == "PACKAGE_TAG_MISMATCH" && f["evidence"].as_str().unwrap().contains("cpu")
        })
        .expect("cpu declaration mismatch");
    assert!(cpu_finding["evidence"]
        .as_str()
        .unwrap()
        .contains("prebuilds/linux-x64/addon.node"));
    assert!(report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["evidence"].as_str().unwrap().contains("libc")));
}

#[test]
fn node_musl_addon_passes_a_musl_target() {
    let (code, report, _stderr) =
        check_json(&["check", &node("node_musl_ok"), "--target", "alpine"]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");

    let (code, report, _stderr) =
        check_json(&["check", &node("node_musl_ok"), "--target", "rhel8"]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"LINKAGE_POLICY_VIOLATION"));
}

#[test]
fn variant_metadata_label_must_match_the_filename() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg_labelmismatch-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "PACKAGE_TAG_MISMATCH").expect("label mismatch finding");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("declares label(s) x86_64_v2"),
        "evidence: {evidence}"
    );
    assert!(
        evidence.contains("declares variant label x86_64_v3"),
        "evidence: {evidence}"
    );
}

#[test]
fn variant_metadata_without_schema_is_incomplete_not_a_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg_noschema-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("schema warning");
    assert!(finding["evidence"]
        .as_str()
        .unwrap()
        .contains("schema <missing> is not a supported PEP 825 major version"));
}

#[test]
fn multi_value_level_is_compatible_when_any_listed_value_fits() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg_multilevel-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_multi"),
        "--target",
        "x86-64-v2",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);

    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg_multilevel-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_multi"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "PACKAGE_TAG_MISMATCH").expect("level finding");
    let targets: Vec<&str> = finding["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert_eq!(targets, ["cpu:x86-64-v1"], "targets were {targets:?}");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("x86-64-v2/x86-64-v3"),
        "evidence: {evidence}"
    );
}

#[test]
fn uninterpretable_variant_level_is_reported_not_skipped() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg_unknownlevel-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("level warning");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("x86_64 :: level :: v5"),
        "evidence: {evidence}"
    );
    assert!(!finding_classes(&report).contains(&"PACKAGE_TAG_MISMATCH"));
}

#[test]
fn npm_prefixed_package_declarations_are_evaluated() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("node_npm_layout.tar.gz"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["artifacts"][0]["format"], "node-package");
    assert!(finding_classes(&report).contains(&"PACKAGE_TAG_MISMATCH"));
    assert!(report
        .to_string()
        .contains("package/prebuilds/linux-x64/addon.node"));
}

#[test]
fn oversized_node_metadata_is_resource_limited_not_a_silent_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("node_oversized_metadata.tar.gz"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(report.to_string().contains("package.json"));
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
}

#[test]
fn pep825_multi_label_metadata_is_a_controlled_error() {
    let (code, stdout, stderr) = check(&[
        "check",
        &wheel("wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v2_invalid"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty(), "stdout was: {stdout}");
    assert!(stderr.contains("exactly one variant label"));
}

#[test]
fn unsupported_pep825_properties_are_incomplete_not_skipped() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &wheel("wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3_unsupported"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(report
        .to_string()
        .contains("nvidia :: cuda_version_lower_bound"));
}

#[test]
fn phase7_output_is_deterministic() {
    let args = [
        "check",
        &wheel("wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v2"),
        "--target",
        "rhel8,x86-64-v2",
        "--format",
        "json",
    ];
    let (code_a, stdout_a, stderr_a) = check(&args);
    let (code_b, stdout_b, stderr_b) = check(&args);
    assert_eq!(code_a, code_b);
    assert_eq!(stdout_a, stdout_b);
    assert_eq!(stderr_a, stderr_b);
}
