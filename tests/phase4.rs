use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture(name: &str) -> String {
    format!("{}/fixtures/phase4/{name}", env!("CARGO_MANIFEST_DIR"))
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

#[test]
fn avx2_in_entry_function_is_startup_violation() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("startup_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    assert!(finding_classes(&report).contains(&"STARTUP_ISA_UNSUPPORTED"));
    assert!(!finding_classes(&report).contains(&"UNGUARDED_ISA"));
    let finding = find_finding(&report, "STARTUP_ISA_UNSUPPORTED").unwrap();
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("startup-reachable"),
        "evidence: {evidence}"
    );
    assert!(
        evidence.contains("incompatible with target"),
        "evidence: {evidence}"
    );
    assert!(evidence.contains("avx2"), "evidence: {evidence}");
    assert_eq!(finding["location"]["symbol_or_function"], "_start");
    assert_eq!(finding["location"]["virtual_address"], 0x40_0005);
    assert_eq!(report["coverage"]["functions_recovered"], 1);
}

#[test]
fn avx2_in_normal_function_is_unguarded_not_startup() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("nonstartup_avx2.elf"),
        "--target",
        "cpu:x86-64-v2,cpu:x86-64-v3",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"UNGUARDED_ISA"));
    assert!(!finding_classes(&report).contains(&"STARTUP_ISA_UNSUPPORTED"));
    let finding = find_finding(&report, "UNGUARDED_ISA").unwrap();
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("may fault if executed"),
        "evidence: {evidence}"
    );
    assert_eq!(finding["location"]["symbol_or_function"], "helper");
    assert_eq!(report["coverage"]["functions_recovered"], 2);
    let targets = report["targets"].as_array().unwrap();
    let v3 = targets
        .iter()
        .find(|t| t["target"] == "cpu:x86-64-v3")
        .unwrap();
    assert_eq!(v3["verdict"], "PASS");
}

#[test]
fn init_array_constructor_is_startup_reachable() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("init_array_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "STARTUP_ISA_UNSUPPORTED").unwrap();
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(evidence.contains(".init_array"), "evidence: {evidence}");
    assert_eq!(finding["location"]["symbol_or_function"], "ctor");
}

#[test]
fn stripped_fde_only_recovers_synthetic_names() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("stripped_fde_only.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["coverage"]["functions_recovered"], 2);
    let finding = find_finding(&report, "UNGUARDED_ISA").unwrap();
    assert_eq!(finding["location"]["symbol_or_function"], "fcn_0x400010");
}

#[test]
fn no_eh_frame_and_no_symtab_reports_analysis_limit_when_unsupported_found() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("no_eh_frame.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    // Violation dominates: FAIL, but the unknown coverage is still reported.
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    assert!(finding_classes(&report).contains(&"UNGUARDED_ISA"));
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
    assert!(!finding_classes(&report).contains(&"STARTUP_ISA_UNSUPPORTED"));
}

#[test]
fn malformed_eh_frame_degrades_to_analysis_limit() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("malformed_eh_frame.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| {
            finding["class"] == "ANALYSIS_LIMIT"
                && finding["evidence"]
                    .as_str()
                    .is_some_and(|evidence| evidence.contains("malformed .eh_frame"))
        })
        .expect("malformed .eh_frame warning");
    assert!(finding["evidence"]
        .as_str()
        .unwrap()
        .contains("malformed .eh_frame"));

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("malformed_eh_frame.elf"),
        "--target",
        "cpu:x86-64-v1",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "INCOMPLETE");
}

#[test]
fn no_recovery_with_all_supported_features_stays_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("no_eh_frame_baseline.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn startup_evidence_survives_many_nonstartup_samples() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("many_sse_then_startup_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "STARTUP_ISA_UNSUPPORTED").unwrap();
    assert_eq!(finding["location"]["symbol_or_function"], "_start");
    let evidence = finding["evidence"].as_str().unwrap().to_lowercase();
    assert!(evidence.contains("vpbroadcastd"), "evidence: {evidence}");
    assert!(!evidence.contains("movaps"), "evidence: {evidence}");
}

#[test]
fn empty_eh_frame_with_zero_fdes_counts_as_unavailable() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("empty_eh_frame.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"UNGUARDED_ISA"));
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
    assert!(!finding_classes(&report).contains(&"STARTUP_ISA_UNSUPPORTED"));
}

#[test]
fn init_array_partial_bytes_are_noted() {
    let (_code, report, _stderr) = check_json(&[
        "check",
        &fixture("init_array_partial.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    let notes = report["coverage"]["notes"].as_array().unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap().contains("partial bytes")),
        "notes: {notes:?}"
    );
}

#[test]
fn phase4_output_is_deterministic() {
    let args = [
        "check",
        &fixture("nonstartup_avx2.elf"),
        "--target",
        "cpu:x86-64-v2,cpu:x86-64-v3",
        "--format",
        "json",
    ];
    let (code_a, stdout_a, stderr_a) = check(&args);
    let (code_b, stdout_b, stderr_b) = check(&args);
    assert_eq!(code_a, code_b);
    assert_eq!(stdout_a, stdout_b);
    assert_eq!(stderr_a, stderr_b);
}

#[test]
fn entry_point_outside_recovered_functions_is_startup_window() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("entry_outside_fde.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    assert!(finding_classes(&report).contains(&"STARTUP_ISA_UNSUPPORTED"));
    assert!(!finding_classes(&report).contains(&"UNGUARDED_ISA"));
    assert_eq!(report["coverage"]["functions_recovered"], 1);
    let finding = find_finding(&report, "STARTUP_ISA_UNSUPPORTED").unwrap();
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("startup-reachable"),
        "evidence: {evidence}"
    );
    assert!(evidence.contains("avx2"), "evidence: {evidence}");
    assert_eq!(finding["location"]["virtual_address"], 0x40_0010);
    assert_eq!(finding["location"]["section"], ".text");
}

#[test]
fn init_section_is_startup_classified() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("init_section_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    assert!(finding_classes(&report).contains(&"STARTUP_ISA_UNSUPPORTED"));
    assert!(!finding_classes(&report).contains(&"UNGUARDED_ISA"));
    let finding = find_finding(&report, "STARTUP_ISA_UNSUPPORTED").unwrap();
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(evidence.contains(".init section"), "evidence: {evidence}");
    assert_eq!(finding["location"]["section"], ".init");
}

#[test]
fn duplicate_fdes_are_deoverlapped_with_coverage_note() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("duplicate_fdes.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["coverage"]["functions_recovered"], 1);
    let notes = report["coverage"]["notes"].as_array().unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap().contains("overlapping/duplicate")),
        "notes: {notes:?}"
    );
}

#[test]
fn cpu_override_raises_os_target_above_observed_isa() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("nonstartup_avx2.elf"),
        "--target",
        "rhel8",
        "--cpu",
        "x86-64-v3",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert!(!finding_classes(&report).contains(&"UNGUARDED_ISA"));
    let targets = report["targets"].as_array().unwrap();
    let rhel8 = targets
        .iter()
        .find(|t| t["target"] == "rhel8-x86_64")
        .unwrap();
    assert_eq!(rhel8["verdict"], "PASS");
    assert_eq!(rhel8["cpu"], "x86-64-v3");

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("nonstartup_avx2.elf"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    let finding = find_finding(&report, "UNGUARDED_ISA").unwrap();
    assert!(finding["targets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t == "rhel8-x86_64"));
    let targets = report["targets"].as_array().unwrap();
    let rhel8 = targets
        .iter()
        .find(|t| t["target"] == "rhel8-x86_64")
        .unwrap();
    assert_eq!(rhel8["verdict"], "FAIL");
    assert_eq!(rhel8["cpu"], "x86-64-v1");
}

#[test]
fn duplicate_executable_section_names_use_the_owning_section() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("duplicate_text_sections.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["coverage"]["functions_recovered"], 2);
    assert_eq!(report["coverage"]["decoded_bytes"], 11);
    let finding = find_finding(&report, "UNGUARDED_ISA").unwrap();
    assert_eq!(finding["location"]["virtual_address"], 0x40_1000);
    assert_eq!(finding["location"]["symbol_or_function"], "fcn_0x401000");
}

#[test]
fn oversized_function_range_is_clamped_to_file_backed_section_data() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("oversized_fde_range.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["coverage"]["functions_recovered"], 1);
    assert_eq!(report["coverage"]["decoded_bytes"], 5);
}

#[test]
fn startup_window_near_address_limit_does_not_overflow() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("entry_near_address_limit.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["coverage"]["decoded_bytes"], 9);
    let notes = report["coverage"]["notes"].as_array().unwrap();
    assert!(
        notes.iter().any(|note| note
            .as_str()
            .unwrap()
            .contains("4 executable byte(s) outside recovered functions")),
        "notes: {notes:?}"
    );
}

#[test]
fn overflowing_executable_section_address_is_a_controlled_input_error() {
    let (code, stdout, stderr) = check(&[
        "check",
        &fixture("section_address_overflow.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty(), "stdout was: {stdout}");
    assert!(
        stderr.contains("address range overflow"),
        "stderr was: {stderr}"
    );
}
