use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture(name: &str) -> String {
    format!("{}/fixtures/phase3/{name}", env!("CARGO_MANIFEST_DIR"))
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

fn target_verdict<'a>(report: &'a serde_json::Value, target: &str) -> &'a serde_json::Value {
    report["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["target"] == target)
        .unwrap_or_else(|| panic!("missing target {target}"))
}

fn finding_classes(report: &serde_json::Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["class"].as_str().unwrap())
        .collect()
}

#[test]
fn baseline_text_passes_v1() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("baseline_v1.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    assert_eq!(report["coverage"]["unknown_instructions"], 0);
}

#[test]
fn avx2_text_fails_v2_with_evidence_and_passes_v3() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("avx2_text.elf"),
        "--target",
        "cpu:x86-64-v2,cpu:x86-64-v3",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(target_verdict(&report, "cpu:x86-64-v2")["verdict"], "FAIL");
    assert_eq!(target_verdict(&report, "cpu:x86-64-v3")["verdict"], "PASS");

    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "UNGUARDED_ISA")
        .expect("UNGUARDED_ISA finding");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("may fault if executed"),
        "evidence: {evidence}"
    );
    assert!(!evidence.contains("certain SIGILL"), "evidence: {evidence}");
    assert!(evidence.contains("avx2"), "evidence: {evidence}");
    assert!(evidence.contains(".text"), "evidence: {evidence}");
    assert_eq!(finding["location"]["section"], ".text");
    assert_eq!(finding["location"]["virtual_address"], 0x40_0005);
    assert_eq!(finding["location"]["file_offset"], 64 + 5);
    assert_eq!(finding["requirement"]["kind"], "cpu");
    assert_eq!(finding["requirement"]["observed_level"], "x86-64-v3");
    assert_eq!(
        finding["requirement"]["effective_unguarded_level"],
        "x86-64-v3"
    );
    assert!(finding["requirement"]["features"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "avx2"));
}

#[test]
fn avx512_text_fails_v3_and_passes_v4() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("avx512_text.elf"),
        "--target",
        "cpu:x86-64-v3,cpu:x86-64-v4",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(target_verdict(&report, "cpu:x86-64-v3")["verdict"], "FAIL");
    assert_eq!(target_verdict(&report, "cpu:x86-64-v4")["verdict"], "PASS");
    assert!(finding_classes(&report).contains(&"UNGUARDED_ISA"));
    let finding = &report["findings"][0];
    assert_eq!(finding["requirement"]["observed_level"], "x86-64-v4");
    assert!(finding["requirement"]["features"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "avx512f"));
}

#[test]
fn non_executable_sections_are_not_scanned() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("rodata_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn undecodable_bytes_are_incomplete_not_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("mixed_junk.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
    assert!(report["coverage"]["unknown_instructions"].as_u64().unwrap() >= 1);

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("mixed_junk.elf"),
        "--target",
        "cpu:x86-64-v1",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "INCOMPLETE");
}

#[test]
fn observed_scan_applies_to_os_targets_too() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("avx2_text.elf"),
        "--target",
        "rhel8,rhel10",
    ]);
    // rhel8 ships the x86-64-v1 baseline and fails on the observed AVX2, so the
    // overall verdict is FAIL (exit 1) while the provisional rhel10 target is
    // still reported INCOMPLETE with its root cause, never a silent pass.
    assert_eq!(code, Some(1));
    assert_eq!(target_verdict(&report, "rhel8-x86_64")["verdict"], "FAIL");
    assert_eq!(
        target_verdict(&report, "rhel10-x86_64")["verdict"],
        "INCOMPLETE"
    );
    assert!(target_verdict(&report, "rhel10-x86_64")["root_causes"]
        .as_array()
        .is_some_and(|causes| causes.iter().any(|cause| cause
            .as_str()
            .is_some_and(|cause| cause.contains("provisional")))));
    assert!(finding_classes(&report).contains(&"UNGUARDED_ISA"));
}

#[test]
fn rdtscp_is_incomplete_not_silent_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("rdtscp_text.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "ANALYSIS_LIMIT")
        .expect("ANALYSIS_LIMIT finding");
    assert!(
        finding["evidence"].as_str().unwrap().contains("rdtscp"),
        "evidence: {}",
        finding["evidence"]
    );

    let (code, _report, _stderr) = check(&[
        "check",
        &fixture("rdtscp_text.elf"),
        "--target",
        "cpu:x86-64-v1",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(0));
}

#[test]
fn evidence_points_at_the_unsupported_instruction_not_the_first_mapped_one() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("sse_then_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "UNGUARDED_ISA")
        .expect("UNGUARDED_ISA finding");
    let evidence = finding["evidence"].as_str().unwrap().to_lowercase();
    assert!(
        evidence.contains("vpbroadcastd"),
        "evidence must name the AVX2 instruction: {evidence}"
    );
    assert!(
        !evidence.contains("movaps"),
        "baseline SSE instruction must not be the example: {evidence}"
    );
    // AVX2 starts at 0x400000 + 5 (baseline) + 3 (movaps).
    assert_eq!(finding["location"]["virtual_address"], 0x40_0008);
    // .text starts at file offset 64 (right after the ELF header).
    assert_eq!(finding["location"]["file_offset"], 64 + 8);
}

#[test]
fn endbr_is_not_a_cpu_requirement() {
    for target in ["cpu:x86-64-v1", "rhel8"] {
        let (code, report, _stderr) =
            check_json(&["check", &fixture("cet_ibt_text.elf"), "--target", target]);
        assert_eq!(code, Some(0), "target {target}");
        assert_eq!(report["verdict"], "PASS", "target {target}");
        assert_eq!(report["findings"].as_array().unwrap().len(), 0);
        assert_eq!(report["coverage"]["unknown_instructions"], 0);
    }
}

#[test]
fn endbr_does_not_mask_a_real_isa_requirement() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("endbr64_with_avx2.elf"),
        "--target",
        "cpu:x86-64-v2,cpu:x86-64-v3",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(target_verdict(&report, "cpu:x86-64-v2")["verdict"], "FAIL");
    assert_eq!(target_verdict(&report, "cpu:x86-64-v3")["verdict"], "PASS");
    let has_curated_limit = report["findings"].as_array().unwrap().iter().any(|f| {
        f["class"] == "ANALYSIS_LIMIT"
            && f["evidence"]
                .as_str()
                .unwrap_or_default()
                .contains("curated x86-64 mapping")
    });
    assert!(
        !has_curated_limit,
        "the ignored CET IBT marker must stay out of the report"
    );

    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "UNGUARDED_ISA")
        .expect("UNGUARDED_ISA finding");
    let evidence = finding["evidence"].as_str().unwrap().to_lowercase();
    assert!(
        evidence.contains("vpbroadcastd"),
        "evidence must name the AVX2 instruction: {evidence}"
    );
    // AVX2 starts at 0x400000 + 5 (baseline) + 4 (endbr64).
    assert_eq!(finding["location"]["virtual_address"], 0x40_0009);
    assert_eq!(finding["location"]["file_offset"], 64 + 9);
}

#[test]
fn phase3_output_is_deterministic() {
    let args = [
        "check",
        &fixture("avx2_text.elf"),
        "--target",
        "cpu:x86-64-v2,cpu:x86-64-v3,rhel8",
        "--format",
        "json",
    ];
    let (code_a, stdout_a, stderr_a) = check(&args);
    let (code_b, stdout_b, stderr_b) = check(&args);
    assert_eq!(code_a, code_b);
    assert_eq!(stdout_a, stdout_b);
    assert_eq!(stderr_a, stderr_b);
}
