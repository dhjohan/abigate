use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture(name: &str) -> String {
    format!("{}/fixtures/phase2/{name}", env!("CARGO_MANIFEST_DIR"))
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

fn find_finding<'a>(report: &'a serde_json::Value, class: &str) -> Option<&'a serde_json::Value> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == class)
}

#[test]
fn glibc_2_28_passes_rhel8_and_fails_al2() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("dynamic_glibc_2_28.elf"),
        "--target",
        "rhel8,al2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    assert_eq!(
        target_verdict(&report, "rhel8-x86_64")["verdict"],
        "INCOMPLETE"
    );
    assert_eq!(
        target_verdict(&report, "amazonlinux2-x86_64")["verdict"],
        "FAIL"
    );
    assert!(finding_classes(&report).contains(&"MISSING_SYMBOL_VERSION"));
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
}

#[test]
fn modeled_runtime_reaches_pass_for_a_real_glibc_artifact() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("dynamic_modeled.elf"),
        "--target",
        "rhel8,debian12,ubuntu24.04",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    for target in ["rhel8-x86_64", "debian12-x86_64", "ubuntu24.04-x86_64"] {
        assert_eq!(
            target_verdict(&report, target)["verdict"],
            "PASS",
            "{target}"
        );
    }
}

#[test]
fn libgcc_unwind_import_is_provided_by_the_target_model() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("dynamic_libgcc_unwind.elf"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn an_invented_symbol_token_stays_incomplete() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("dynamic_glibc_2_28.elf"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
}

#[test]
fn glibc_2_38_fails_rhel8_and_passes_ubuntu24() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("dynamic_glibc_2_38.elf"),
        "--target",
        "rhel8,ubuntu24.04",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(target_verdict(&report, "rhel8-x86_64")["verdict"], "FAIL");
    assert_eq!(
        target_verdict(&report, "ubuntu24.04-x86_64")["verdict"],
        "PASS"
    );
    let finding = &report["findings"][0];
    assert_eq!(finding["class"], "MISSING_SYMBOL_VERSION");
    assert_eq!(finding["requirement"]["namespace"], "GLIBC");
    assert_eq!(finding["requirement"]["version"], "2.38");
    assert_eq!(finding["requirement"]["raw_version"], "GLIBC_2.38");
}

#[test]
fn glibcxx_and_cxxabi_are_evaluated_independently() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("dynamic_glibcxx_3_4_32.elf"),
        "--target",
        "rhel8,ubuntu24.04",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"MISSING_SYMBOL_VERSION"));
    assert!(report.to_string().contains("GLIBCXX_3.4.32"));
    assert_eq!(target_verdict(&report, "rhel8-x86_64")["verdict"], "FAIL");
    assert_eq!(
        target_verdict(&report, "ubuntu24.04-x86_64")["verdict"],
        "INCOMPLETE"
    );

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("dynamic_cxxabi_1_3_14.elf"),
        "--target",
        "rhel8,ubuntu24.04",
    ]);
    assert_eq!(code, Some(1));
    assert!(report.to_string().contains("CXXABI_1.3.14"));
    assert_eq!(target_verdict(&report, "rhel8-x86_64")["verdict"], "FAIL");
    assert_eq!(
        target_verdict(&report, "ubuntu24.04-x86_64")["verdict"],
        "INCOMPLETE"
    );
}

#[test]
fn glibc_private_is_a_dedicated_violation() {
    let (code, report, _stderr) =
        check_json(&["check", &fixture("glibc_private.elf"), "--target", "rhel8"]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"GLIBC_PRIVATE_SYMBOL"));
    assert_eq!(
        report["findings"][0]["requirement"]["namespace"],
        "GLIBC_PRIVATE"
    );
}

#[test]
fn linkage_rules_separate_glibc_and_musl_loaders() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("glibc_loader.elf"),
        "--target",
        "rhel8,alpine",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(
        target_verdict(&report, "rhel8-x86_64")["verdict"],
        "INCOMPLETE"
    );
    assert_eq!(target_verdict(&report, "alpine-x86_64")["verdict"], "FAIL");
    assert!(finding_classes(&report).contains(&"LINKAGE_POLICY_VIOLATION"));

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("musl_loader.elf"),
        "--target",
        "rhel8,alpine",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(target_verdict(&report, "rhel8-x86_64")["verdict"], "FAIL");
    assert_eq!(target_verdict(&report, "alpine-x86_64")["verdict"], "PASS");
}

#[test]
fn glibcxx_imports_on_musl_targets_are_incomplete_not_a_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("dynamic_musl_glibcxx.elf"),
        "--target",
        "alpine",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(
        target_verdict(&report, "alpine-x86_64")["verdict"],
        "INCOMPLETE"
    );
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
    assert!(
        report.to_string().contains("not modeled for musl"),
        "findings: {}",
        report["findings"]
    );
}

#[test]
fn static_no_interp_passes_abi_and_cpu_targets() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("static_no_interp.elf"),
        "--target",
        "rhel8,cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn gnu_property_v3_fails_v2_and_passes_v3_and_rhel10() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("gnu_property_v3.elf"),
        "--target",
        "cpu:x86-64-v2,cpu:x86-64-v3,rhel10",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(target_verdict(&report, "cpu:x86-64-v2")["verdict"], "FAIL");
    assert_eq!(target_verdict(&report, "cpu:x86-64-v3")["verdict"], "PASS");
    assert_eq!(
        target_verdict(&report, "rhel10-x86_64")["verdict"],
        "INCOMPLETE"
    );
    assert!(finding_classes(&report).contains(&"DECLARED_ISA_UNSUPPORTED"));
}

#[test]
fn no_gnu_property_does_not_fail_declared_isa() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("gnu_property_none.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
}

#[test]
fn non_x86_elf_is_incomplete_not_pass() {
    let (code, report, _stderr) =
        check_json(&["check", &fixture("aarch64.elf"), "--target", "rhel8"]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"UNSUPPORTED_INPUT"));

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("aarch64.elf"),
        "--target",
        "rhel8",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "INCOMPLETE");
}

#[test]
fn unsupported_non_elf_is_incomplete_strict_and_allowed() {
    let (code, report, _stderr) =
        check_json(&["check", &fixture("not_elf.bin"), "--target", "rhel8"]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(report["artifacts"][0]["format"], "unsupported");

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("not_elf.bin"),
        "--target",
        "rhel8",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "INCOMPLETE");
}

#[test]
fn require_static_fails_dynamic_binary_on_all_targets() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("glibc_loader.elf"),
        "--target",
        "rhel8,cpu:x86-64-v2",
        "--require-static",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["policy"]["require_static"], true);
    assert_eq!(target_verdict(&report, "rhel8-x86_64")["verdict"], "FAIL");
    assert_eq!(target_verdict(&report, "cpu:x86-64-v2")["verdict"], "FAIL");
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "LINKAGE_POLICY_VIOLATION")
        .expect("LINKAGE_POLICY_VIOLATION finding");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("--require-static"),
        "evidence: {evidence}"
    );
    assert!(evidence.contains("PT_INTERP"), "evidence: {evidence}");
    assert!(evidence.contains("DT_NEEDED"), "evidence: {evidence}");
    assert_eq!(
        finding["targets"].as_array().unwrap().len(),
        2,
        "static policy applies to every requested target"
    );
}

#[test]
fn require_static_passes_fully_static_binary() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("static_no_interp.elf"),
        "--target",
        "rhel8",
        "--require-static",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn without_require_static_dynamic_binary_keeps_normal_verdicts() {
    let (code, report, _stderr) =
        check_json(&["check", &fixture("glibc_loader.elf"), "--target", "rhel8"]);
    assert_eq!(code, Some(2));
    assert_eq!(report["policy"]["require_static"], false);
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
}

#[test]
fn rpath_note_only_when_rpath_or_runpath_present() {
    let (_code, report, _stderr) = check_json(&[
        "check",
        &fixture("static_no_interp.elf"),
        "--target",
        "rhel8",
    ]);
    let notes = report["coverage"]["notes"].as_array().unwrap();
    assert!(
        notes
            .iter()
            .all(|n| !n.as_str().unwrap().contains("RPATH/RUNPATH recorded")),
        "unexpected RPATH note in {notes:?}"
    );
}

#[test]
fn provisional_targets_are_incomplete_for_static_objects() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("static_no_interp.elf"),
        "--target",
        "ubuntu26.04",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(
        target_verdict(&report, "ubuntu26.04-x86_64")["verdict"],
        "INCOMPLETE"
    );
    assert!(target_verdict(&report, "ubuntu26.04-x86_64")["root_causes"]
        .as_array()
        .is_some_and(|causes| causes.iter().any(|cause| cause
            .as_str()
            .is_some_and(|cause| cause.contains("provisional")))));
}

#[test]
fn executable_program_segment_is_scanned_without_section_headers() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("sectionless_avx2.elf"),
        "--target",
        "cpu:x86-64-v2,cpu:x86-64-v3",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    assert_eq!(target_verdict(&report, "cpu:x86-64-v2")["verdict"], "FAIL");
    assert_eq!(target_verdict(&report, "cpu:x86-64-v3")["verdict"], "PASS");
    assert!(finding_classes(&report).contains(&"UNGUARDED_ISA"));
    assert!(
        report.to_string().contains("<executable PT_LOAD>"),
        "executable program-header fallback must name its source"
    );
}

#[test]
fn gnu_property_notes_only_in_section_data_are_inspected() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("gnu_property_section_only.elf"),
        "--target",
        "cpu:x86-64-v2,cpu:x86-64-v3",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(target_verdict(&report, "cpu:x86-64-v2")["verdict"], "FAIL");
    assert!(finding_classes(&report).contains(&"DECLARED_ISA_UNSUPPORTED"));
    assert!(report.to_string().contains("bits 0x7"));
}

#[test]
fn unknown_gnu_isa_requirement_bits_are_incomplete_not_silent() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("gnu_property_unknown.elf"),
        "--target",
        "cpu:x86-64-v3",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("unknown requirement bits");
    assert!(finding["evidence"]
        .as_str()
        .is_some_and(|evidence| evidence.contains("unsupported requirement bits")));
}

#[test]
fn glibc_versioned_shared_object_fails_musl_targets() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("shared_glibc_versioned.elf"),
        "--target",
        "alpine",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"LINKAGE_POLICY_VIOLATION"));
    assert!(report.to_string().contains("memcpy@GLIBC_2.28"));
}

#[test]
fn malformed_elf_is_input_error_even_when_incomplete_allowed() {
    let (code, _stdout, stderr) = check(&["check", &fixture("truncated.elf"), "--target", "rhel8"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("malformed ELF"), "stderr was: {stderr}");

    let (code, _stdout, stderr) = check(&[
        "check",
        &fixture("truncated.elf"),
        "--target",
        "rhel8",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("malformed ELF"), "stderr was: {stderr}");
}
