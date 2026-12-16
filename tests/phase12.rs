use std::path::Path;
use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture(name: &str) -> String {
    format!("{}/fixtures/phase12/{name}", env!("CARGO_MANIFEST_DIR"))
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
        .expect("findings array")
        .iter()
        .map(|f| f["class"].as_str().expect("class"))
        .collect()
}

fn find_finding<'a>(report: &'a serde_json::Value, class: &str) -> Option<&'a serde_json::Value> {
    report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .find(|f| f["class"] == class)
}

/// Every object whose guard proof must be accepted.
const PROVEN: &[&str] = &[
    "guard_cpuid_avx2.elf",
    "guard_bt_avx2.elf",
    "guard_avx512.elf",
    "guard_bmi2.elf",
    "guard_shift_bmi2.elf",
    "guard_multi_use_avx2.elf",
    "guard_extended_lzcnt.elf",
    "guard_with_baseline_neighbour.elf",
    "guard_compiler_shapes.elf",
    "guard_mov_provenance.elf",
    "guard_xgetbv_mov.elf",
];

/// Every object whose dispatch must stay unproven. Two fixtures are absent by
/// design and covered by their own assertions: `guard_global_memory` dispatches
/// on a global word rather than a CPUID idiom, so it emits no dispatch finding
/// at all, and `guard_unguarded_use` does prove its guarded function while its
/// unguarded sibling keeps the violation.
const UNPROVEN: &[&str] = &[
    "guard_missing_os_state.elf",
    "guard_wrong_leaf.elf",
    "guard_uncurated_bit.elf",
    "guard_feature_mismatch.elf",
    "guard_indirect_jump.elf",
    "guard_alternate_entry.elf",
    "guard_unrecovered.elf",
    "guard_startup.elf",
    "guard_wrong_polarity.elf",
    "guard_bt_wrong_branch.elf",
    "guard_clobbered_register.elf",
    "guard_mid_block_entry.elf",
    "guard_mov_provenance_wrong.elf",
    "guard_high_byte_clobber.elf",
    "guard_inverted_multibit_cmp.elf",
    "guard_xgetbv_high_half.elf",
];

#[test]
fn each_proven_guard_passes_a_lacking_target_with_only_informational_evidence() {
    for name in PROVEN {
        let (code, report, stderr) =
            check_json(&["check", &fixture(name), "--target", "cpu:x86-64-v2"]);
        assert_eq!(code, Some(0), "{name}: {stderr}");
        assert_eq!(report["verdict"], "PASS", "{name}");
        let classes = finding_classes(&report);
        assert!(
            classes.contains(&"SAFE_DISPATCHED"),
            "{name}: expected SAFE_DISPATCHED, got {classes:?}"
        );
        assert!(
            !classes.contains(&"UNKNOWN_DISPATCHED"),
            "{name}: proven site must not also stay unknown"
        );
        assert!(
            !classes.contains(&"UNKNOWN_DISPATCH"),
            "{name}: proven site must not stay unknown"
        );
        assert!(
            !classes.contains(&"UNGUARDED_ISA"),
            "{name}: every guarded use must be covered, got {classes:?}"
        );
        let finding = find_finding(&report, "SAFE_DISPATCHED").expect("safe finding");
        assert_eq!(finding["severity"], "info", "{name}");
        assert!(
            finding["evidence"]
                .as_str()
                .expect("evidence")
                .contains("guarded by"),
            "{name}: evidence must name the predicate"
        );
        assert!(
            finding["location"]["symbol_or_function"]
                .as_str()
                .is_some_and(|name| name.starts_with("dispatch")),
            "{name}: the finding must name the proving function"
        );
    }
}

#[test]
fn safe_dispatched_is_informational_and_never_gates_the_exit_code() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_cpuid_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
        "--allow-incomplete",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert!(
        finding_classes(&report).contains(&"SAFE_DISPATCHED"),
        "the flag must not change the finding set"
    );
}

#[test]
fn a_target_that_already_has_the_feature_needs_no_dispatch_evidence() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_cpuid_avx2.elf"),
        "--target",
        "cpu:x86-64-v3",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(
        finding_classes(&report),
        Vec::<&str>::new(),
        "a target that provides every observed feature reports no dispatch finding"
    );
}

#[test]
fn an_os_target_is_proven_the_same_way_a_cpu_target_is() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_cpuid_avx2.elf"),
        "--target",
        "rhel8",
    ]);
    assert_eq!(code, Some(0));
    assert!(finding_classes(&report).contains(&"SAFE_DISPATCHED"));
}

#[test]
fn every_unproven_site_stays_unknown_and_never_reports_safe_dispatched() {
    for name in UNPROVEN {
        let (code, report, stderr) =
            check_json(&["check", &fixture(name), "--target", "cpu:x86-64-v2"]);
        assert_eq!(code, Some(1), "{name}: {stderr}");
        assert_eq!(report["verdict"], "FAIL", "{name}");
        let classes = finding_classes(&report);
        assert!(
            classes.contains(&"UNKNOWN_DISPATCH"),
            "{name}: expected UNKNOWN_DISPATCH, got {classes:?}"
        );
        assert!(
            !classes.contains(&"SAFE_DISPATCHED"),
            "{name}: no unproven site may claim a proof"
        );
        // A startup-reachable guard is reported with the stronger startup class
        // instead of the unguarded one; every other case keeps UNGUARDED_ISA.
        assert!(
            classes.contains(&"UNGUARDED_ISA") || classes.contains(&"STARTUP_ISA_UNSUPPORTED"),
            "{name}: the feature use must stay reported, got {classes:?}"
        );
    }
}

#[test]
fn a_capability_check_without_os_state_proves_nothing() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_missing_os_state.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"UNKNOWN_DISPATCH"));
    let finding = find_finding(&report, "UNKNOWN_DISPATCH").expect("unknown finding");
    assert!(finding["evidence"]
        .as_str()
        .expect("evidence")
        .contains("guarded execution cannot be proven"));
}

#[test]
fn global_memory_dispatch_is_not_recognized_as_a_guard() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_global_memory.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let classes = finding_classes(&report);
    assert!(
        !classes.contains(&"SAFE_DISPATCHED"),
        "dispatch on a global word is not a recognized predicate"
    );
    assert!(classes.contains(&"UNGUARDED_ISA"));
}

#[test]
fn an_indirect_jump_inside_the_region_refuses_the_proof() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_indirect_jump.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let classes = finding_classes(&report);
    assert!(classes.contains(&"UNKNOWN_DISPATCH"));
    assert!(!classes.contains(&"SAFE_DISPATCHED"));
}

#[test]
fn a_guarded_site_does_not_rescue_an_unguarded_use_of_the_same_feature() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_unguarded_use.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    let classes = finding_classes(&report);
    assert!(
        classes.contains(&"SAFE_DISPATCHED"),
        "the guarded function is still proven"
    );
    assert!(classes.contains(&"UNGUARDED_ISA"));
    let finding = find_finding(&report, "UNGUARDED_ISA").expect("unguarded finding");
    let requirement = &finding["requirement"]["features"];
    let features: Vec<&str> = requirement
        .as_array()
        .expect("features array")
        .iter()
        .map(|feature| feature.as_str().expect("feature"))
        .collect();
    assert!(
        features.contains(&"avx2"),
        "an unguarded AVX2 use must stay in the requirement, got {features:?}"
    );
}

#[test]
fn a_guarded_block_reachable_by_a_call_from_elsewhere_is_not_proven() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_alternate_entry.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(!finding_classes(&report).contains(&"SAFE_DISPATCHED"));
}

#[test]
fn an_unrecovered_function_range_leaves_the_site_unknown() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_unrecovered.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let classes = finding_classes(&report);
    assert!(classes.contains(&"UNKNOWN_DISPATCH"));
    assert!(classes.contains(&"ANALYSIS_LIMIT"));
    assert!(!classes.contains(&"SAFE_DISPATCHED"));
}

#[test]
fn a_startup_reachable_guard_is_not_proven_and_is_reported_as_startup() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_startup.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let classes = finding_classes(&report);
    assert!(classes.contains(&"STARTUP_ISA_UNSUPPORTED"));
    assert!(classes.contains(&"UNKNOWN_DISPATCH"));
    assert!(!classes.contains(&"SAFE_DISPATCHED"));
    assert!(!classes.contains(&"UNGUARDED_ISA"));
}

#[test]
fn an_avx512_guard_needs_the_zmm_os_state_bits() {
    // v4 provides AVX-512F, so the dispatch idiom is irrelevant to it.
    let (code_v4, report_v4, _stderr_v4) = check_json(&[
        "check",
        &fixture("guard_avx512.elf"),
        "--target",
        "cpu:x86-64-v4",
    ]);
    assert_eq!(code_v4, Some(0));
    assert_eq!(finding_classes(&report_v4), Vec::<&str>::new());

    // v3 lacks AVX-512F but has the AVX state bits, so the guarded use is proven.
    let (code_v3, report_v3, _stderr_v3) = check_json(&[
        "check",
        &fixture("guard_avx512.elf"),
        "--target",
        "cpu:x86-64-v3",
    ]);
    assert_eq!(code_v3, Some(0));
    assert_eq!(report_v3["verdict"], "PASS");
    let finding = find_finding(&report_v3, "SAFE_DISPATCHED").expect("safe finding");
    assert!(finding["evidence"]
        .as_str()
        .expect("evidence")
        .contains("avx512f"));

    let (code_v2, report_v2, _stderr_v2) = check_json(&[
        "check",
        &fixture("guard_avx512.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code_v2, Some(0));
    assert!(finding_classes(&report_v2).contains(&"SAFE_DISPATCHED"));
}

#[test]
fn a_feature_mismatch_between_predicate_and_body_proves_nothing() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_feature_mismatch.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(!finding_classes(&report).contains(&"SAFE_DISPATCHED"));
}

#[test]
fn an_extended_leaf_predicate_proves_a_feature_that_needs_no_os_state() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_extended_lzcnt.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(0));
    let finding = find_finding(&report, "SAFE_DISPATCHED").expect("safe finding");
    assert!(finding["evidence"]
        .as_str()
        .expect("evidence")
        .contains("lzcnt"));
}

fn read_report_bytes(path: &str) -> Vec<u8> {
    abigate::input::read_bounded(Path::new(path), abigate::input::MAX_RAW_INPUT_BYTES)
        .unwrap_or_else(|error| panic!("read {path}: {error}"))
}

#[test]
fn sarif_and_html_render_the_same_evidence_as_json() {
    let dir = std::env::temp_dir().join(format!("abigate-phase12-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create report dir");
    let sarif = dir.join("report.sarif");
    let html = dir.join("report.html");

    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("guard_cpuid_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(0));

    let (sarif_code, _sarif_stdout, sarif_stderr) = check(&[
        "check",
        &fixture("guard_cpuid_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
        "--sarif",
        sarif.to_str().expect("sarif path"),
    ]);
    assert_eq!(sarif_code, Some(0), "{sarif_stderr}");
    let sarif_bytes = read_report_bytes(sarif.to_str().expect("sarif path"));
    let sarif_text = String::from_utf8_lossy(&sarif_bytes).into_owned();
    let sarif_json: serde_json::Value = serde_json::from_str(&sarif_text).expect("sarif is JSON");
    let rules: Vec<&str> = sarif_json["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|rule| rule["id"].as_str().expect("rule id"))
        .collect();
    assert!(rules.contains(&"abigate.safe-dispatched"));

    let (html_code, _html_stdout, html_stderr) = check(&[
        "check",
        &fixture("guard_cpuid_avx2.elf"),
        "--target",
        "cpu:x86-64-v2",
        "--html",
        html.to_str().expect("html path"),
    ]);
    assert_eq!(html_code, Some(0), "{html_stderr}");
    let html_bytes = read_report_bytes(html.to_str().expect("html path"));
    let html_text = String::from_utf8_lossy(&html_bytes).into_owned();
    assert!(html_text.contains("SAFE_DISPATCHED"));

    let safe = find_finding(&report, "SAFE_DISPATCHED").expect("safe finding");
    assert!(safe["evidence"]
        .as_str()
        .expect("evidence")
        .contains("guarded by"));
}

#[test]
fn phase12_output_is_deterministic() {
    let args = [
        "check",
        &fixture("guard_cpuid_avx2.elf"),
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
