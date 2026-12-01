use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture(name: &str) -> String {
    format!("{}/fixtures/phase5/{name}", env!("CARGO_MANIFEST_DIR"))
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
fn direct_call_edge_makes_helper_startup_reachable() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("call_chain_startup.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"STARTUP_ISA_UNSUPPORTED"));
    assert!(!finding_classes(&report).contains(&"UNGUARDED_ISA"));
    let finding = find_finding(&report, "STARTUP_ISA_UNSUPPORTED").unwrap();
    assert_eq!(finding["location"]["symbol_or_function"], "helper_avx2");
    assert!(finding["evidence"]
        .as_str()
        .unwrap()
        .contains("startup call edge"));
}

#[test]
fn transitive_call_edges_extend_startup_reachability() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("call_chain_transitive.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "STARTUP_ISA_UNSUPPORTED").unwrap();
    assert_eq!(finding["location"]["symbol_or_function"], "leaf_avx2");
    assert!(!finding_classes(&report).contains(&"UNGUARDED_ISA"));
}

#[test]
fn no_call_edges_keeps_helper_unguarded() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("call_nonstartup.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"UNGUARDED_ISA"));
    assert!(!finding_classes(&report).contains(&"STARTUP_ISA_UNSUPPORTED"));
}

#[test]
fn cpuid_idiom_is_unknown_dispatch_not_safe_dispatched() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("cpuid_dispatch.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"UNKNOWN_DISPATCH"));
    assert!(finding_classes(&report).contains(&"STARTUP_ISA_UNSUPPORTED"));
    assert!(!finding_classes(&report).contains(&"SAFE_DISPATCHED"));
}

#[test]
fn ifunc_resolver_is_unknown_dispatch_not_safe_dispatched() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("ifunc_dispatch.elf"),
        "--target",
        "cpu:x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(finding_classes(&report).contains(&"UNKNOWN_DISPATCH"));
    assert!(finding_classes(&report).contains(&"UNGUARDED_ISA"));
    assert!(!finding_classes(&report).contains(&"SAFE_DISPATCHED"));
}

#[test]
fn indirect_calls_are_counted_as_unresolved_edges() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("indirect_call.elf"),
        "--target",
        "cpu:x86-64-v1",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["coverage"]["unresolved_indirect_edges"], 1);
}

#[test]
fn phase5_output_is_deterministic() {
    let args = [
        "check",
        &fixture("call_chain_transitive.elf"),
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
