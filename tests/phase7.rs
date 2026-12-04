use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const TAR_BLOCK: usize = 512;

static NEXT_CASE: AtomicUsize = AtomicUsize::new(0);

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

fn case_path(label: &str) -> PathBuf {
    let index = NEXT_CASE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "abigate-phase7-{}-{index}-{label}",
        std::process::id()
    ))
}

fn tar_header(name: &str, size: usize) -> Vec<u8> {
    let mut header = vec![0u8; TAR_BLOCK];
    let name_bytes = name.as_bytes();
    let end = name_bytes.len().min(100);
    header[0..end].copy_from_slice(&name_bytes[0..end]);
    let size_text = format!("{size:o}");
    header[124..124 + size_text.len()].copy_from_slice(size_text.as_bytes());
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[148..156].copy_from_slice(b"        ");
    let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    let digits = format!("{checksum:o}");
    let keep = digits.len().min(6);
    let start = 6 - keep;
    let source = digits.as_bytes();
    header[148 + start..154].copy_from_slice(&source[digits.len() - keep..]);
    header[154] = 0;
    header[155] = b' ';
    header
}

fn tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        out.extend(tar_header(name, data.len()));
        out.extend_from_slice(data);
        let remainder = data.len() % TAR_BLOCK;
        if remainder != 0 {
            out.extend(std::iter::repeat_n(0u8, TAR_BLOCK - remainder));
        }
    }
    out.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
    out
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).expect("compress tar");
    encoder.finish().expect("finish gzip stream")
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = u32::try_from(out.len()).expect("zip offset fits u32");
        let size = u32::try_from(data.len()).expect("zip size fits u32");
        let name_len = u16::try_from(name.len()).expect("zip name length fits u16");
        let crc = crc32(data);
        out.extend(b"PK\x03\x04");
        out.extend(20u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(crc.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(name_len.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend(b"PK\x01\x02");
        central.extend(20u16.to_le_bytes());
        central.extend(20u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(crc.to_le_bytes());
        central.extend(size.to_le_bytes());
        central.extend(size.to_le_bytes());
        central.extend(name_len.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u32.to_le_bytes());
        central.extend(offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = u32::try_from(out.len()).expect("zip central offset fits u32");
    let central_size = u32::try_from(central.len()).expect("zip central size fits u32");
    let entry_count = u16::try_from(entries.len()).expect("zip entry count fits u16");
    out.extend(central);
    out.extend(b"PK\x05\x06");
    out.extend(0u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(entry_count.to_le_bytes());
    out.extend(entry_count.to_le_bytes());
    out.extend(central_size.to_le_bytes());
    out.extend(central_offset.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out
}

fn elf_fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(format!(
        "{}/fixtures/phase7/elf/{name}",
        env!("CARGO_MANIFEST_DIR")
    ));
    abigate::input::read_bounded(&path, 1 << 20).expect("read fixture ELF")
}

fn node_package(label: &str, declarations: &str) -> String {
    let path = case_path(label);
    let package_json =
        format!("{{\"name\": \"abigate-addon\", \"version\": \"1.0.0\", {declarations}}}");
    let addon = elf_fixture("app_baseline.elf");
    let tar = tar_bytes(&[
        ("package.json", package_json.as_bytes()),
        ("prebuilds/linux-x64/addon.node", &addon),
    ]);
    fs::write(&path, gzip_bytes(&tar)).expect("write node package");
    path.display().to_string()
}

fn wheel_package(label: &str, platform_tag: &str) -> String {
    let path = case_path(label);
    let wheel_file = format!(
        "Wheel-Version: 1.0\nGenerator: abigate-tests\nRoot-Is-Purelib: false\nTag: cp311-cp311-{platform_tag}\n"
    );
    let metadata = "Metadata-Version: 2.1\nName: wheelpkg\nVersion: 1.2.3\n";
    let native = elf_fixture("app_baseline.elf");
    let zip = zip_bytes(&[
        ("wheelpkg/_native.so", &native),
        ("wheelpkg-1.2.3.dist-info/METADATA", metadata.as_bytes()),
        ("wheelpkg-1.2.3.dist-info/WHEEL", wheel_file.as_bytes()),
    ]);
    fs::write(&path, zip).expect("write wheel");
    path.display().to_string()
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

fn check_generated_artifact(path: &str) -> (Option<i32>, serde_json::Value, String) {
    let result = check_json(&["check", path, "--target", "rhel8"]);
    let _ = fs::remove_file(path);
    result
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
    assert_eq!(
        finding["object_path"].as_str().unwrap(),
        "wheelpkg/_native.so",
        "finding: {finding}"
    );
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
        .contains("targets musl but a contained ELF"));
    assert_eq!(
        finding["object_path"].as_str().unwrap(),
        "wheelpkg/_native.so",
        "finding: {finding}"
    );
}

#[test]
fn wheel_non_linux_platform_tag_with_linux_elf_is_a_mismatch() {
    let package = wheel_package("wheel_macosx", "macosx_11_0_x86_64");
    let (code, report, _stderr) = check_generated_artifact(&package);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    let finding = find_finding(&report, "PACKAGE_TAG_MISMATCH").expect("non-Linux tag mismatch");
    assert!(
        finding["evidence"]
            .as_str()
            .unwrap()
            .contains("declares a non-Linux platform"),
        "finding: {finding}"
    );
}

#[test]
fn wheel_unrecognized_platform_tag_is_incomplete_not_a_pass() {
    let package = wheel_package("wheel_unknown", "plan9_x86_64");
    let (code, report, _stderr) = check_generated_artifact(&package);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("analysis limit finding");
    assert!(
        finding["evidence"]
            .as_str()
            .unwrap()
            .contains("is not a recognized platform tag"),
        "finding: {finding}"
    );
    assert!(!finding_classes(&report).contains(&"PACKAGE_TAG_MISMATCH"));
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
    assert_eq!(
        cpu_finding["object_path"].as_str().unwrap(),
        "prebuilds/linux-x64/addon.node",
        "finding: {cpu_finding}"
    );
    assert!(report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["evidence"].as_str().unwrap().contains("libc")));
}

#[test]
fn node_libc_list_naming_both_loaders_does_not_fail_either_loader() {
    let package = node_package("node_multi_libc", "\"libc\": [\"glibc\", \"musl\"]");
    let (code, report, _stderr) = check_generated_artifact(&package);
    assert_eq!(code, Some(2));
    assert!(
        !finding_classes(&report).contains(&"PACKAGE_TAG_MISMATCH"),
        "findings: {report}"
    );
}

#[test]
fn node_negated_os_and_cpu_declarations_allow_linux_x64_objects() {
    let package = node_package(
        "node_negated",
        "\"os\": [\"!win32\"], \"cpu\": [\"!arm\"], \"libc\": [\"!musl\"]",
    );
    let (code, report, _stderr) = check_generated_artifact(&package);
    assert_eq!(code, Some(2));
    assert!(
        !finding_classes(&report).contains(&"PACKAGE_TAG_MISMATCH"),
        "findings: {report}"
    );
}

#[test]
fn node_unknown_declaration_value_is_incomplete_not_ignored() {
    let package = node_package("node_unknown_value", "\"os\": [\"plan9\"]");
    let (code, report, _stderr) = check_generated_artifact(&package);
    assert_eq!(code, Some(2));
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("analysis limit finding");
    assert!(
        finding["evidence"]
            .as_str()
            .unwrap()
            .contains("unknown os value"),
        "finding: {finding}"
    );
    assert!(!finding_classes(&report).contains(&"PACKAGE_TAG_MISMATCH"));
}

#[test]
fn node_os_declaration_excluding_linux_is_a_mismatch() {
    let package = node_package("node_os_excludes", "\"os\": [\"win32\"]");
    let (code, report, _stderr) = check_generated_artifact(&package);
    assert_eq!(code, Some(1));
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "PACKAGE_TAG_MISMATCH")
        .expect("os declaration mismatch");
    assert!(
        finding["evidence"]
            .as_str()
            .unwrap()
            .contains("which excludes linux"),
        "finding: {finding}"
    );
    assert_eq!(
        finding["object_path"].as_str().unwrap(),
        "prebuilds/linux-x64/addon.node",
        "finding: {finding}"
    );
}

#[test]
fn node_cpu_declaration_excluding_the_object_architecture_is_a_mismatch() {
    let package = node_package("node_cpu_excludes", "\"cpu\": [\"arm64\"]");
    let (code, report, _stderr) = check_generated_artifact(&package);
    assert_eq!(code, Some(1));
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "PACKAGE_TAG_MISMATCH")
        .expect("cpu declaration mismatch");
    assert!(
        finding["evidence"]
            .as_str()
            .unwrap()
            .contains("which excludes x64"),
        "finding: {finding}"
    );
    assert!(
        finding["evidence"]
            .as_str()
            .unwrap()
            .contains("cpu [\"arm64\"]"),
        "finding: {finding}"
    );
    assert_eq!(
        finding["object_path"].as_str().unwrap(),
        "prebuilds/linux-x64/addon.node",
        "finding: {finding}"
    );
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
