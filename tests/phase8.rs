use std::process::Command;

fn abigate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abigate"))
}

fn fixture(name: &str) -> String {
    format!("{}/fixtures/phase8/{name}.tar", env!("CARGO_MANIFEST_DIR"))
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

fn artifact_format<'a>(report: &'a serde_json::Value, source: &'a str) -> Option<&'a str> {
    report["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| artifact["source"] == source && artifact["logical_path"] == source)
        .map(|artifact| artifact["format"].as_str().unwrap())
}

fn coverage_count(report: &serde_json::Value, key: &str) -> u64 {
    report["coverage"][key].as_u64().unwrap_or(0)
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
fn docker_whiteout_removes_the_lower_layer_file_from_the_final_filesystem() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_whiteout"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    assert_eq!(
        artifact_format(&report, &fixture("docker_whiteout")),
        Some("docker-image")
    );
    let finding = find_finding(&report, "MISSING_SYMBOL_VERSION").expect("layer 3 violation");
    assert_eq!(finding["object_path"], "app/server");
    assert_eq!(finding["layer"], "l3/layer.tar [3/3]");
    assert!(
        !has_member(&report, "libstage"),
        "whited out member must not survive: {:?}",
        report["artifacts"]
    );
    assert!(has_member(&report, "usr/lib/libkeep.so.1"));
    assert!(has_member(&report, "usr/lib/libupper.so.1"));
    assert_eq!(coverage_count(&report, "image_whiteouts"), 1);
    assert_eq!(coverage_count(&report, "image_layers"), 3);
    assert_eq!(coverage_count(&report, "image_files"), 5);
}

#[test]
fn opaque_directory_marker_drops_every_lower_layer_member_below_it() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_opaque"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(
        !finding_classes(&report).contains(&"MISSING_SYMBOL_VERSION"),
        "the future-version library below the opaque directory must be gone: {:?}",
        finding_classes(&report)
    );
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
    assert!(!has_member(&report, "libone"));
    assert!(!has_member(&report, "libtwo"));
    assert!(has_member(&report, "usr/lib/libthree.so.1"));
    assert_eq!(coverage_count(&report, "image_whiteouts"), 1);
}

#[test]
fn later_layer_overrides_with_topmost_provenance() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_override"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "MISSING_SYMBOL_VERSION").expect("override violation");
    assert_eq!(finding["object_path"], "app/server");
    assert_eq!(finding["layer"], "l2/layer.tar [2/2]");
    assert_eq!(coverage_count(&report, "image_files"), 1);
}

#[test]
fn single_layer_violation_names_its_only_layer() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_violation"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    let finding = find_finding(&report, "MISSING_SYMBOL_VERSION").expect("violation");
    assert_eq!(finding["object_path"], "app/tool");
    assert_eq!(finding["layer"], "l1/layer.tar [1/1]");
    assert_eq!(coverage_count(&report, "image_whiteouts"), 0);
}

#[test]
fn multi_image_archive_analyzes_every_image_with_its_own_provenance() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_multi_image"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(coverage_count(&report, "image_layers"), 2);
    assert_eq!(coverage_count(&report, "image_files"), 2);
    let finding = find_finding(&report, "MISSING_SYMBOL_VERSION").expect("web image violation");
    assert_eq!(finding["object_path"], "app/web");
    assert!(
        finding["layer"]
            .as_str()
            .is_some_and(|layer| layer.starts_with("web:1.0 :: ")),
        "layer provenance was {:?}",
        finding["layer"]
    );
    assert!(
        has_member(&report, "app/db"),
        "the clean second image is still enumerated: {:?}",
        report["artifacts"]
    );
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["object_path"] == "app/db"
                && finding["class"] != "ANALYSIS_LIMIT"),
        "the clean second image must not contribute a compatibility violation"
    );
}

#[test]
fn missing_layer_is_incomplete_not_a_silent_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_missing_layer"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("missing layer warning");
    assert!(finding["evidence"]
        .as_str()
        .is_some_and(|evidence| evidence.contains("absent/layer.tar")));
}

#[test]
fn manifest_json_that_is_not_json_is_not_treated_as_a_docker_image() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_manifest_not_json"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(
        finding_classes(&report).contains(&"UNSUPPORTED_INPUT"),
        "classes were {:?}",
        finding_classes(&report)
    );
    assert!(!finding_classes(&report).contains(&"MISSING_SYMBOL_VERSION"));
    assert!(report["coverage"]["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|note| note
            .as_str()
            .is_some_and(|note| note.contains("manifest.json"))));
}

#[test]
fn oci_layout_resolves_amd64_with_blob_digest_provenance() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("oci_layout"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(report["verdict"], "FAIL");
    assert_eq!(
        artifact_format(&report, &fixture("oci_layout")),
        Some("oci-image")
    );
    let finding = find_finding(&report, "MISSING_SYMBOL_VERSION").expect("blob violation");
    assert_eq!(finding["object_path"], "app/server");
    assert!(finding["layer"]
        .as_str()
        .is_some_and(|layer| layer.starts_with("sha256:") && layer.ends_with(" [1/1]")));
}

#[test]
fn oci_clean_layout_is_incomplete_for_symbol_modeling() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("oci_clean"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(
        artifact_format(&report, &fixture("oci_clean")),
        Some("oci-image")
    );
    assert_eq!(coverage_count(&report, "image_layers"), 1);
    assert_eq!(coverage_count(&report, "image_files"), 1);
}

#[test]
fn oci_multi_platform_index_analyzes_amd64_only() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("oci_multiplatform"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "MISSING_SYMBOL_VERSION").expect("amd64 violation");
    assert_eq!(finding["object_path"], "app/server");
    assert!(report["coverage"]["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|note| note
            .as_str()
            .is_some_and(|note| note.contains("linux/arm64 was not analyzed"))));
}

#[test]
fn oci_index_without_linux_amd64_is_incomplete() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("oci_no_amd64"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("platform warning");
    assert!(finding["evidence"]
        .as_str()
        .is_some_and(|evidence| evidence.contains("linux/amd64")));
}

#[test]
fn oci_missing_manifest_blob_is_incomplete() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("oci_missing_blob"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("missing blob warning");
    assert!(finding["evidence"]
        .as_str()
        .is_some_and(|evidence| evidence.contains("not present in the archive")));
}

#[test]
fn whiteout_of_a_directory_removes_the_whole_subtree() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_dir_whiteout"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(
        !finding_classes(&report).contains(&"MISSING_SYMBOL_VERSION"),
        "the future-version library in the whited-out directory must be gone: {:?}",
        finding_classes(&report)
    );
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
    assert!(!has_member(&report, "usr/lib/widget/libcore.so.1"));
    assert!(!has_member(&report, "usr/lib/widget/libaux.so.1"));
    assert!(has_member(&report, "usr/lib/libkeep.so.1"));
    assert_eq!(coverage_count(&report, "image_whiteouts"), 1);
}

#[test]
fn gzip_compressed_layer_members_are_resolved() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_gz_layer"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "MISSING_SYMBOL_VERSION").expect("gzip layer violation");
    assert_eq!(finding["object_path"], "app/tool");
    assert_eq!(finding["layer"], "l2/layer.tar [2/2]");
    assert_eq!(coverage_count(&report, "image_files"), 2);
}

#[test]
fn escaping_layer_member_paths_are_not_applied() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_unsafe_path"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(!has_member(&report, "escape.so.1"));
    assert!(finding_classes(&report).contains(&"ANALYSIS_LIMIT"));
    assert!(has_member(&report, "usr/lib/libkeep.so.1"));
    assert!(report["coverage"]["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|note| note
            .as_str()
            .is_some_and(|note| note.contains("../escape.so.1") && note.contains("unsafe"))));
}

#[test]
fn empty_docker_manifest_is_incomplete_not_a_silent_pass() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_empty_manifest"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(
        artifact_format(&report, &fixture("docker_empty_manifest")),
        Some("docker-image")
    );
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("empty manifest warning");
    assert!(finding["evidence"]
        .as_str()
        .is_some_and(|evidence| evidence.contains("empty array")));
}

#[test]
fn multi_layer_oci_image_resolves_whiteouts_and_overrides() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("oci_layers"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    let finding = find_finding(&report, "MISSING_SYMBOL_VERSION").expect("top layer violation");
    assert_eq!(finding["object_path"], "app/server");
    let layer = finding["layer"].as_str().unwrap();
    assert!(layer.ends_with(" [3/3]"), "layer was {layer}");
    assert!(!has_member(&report, "usr/lib/libgone.so.1"));
    assert!(has_member(&report, "usr/lib/libstay.so.1"));
    assert!(has_member(&report, "usr/lib/libnew.so.1"));
    assert_eq!(coverage_count(&report, "image_layers"), 3);
    assert_eq!(coverage_count(&report, "image_files"), 3);
    assert_eq!(coverage_count(&report, "image_whiteouts"), 1);
}

#[test]
fn over_budget_compressed_layer_is_incomplete_not_silent() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_gz_bomb_layer"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("budget warning");
    let evidence = finding["evidence"].as_str().unwrap();
    assert!(evidence.contains("l2/layer.tar"), "evidence: {evidence}");
    assert!(evidence.contains("incomplete"), "evidence: {evidence}");
    assert!(
        has_member(&report, "app/tool"),
        "the first layer is still analyzed"
    );
}

#[test]
fn dependency_index_is_per_image_not_shared_across_images() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("docker_multi_image_dep"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "UNRESOLVED_DEPENDENCY").expect("unresolved edge");
    assert_eq!(finding["object_path"], "app/web");
    assert!(finding["evidence"]
        .as_str()
        .is_some_and(|evidence| evidence.contains("libhelper.so.1")));
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["class"] == "BUNDLED_DEPENDENCY"),
        "a library from the db image must not resolve web's DT_NEEDED"
    );
}

#[test]
fn nested_oci_image_index_is_incomplete() {
    let (code, report, _stderr) = check_json(&[
        "check",
        &fixture("oci_nested_index"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(2));
    assert_eq!(report["verdict"], "INCOMPLETE");
    let finding = find_finding(&report, "ANALYSIS_LIMIT").expect("nested index warning");
    assert!(finding["evidence"]
        .as_str()
        .is_some_and(|evidence| evidence.contains("nested image index")));
}

#[test]
fn phase8_output_is_deterministic() {
    let (_, first, _stderr) = check_json(&[
        "check",
        &fixture("docker_whiteout"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    let (_, second, _stderr) = check_json(&[
        "check",
        &fixture("docker_whiteout"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(first, second);
}

#[test]
fn human_output_renders_image_layer_provenance() {
    let (code, stdout, _stderr) = check(&[
        "check",
        &fixture("docker_whiteout"),
        "--target",
        "rhel8,x86-64-v2",
    ]);
    assert_eq!(code, Some(1));
    assert!(
        stdout.contains("layer=l3/layer.tar [3/3]"),
        "human output was: {stdout}"
    );
    assert!(stdout.contains("(docker-image, 40960 bytes)"));
    assert!(!stdout.contains("libstage"));
}
