# Feature map

External capability matrix plus current-state internal ownership. Phase history lives in `docs/phase-*/README.md`; living status lives in `WORKFLOW_STATE.md`.

## Capability matrix

The current external surface is the `check` command for raw x86-64 ELF artifacts, archive packages (tar, tar.gz, tar.zst, zip), wheels, Node native packages, and docker/OCI container images, with `.abigate.toml` policy files, narrow waivers, scoped acknowledgments, and `--sarif` / `--html` side-channel reports. In a local checkout, substitute `cargo run --` for `abigate`. Details for the Phase 9 policy/report surface: `docs/policy-and-reports.md`; remaining future options are listed under “Not implemented yet”.

Exit-code and stream contract: successful commands and allowed incomplete checks exit `0`; unwaived violations exit `1`; strict incomplete, malformed input, missing input, and CLI errors exit `2`. Successful report output writes only the selected report format to stdout and emits no panic or `ERROR` diagnostics to stderr.

| Feature | How Users/Callers Reach It | What Proves It Works |
|---|---|---|
| Policy file and narrow waivers | `abigate check <artifact> --target <target>` with `.abigate.toml` present in the working directory (or `--policy <path>`) | Policy defaults supply targets, waivers suppress one precisely identified finding while it stays in the report with its waiver id, uncertainty classes can never be waived, and the report echoes `policy.path` and `policy.sha256`; malformed policy is a controlled exit-2 error. |
| Scoped acknowledgments | `[[acknowledged_incomplete]]` naming `abigate.unknown-dispatch` for one object | The report verdict stays `INCOMPLETE`, the finding keeps `acknowledged`, and only that site's exit-2 gate is suppressed; any other unknown still exits 2. |
| SARIF 2.1.0 report | `abigate check <artifact> --target <target> --sarif <path>` | One SARIF run with stable rule IDs, contract level mapping (violation `error`, waived `warning`, warning `warning`, waived/acknowledged `note`, info `note`), artifact-relative object URIs with byte offsets and logical layer locations, and versions plus policy digest in `run.properties`. |
| Self-contained HTML report | `abigate check <artifact> --target <target> --html <path>` | One HTML file with no external scripts, styles, images, fonts, or network requests; full escaping of interpolated values; the same verdicts and findings as JSON; byte-identical across repeated runs. |
| Raw-ELF compatibility verdict | `abigate check <raw-elf> --target <target>` | Report contains one `PASS`, `FAIL`, or `INCOMPLETE` verdict per target; exit is `0` for pass, `1` for unwaived violation, `2` for strict incomplete/invalid input. |
| Human and JSON reporting | `abigate check <raw-elf> --target <target> --format human` or `--format json` | The report is emitted with the normal gate exit code; human stdout contains per-target status and root causes; JSON stdout is valid JSON with `targets`, `artifacts`, `findings`, `coverage`, and `verdict`. |
| Deterministic output | Run the same `--format json` command twice | Both invocations return the same exit code; the two stdout and stderr streams are byte-identical; collections are deterministically ordered and findings are not silently deduplicated. |
| Persisted JSON report | `abigate check <raw-elf> --target <target> --json report.json` | The command returns its normal gate exit code; `report.json` exists, parses as JSON, and matches JSON stdout ignoring the stdout trailing newline. |
| Multiple artifacts and targets | `abigate check <artifact-a> <artifact-b> --target <target-a>,<target-b>` | The process returns the overall gate exit code for the selected artifacts; every artifact and resolved target appears in the report; each finding lists every affected target ID. |
| Target set expansion | `abigate check <artifact> --target all` | Expands to every verified OS target and CPU baseline; provisional profiles are excluded and can still be named explicitly; unknown non-keyword targets remain exit-2 configuration errors. |
| ABI loader and glibc symbol compatibility | `abigate check <dynamic-elf> --target <os-target>` | glibc/musl loader mismatch produces `LINKAGE_POLICY_VIOLATION` and exit `1`; missing symbol versions produce `MISSING_SYMBOL_VERSION` and exit `1`; `GLIBC_PRIVATE` is handled separately. |
| Target runtime model | `abigate check <dynamic-elf> --target <os-target>` | An import is provided only when a cited upstream inventory contains the exact `symbol@VERSION` token and the profile provides that version node; invented tokens, libraries outside the glibc runtime, and targets without an inventory keep their `INCOMPLETE` findings, while a fully modeled artifact reaches `PASS`. |
| Declared CPU ISA requirement | `abigate check <gnu-property-elf> --target <cpu-or-os-target>` | Declared-level mismatch produces `DECLARED_ISA_UNSUPPORTED` and exit `1` with required features and the target baseline. |
| Observed CPU ISA requirement | `abigate check <x86-64-elf> --target <target>` | Unsupported instructions outside startup paths produce `UNGUARDED_ISA` and exit `1` with instruction-level evidence and the "may fault if executed" wording. Instructions whose CPU features carry no requirement (baseline features on every x86-64 CPU, and CET IBT markers `endbr64`/`endbr32`, which are NOPs without IBT) produce no finding. |
| Startup-path classification | `abigate check <elf-with-entry-init_array-init-or-eh_frame> --target <target>` | Startup-reachable unsupported instructions produce `STARTUP_ISA_UNSUPPORTED` and exit `1`; ordinary functions do not get this stronger class. |
| Conservative dispatch reporting | `abigate check <elf-with-cpuid-xgetbv-or-ifunc> --target <target>` | CPUID/XGETBV or IFUNC dispatch idioms produce `UNKNOWN_DISPATCH` and strict exit `2`, or exit `0` with `--allow-incomplete`; no unproven `SAFE_DISPATCHED` verdict is emitted. |
| Proven direct-branch dispatch guard | `abigate check <elf-with-guarded-cpuid-avx2> --target <target>` | A direct conditional branch on a CPUID/XGETBV result that gates every requirement-bearing instruction of a recovered function produces informational `SAFE_DISPATCHED` evidence (`Severity::Info`, so no verdict change) for that site and suppresses only that site's `UNKNOWN_DISPATCH`; every other dispatch site, unguarded use, startup use, and unresolved indirect edge keeps its existing finding. Contract: `docs/phase-12/README.md`. |
| Static-linkage policy | `abigate check <elf> --target <target> --require-static` | A dynamically linked raw ELF produces `LINKAGE_POLICY_VIOLATION` and exit `1`; a static ELF can still pass. |
| CPU baseline override | `abigate check <elf> --target <os-target> --cpu x86-64-v3` | The OS target report shows `x86-64-v3` and verdicts reflect that baseline; the process returns the resulting gate exit code; CPU-only targets keep their own baseline and ignore `--cpu`. |
| Unsupported input and incomplete analysis | `abigate check <non-elf-or-unsupported-architecture> --target <target>` | Verdict is `INCOMPLETE`; unsupported constructs appear as `UNSUPPORTED_INPUT` or `ANALYSIS_LIMIT`; strict exit is `2`, or `0` with `--allow-incomplete`. |
| Malformed, missing, or oversize input | `abigate check <missing-or-malformed-artifact> --target <target>` | stdout has no report, stderr contains a controlled diagnostic, exit is `2`, and `--allow-incomplete` does not turn malformed data into a pass. |
| CLI diagnostics | Invalid command, missing artifact, unknown target, or invalid `--format` | stdout has no report, stderr contains usage/diagnostic output, and exit code is `2`. |
| CLI lifecycle diagnostics | `abigate --help`, `abigate check --help`, or `abigate --version` | Help stdout contains usage and command/option text; version stdout begins with `abigate `; exit code is `0` and stderr is empty. |
| Wheel platform-tag consistency | `abigate check <wheel> --target <target>` | Report `format` is `wheel`; a manylinux tag whose ceiling a contained ELF exceeds produces `PACKAGE_TAG_MISMATCH` and exit `1`; arch and loader disagreements are reported the same way. |
| Wheel variant metadata (PEP 825) | `abigate check <variant-wheel> --target <target>` | A variant label without metadata produces `PACKAGE_TAG_MISMATCH`; an unsupported `$schema` major produces `ANALYSIS_LIMIT` and strict exit `2`; a declared level the target lacks, or below the observed ISA, produces `PACKAGE_TAG_MISMATCH`. |
| Node package declarations | `abigate check <node-package> --target <target>` | Report `format` is `node-package`; `package.json` `cpu`/`os`/`libc` declarations, including npm negation rules, that contradict contained ELF objects produce `PACKAGE_TAG_MISMATCH`. Standard npm `package/package.json` and root-level `package.json` layouts are supported. |
| Archive package analysis | `abigate check <tar|tar-gz|tar-zst|zip> --target <target>` | The report lists one artifact row per ELF object inside the package (`logical_path` member, `source` archive); nested verdicts carry `object_path`; `coverage.archive_entries`/`archive_elf_objects` record the package shape. |
| Container image analysis | `abigate check <docker-save-or-oci-layout-archive> --target <target>` | Report `format` is `docker-image` or `oci-image`; findings carry `layer` provenance; `coverage.image_layers`/`image_files`/`image_whiteouts` record the resolved final filesystem; whiteouted and opaque-removed lower-layer members are absent from the report, never analyzed. |
| Bundled dependency resolution | `abigate check <archive-with-libs> --target <target>` | A `DT_NEEDED` soname matched through `$ORIGIN`, `$LIB`, `${PLATFORM}`, `DT_RUNPATH`, or `DT_RPATH` produces `BUNDLED_DEPENDENCY` with the resolved member path; unresolved sonames produce `UNRESOLVED_DEPENDENCY` and strict exit `2`; genuinely unknown tokens produce `UNSUPPORTED_RUNPATH_TOKEN`; `DT_RPATH` is ignored when `DT_RUNPATH` is present, matching `ld.so(8)`. |
| Archive budget bounds | `abigate check <oversized-or-truncated-archive> --target <target>` | Budget exhaustion produces `RESOURCE_LIMIT`-class uncertainty and `INCOMPLETE`, never a panic or silent pass; a truncated archive is a controlled exit `2` error. |
| Image resource bounds | `abigate check <many-layer-or-large-image> --target <target>` | Layer, final-filesystem, aggregate-image, note, and deterministic overlay-operation caps produce `ANALYSIS_LIMIT`/`RESOURCE_LIMIT`, never an unbounded walk or silent pass. |
| Wall-clock analysis deadline | `abigate check <artifact> --target <target> --deadline-seconds 60` | An analysis that exceeds the budget stops at the next existing checkpoint with a non-waivable, non-acknowledgeable `RESOURCE_LIMIT` finding, an `INCOMPLETE` verdict, and exit 2; in-budget runs are unaffected and byte-identical, and the report carries no timestamps. |
| Adversarial-input robustness | `python scripts/check.py` (the seeded malformed-input gate) | 256 seeded adversarial cases (header inflation, magic corruption, truncation, nested compression, polyglots) each end in an exit code in {0,1,2}, a verdict recomputed independently from the findings, and no panic or hang; a parser change that turns an INCOMPLETE into a PASS fails the golden-verdict rule. |
| Wall-clock analysis deadline | `abigate check <artifact> --target <target> --deadline-seconds 60` | An analysis that exceeds the budget stops at the next existing checkpoint with a non-waivable, non-acknowledgeable `RESOURCE_LIMIT` finding, an `INCOMPLETE` verdict, and exit 2; in-budget runs are unaffected and byte-identical, and the report carries no timestamps. |

These conditions are illustrative of observable proof. Automated proof is mapped by capability below and organized by test file under “Tests and verification coverage”; do not add a duplicate runtime harness for rules already covered there.

## Runtime verification examples

- `cargo run -- check fixtures/phase2/static_no_interp.elf --target rhel8` expects `PASS`, exit `0`.
- `cargo run -- check fixtures/phase2/dynamic_glibc_2_38.elf --target rhel8,ubuntu24.04` expects `FAIL` for RHEL 8 and `PASS` for Ubuntu 24.04, because the Ubuntu inventory contains `__isoc23_strtol@GLIBC_2.38`; overall exit `1`.
- `cargo run -- check fixtures/phase2/dynamic_modeled.elf --target rhel8,debian12,ubuntu24.04` expects `PASS`, exit `0`: every import is a cited upstream token the profiles provide.
- `cargo run -- check fixtures/phase2/dynamic_libgcc_unwind.elf --target rhel8` expects `PASS`, exit `0`: `_Unwind_Resume@GCC_3.0` is in the cited libgcc inventory.
- `cargo run -- check fixtures/phase2/dynamic_glibc_2_28.elf --target rhel8` expects `INCOMPLETE`, strict exit `2`: the fixture's `memcpy@GLIBC_2.28` is an invented token no inventory contains.
- `cargo run -- check fixtures/phase2/not_elf.bin --target rhel8` expects `INCOMPLETE`, strict exit `2`; `--allow-incomplete` makes the same case exit `0`.
- `cargo run -- check fixtures/phase2/dynamic_glibc_2_28.elf --target rhel8 --require-static` expects `LINKAGE_POLICY_VIOLATION` and exit `1`.
- `cargo run -- check fixtures/phase2/truncated.elf --target rhel8 --allow-incomplete` expects a controlled malformed-ELF error and exit `2`.

## Capability-to-test mapping

The existing integration tests exercise the compiled CLI, so they are the canonical runtime proof. Add or change tests here only when a capability row has no existing automated proof.

Run the existing compiled-CLI suites with:

```sh
cargo test --test cli
cargo test --test phase2
cargo test --test phase3
cargo test --test phase4
cargo test --test phase5
cargo test --test phase6
cargo test --test phase7
cargo test --test phase8
```

| Capability | Automated proof |
|---|---|
| Raw-ELF compatibility verdict | `tests/phase2.rs::static_no_interp_passes_abi_and_cpu_targets`, `tests/phase2.rs::glibc_2_38_fails_rhel8_and_passes_ubuntu24`, `tests/phase3.rs::observed_scan_applies_to_os_targets_too` |
| Human and JSON reporting | `tests/cli.rs::strict_incomplete_exits_2_and_allow_incomplete_exits_0`, `tests/cli.rs::human_output_and_diagnostics_use_correct_streams`, `tests/cli.rs::identical_cli_invocations_produce_byte_identical_json` |
| Deterministic output | `tests/cli.rs::identical_cli_invocations_produce_byte_identical_json`, `tests/phase3.rs::phase3_output_is_deterministic`, `tests/phase4.rs::phase4_output_is_deterministic`, `tests/phase5.rs::phase5_output_is_deterministic` |
| Persisted JSON report | `tests/cli.rs::json_file_is_created_and_matches_stdout` |
| Multiple artifacts and targets | `tests/cli.rs::multiple_artifacts_have_separate_findings`, `tests/cli.rs::duplicate_cli_targets_are_deduplicated` |
| Target set expansion | `tests/cli.rs::target_all_expands_to_verified_profiles`, `src/targets.rs` unit tests `all_expands_to_verified_profiles_only` and `all_deduplicates_with_explicit_targets_and_applies_cpu_override` |
| ABI loader and glibc symbol compatibility | `tests/phase2.rs::glibc_2_28_passes_rhel8_and_fails_al2`, `tests/phase2.rs::glibc_2_38_fails_rhel8_and_passes_ubuntu24`, `tests/phase2.rs::glibcxx_and_cxxabi_are_evaluated_independently`, `tests/phase2.rs::glibc_private_is_a_dedicated_violation`, `tests/phase2.rs::linkage_rules_separate_glibc_and_musl_loaders` |
| Target runtime model | `tests/phase2.rs::modeled_runtime_reaches_pass_for_a_real_glibc_artifact`, `tests/phase2.rs::libgcc_unwind_import_is_provided_by_the_target_model`, `tests/phase2.rs::an_invented_symbol_token_stays_incomplete`, `src/targets.rs::inventory_lookup_is_exact_and_profile_scoped`, `src/targets.rs::deleting_one_inventory_entry_removes_the_proof`, `src/targets.rs::validation_rejects_an_inventory_symbol_outside_the_profile_ceiling`, `src/targets.rs::validation_rejects_a_library_outside_the_runtime_set` |
| Declared CPU ISA requirement | `tests/phase2.rs::gnu_property_v3_fails_v2_and_passes_v3_and_rhel10`, `tests/phase2.rs::no_gnu_property_does_not_fail_declared_isa` |
| Observed CPU ISA requirement | `tests/phase3.rs::avx2_text_fails_v2_with_evidence_and_passes_v3`, `tests/phase3.rs::avx512_text_fails_v3_and_passes_v4`, `tests/phase3.rs::rdtscp_is_incomplete_not_silent_pass`, `tests/phase3.rs::evidence_points_at_the_unsupported_instruction_not_the_first_mapped_one` |
| Startup-path classification | `tests/phase4.rs::avx2_in_entry_function_is_startup_violation`, `tests/phase4.rs::avx2_in_normal_function_is_unguarded_not_startup`, `tests/phase4.rs::init_array_constructor_is_startup_reachable`, `tests/phase5.rs::direct_call_edge_makes_helper_startup_reachable`, `tests/phase5.rs::transitive_call_edges_extend_startup_reachability` |
| Conservative dispatch reporting | `tests/phase5.rs::cpuid_idiom_is_unknown_dispatch_not_safe_dispatched`, `tests/phase5.rs::ifunc_resolver_is_unknown_dispatch_not_safe_dispatched` |
| Proven direct-branch dispatch guard | `tests/phase12.rs::each_proven_guard_passes_a_lacking_target_with_only_informational_evidence`, `tests/phase12.rs::every_unproven_site_stays_unknown_and_never_reports_safe_dispatched`, `tests/phase12.rs::a_guarded_site_does_not_rescue_an_unguarded_use_of_the_same_feature`, `tests/phase12.rs::a_capability_check_without_os_state_proves_nothing`, `tests/phase12.rs::global_memory_dispatch_is_not_recognized_as_a_guard`, `tests/phase12.rs::an_indirect_jump_inside_the_region_refuses_the_proof`, `tests/phase12.rs::a_guarded_block_reachable_by_a_call_from_elsewhere_is_not_proven`, `tests/phase12.rs::an_unrecovered_function_range_leaves_the_site_unknown`, `tests/phase12.rs::a_startup_reachable_guard_is_not_proven_and_is_reported_as_startup`, `src/dispatch.rs` unit tests, `fixtures/phase10/qualification/expectations.json` entries `guarded_dispatch_nonstartup_v2` and `_v3` |
| Static-linkage policy | `tests/phase2.rs::require_static_fails_dynamic_binary_on_all_targets`, `tests/phase2.rs::require_static_passes_fully_static_binary` |
| CPU baseline override | `tests/cli.rs::cpu_override_is_visible_in_json`, `tests/phase4.rs::cpu_override_raises_os_target_above_observed_isa`, `tests/cli.rs::unknown_cpu_for_os_target_exits_2` |
| Unsupported input and incomplete analysis | `tests/phase2.rs::non_x86_elf_is_incomplete_not_pass`, `tests/phase2.rs::unsupported_non_elf_is_incomplete_strict_and_allowed`, `tests/cli.rs::strict_incomplete_exits_2_and_allow_incomplete_exits_0` |
| Malformed, missing, or oversize input | `tests/phase2.rs::malformed_elf_is_input_error_even_when_incomplete_allowed`, `tests/cli.rs::missing_artifact_exits_2`, `src/input.rs::read_bounded_accepts_input_at_exact_limit`, `src/input.rs::read_bounded_rejects_input_above_limit`, `src/input.rs::read_bounded_missing_file_is_io_error` |
| CLI diagnostics | `tests/cli.rs::unknown_target_exits_2`, `tests/cli.rs::missing_artifact_exits_2`, `tests/cli.rs::unknown_cpu_for_os_target_exits_2`, `tests/cli.rs::invalid_output_format_exits_2_with_diagnostic_only_on_stderr`, `tests/cli.rs::human_output_and_diagnostics_use_correct_streams` |
| CLI lifecycle diagnostics | `tests/cli.rs::root_help_and_version_exit_0_with_expected_stdout`, `tests/cli.rs::check_help_exits_0_with_options` |
| Wheel platform-tag consistency | `tests/phase7.rs::manylinux_tag_ceiling_violation_is_a_package_tag_mismatch`, `tests/phase7.rs::wheel_architecture_tag_rejects_foreign_objects`, `tests/phase7.rs::musllinux_tag_rejects_glibc_loader_objects`, `tests/phase7.rs::wheel_is_recognized_and_nested_objects_are_named` |
| Wheel variant metadata (PEP 825) | `tests/phase7.rs::variant_declared_level_must_be_provided_by_the_target`, `tests/phase7.rs::variant_level_below_observed_isa_is_a_mismatch`, `tests/phase7.rs::variant_label_without_metadata_is_a_violation`, `tests/phase7.rs::unsupported_variant_schema_major_is_incomplete_not_a_pass`, `tests/phase7.rs::variant_metadata_label_must_match_the_filename`, `tests/phase7.rs::variant_metadata_without_schema_is_incomplete_not_a_pass`, `tests/phase7.rs::multi_value_level_is_compatible_when_any_listed_value_fits`, `tests/phase7.rs::uninterpretable_variant_level_is_reported_not_skipped`, `src/package.rs::reads_variant_properties_and_level`, `src/package.rs::rejects_unsupported_variant_schema_major`, `src/package.rs::missing_variant_schema_is_not_supported`, `src/package.rs::multi_value_level_reports_every_interpretable_level`, `src/package.rs::uninterpretable_level_values_are_reported_not_skipped` |
| Node package declarations | `tests/phase7.rs::node_package_is_recognized_and_declarations_are_consistent`, `tests/phase7.rs::node_declaration_mismatch_is_reported_per_object`, `tests/phase7.rs::node_musl_addon_passes_a_musl_target`, `src/package.rs::reads_node_platform_declarations` |
| Archive package analysis | `tests/phase6.rs::tar_avx2_violation_names_the_nested_object`, `tests/phase6.rs::tar_artifacts_and_coverage_record_package_shape`, `tests/phase6.rs::gzip_and_zstd_tars_analyze_like_tar`, `tests/phase6.rs::zip_objects_are_detected_by_magic`, `tests/phase6.rs::nested_library_symbol_version_violation_names_the_object`, `tests/phase6.rs::pax_long_member_paths_are_preserved`, `src/archive.rs::tar_member_name_comes_from_a_pax_path_record` |
| Bundled dependency resolution | `tests/phase6.rs::bundled_dependency_resolves_via_origin`, `tests/phase6.rs::unresolved_dependency_is_incomplete_not_silent_pass`, `tests/phase6.rs::unsupported_runpath_token_is_incomplete_not_silent_pass`, `src/deps.rs::origin_resolves_bundled_library_via_runpath`, `src/deps.rs::missing_bundled_library_is_unresolved_or_present_elsewhere` |
| Archive budget bounds | `tests/phase6.rs::truncated_tar_is_a_controlled_error_even_with_allow_incomplete`, `tests/phase6.rs::zip64_markers_are_reported_not_silently_empty`, `src/archive.rs::oversized_entry_is_a_budget_note_not_an_error`, `src/archive.rs::total_budget_stops_enumeration`, `src/archive.rs::zip_without_eocd_is_rejected`, `src/archive.rs::zip64_markers_yield_an_explicit_note_not_a_silent_empty_archive` |
| Container image analysis | `tests/phase8.rs::docker_whiteout_removes_the_lower_layer_file_from_the_final_filesystem`, `tests/phase8.rs::opaque_directory_marker_drops_every_lower_layer_member_below_it`, `tests/phase8.rs::whiteout_of_a_directory_removes_the_whole_subtree`, `tests/phase8.rs::gzip_compressed_layer_members_are_resolved`, `tests/phase8.rs::escaping_layer_member_paths_are_not_applied`, `tests/phase8.rs::later_layer_overrides_with_topmost_provenance`, `tests/phase8.rs::single_layer_violation_names_its_only_layer`, `tests/phase8.rs::multi_image_archive_analyzes_every_image_with_its_own_provenance`, `tests/phase8.rs::missing_layer_is_incomplete_not_a_silent_pass`, `tests/phase8.rs::empty_docker_manifest_is_incomplete_not_a_silent_pass`, `tests/phase8.rs::manifest_json_that_is_not_json_is_not_treated_as_a_docker_image`, `tests/phase8.rs::oci_layout_resolves_amd64_with_blob_digest_provenance`, `tests/phase8.rs::multi_layer_oci_image_resolves_whiteouts_and_overrides`, `tests/phase8.rs::oci_multi_platform_index_analyzes_amd64_only`, `tests/phase8.rs::oci_index_without_linux_amd64_is_incomplete`, `tests/phase8.rs::oci_missing_manifest_blob_is_incomplete`, `tests/phase8.rs::human_output_renders_image_layer_provenance`, `src/image.rs::whiteout_removes_the_named_lower_layer_file`, `src/image.rs::whiteout_of_a_directory_removes_the_whole_subtree`, `src/image.rs::opaque_directory_marker_removes_every_lower_layer_member_below_it`, `src/image.rs::later_layers_override_with_topmost_provenance`, `src/image.rs::missing_layer_is_unresolved_not_silently_empty`, `src/image.rs::empty_docker_manifest_is_unresolved_not_silently_empty`, `src/image.rs::layer_count_cap_is_unresolved_and_stops_early`, `src/image.rs::unsafe_layer_member_paths_are_noted_and_not_applied`, `src/image.rs::oci_blob_paths_require_a_sha256_digest` |

## Module ownership and boundaries

- `src/main.rs` process entry only.
- `src/lib.rs` crate root and public module surface.
- `src/analyze.rs` artifact-analysis orchestration: bounded archive extraction, ELF discovery, parse, inspect, scan, dependency resolution, package-kind and image detection.
- `src/image.rs` container-image resolution: docker `manifest.json` and OCI `index.json` parsing, layer enumeration, overlay whiteout/opaque resolution into the final filesystem, and layer budgets.
- `src/archive.rs` bounded streaming readers for tar, gzip, zstd, and zip plus member budgets and notes.
- `src/deps.rs` bundled `DT_NEEDED` resolution through `$ORIGIN`, `$LIB`, `${PLATFORM}`, `DT_RUNPATH`, and `DT_RPATH` with unsupported-token reporting.
- `src/package.rs` wheel and Node package declaration parsing: platform tags and PEP 600 classification, PEP 825 variant metadata with schema gating, and `package.json` platform declarations.
- `src/cli.rs` CLI parsing, artifact validation, report emission, exit-code mapping.
- `src/report.rs` human-readable report rendering.
- `src/input.rs` bounded file input, magic-byte classification, scan caps, controlled oversized/missing/malformed reads.
- `src/deadline.rs` the tool-internal wall-clock analysis budget: construction, the accepted range constants, and the `expired` check consulted at the orchestrator's existing checkpoints (per object / function / member / layer), failing closed into a non-waivable `RESOURCE_LIMIT`.
- `src/deadline.rs` the tool-internal wall-clock analysis budget: construction, the accepted range constants, and the `expired` check consulted at the orchestrator's existing checkpoints.
- `src/error.rs` controlled `AppError` values and exit codes.
- `src/elf.rs` ELF parsing plus ABI, linkage, imports, IFUNC, and declared-ISA facts.
- `src/scan.rs` bounded instruction scanning, function/startup classification, call edges, dispatch evidence.
- `src/dispatch.rs` Phase 12 bounded direct-branch dispatch-guard proof: recovered-function decode, direct-branch block graph, CPUID/XGETBV predicate matching, conjunction coverage, and alternate-entry rejection.
- `src/cpu.rs` curated x86-64 CPUID feature mapping and level model.
- `src/ehframe.rs` `.eh_frame` FDE recovery with caps and controlled malformed-input handling.
- `src/evaluate.rs` policy evaluation, findings, per-target verdicts, coverage.
- `src/model.rs` report, finding, requirement, location, and coverage contracts.
- `src/targets.rs` embedded target dataset schema, validation, lookup, and resolution, including the cited symbol inventories and the runtime-library model.
- `scripts/check.py` unified verification gate.
- `deny.toml` dependency bans, license, and source policy for the CI supply-chain check.
- `.github/workflows/nightly.yml` scheduled regression reporting for the static and runtime integration gate.
- `Cargo.toml` root package manifest plus single-package workspace and workspace lint inheritance.
- `clippy.toml` disallowed methods/types, test-only lint carve-outs, and explicit pedantic exceptions.
- `tests/`, `fixtures/`, `data/targets/`, and `spikes/` are test, fixture, dataset, and dependency-proof support; the independently pinned dependency spike is checked by `scripts/check.py`.
- `scripts/mutate_fixtures.py` and `scripts/check_malformed.py` - the seeded malformed-input gate: a deterministic adversarial corpus (git-blob seed bytes, host-independent) plus the invariant checker (exit set, no panic markers, recomputed verdict, wall-clock guard) with a committed golden-verdict file; `scripts/minimize_case.py` delta-debugs a violation to its smallest reproducer.
- `scripts/verify_dataset_provenance.py` - every embedded target profile is verified against a recorded source or marked provisional; the gate fails when a profile is neither, so an uncited ABI ceiling can never be silently trusted. It also validates every cited symbol inventory, the runtime-library whitelist, and the ceiling intersection. Verified profiles offer a compatibility verdict; provisional ones force `INCOMPLETE`.
- `data/targets/fetch_sources.py` - the documented refresh path for the committed symbol-inventory snapshots: it downloads each pinned upstream tarball, verifies its SHA-256, extracts the x86_64 inventories, and writes deterministic JSON. It is deliberately never run by `scripts/check.py`, so the gate stays offline.
- `scripts/check_action_pins.py` - every third-party GitHub Action reference in both workflows is an `owner/repo@<40-hex-sha>` with a version comment on a committed allowlist, so workflows run reviewed action code rather than mutable tags.
- `scripts/verify_qualification.py` and `fixtures/phase10/qualification/` - the real-toolchain qualification gate: committed sources plus a pinned build half (runs on Linux only, writes nothing into the repository), and a comparison half that checks exit code, verdict, required/forbidden findings, structural finding fields, function recovery, and provenance (toolchain records, per-fixture flags, sha256 cross-check) against hand-authored expectations whose facts are toolchain/dataset properties, never abigate output. Wired as the release-blocking `qualification` CI job.
- `spikes/ruzstd-bench` — the Phase 10 ruzstd decode benchmark: measures the production streaming-decode call shape under the byte budget, records numbers in `spikes/ruzstd-bench/BENCHMARKS.md`, and pins the budget and corruption semantics in tests. It is a measurement tool, not production code, and is not part of the unified gate.
- `spikes/perf-bench` — the Phase 10 std-only performance harness: times in-process analyze + evaluate over the committed fixture corpus, proves the wall-clock deadline's checkpoint overhead is unmeasurable at the median per-case ratio, and compares against a committed baseline at a 1.5x tolerance for the nightly run. Manual and nightly only; wall-clock assertions are deliberately kept out of the per-PR gate because shared runners make them flaky.

## Rust API ownership

The supported external compatibility surface is the `abigate` CLI. The crate is unpublished (`publish = false`) and its public Rust modules are alpha implementation surfaces for tests and internal orchestration, not a stable external API.

| Rust surface | Owner | External contract status |
|---|---|---|
| `abigate` compiled binary | `src/main.rs` plus `src/cli.rs` | Supported; capability rows above define the observable behavior. |
| `abigate::cli::run` and `abigate::cli::run_with` | `src/cli.rs` | Internal/library entry used by the binary; no separate API compatibility promise yet. Proof remains the compiled-CLI rows. |
| Public modules in `src/lib.rs` | Their documented module owners above | Alpha implementation surface; may change before a documented Rust API contract exists. |
| `spikes/dependency-spike` | Dependency-proof support tool | Not part of the supported product surface; independently locked and checked by `scripts/check.py`. |

Boundaries:

- `analyze.rs` orchestrates the current artifact pipeline. It is the only caller that sequences parse, inspect, and scan.
- `elf.rs` does not invoke instruction scanning; it returns facts and the caller decides whether to scan.
- `evaluate.rs` consumes contracts and analyzed artifacts; it does not parse artifacts itself.
- `cli.rs` and `report.rs` are interface/output layers; they do not implement analysis.
- `model.rs` and `targets.rs` are shared contracts/data and must not import feature internals.
- Feature modules may use `error.rs` and bounded input contracts, but must not orchestrate other feature modules.

## Contracts

- `docs/phase-0/analysis-contract.md` authoritative analysis semantics.
- `docs/phase-0/output-contract.md` authoritative CLI/output/JSON contract, including not-yet-implemented future outputs.
- `docs/phase-0/target-model.md` authoritative target model.

## Domain-sensitive rules

- Keep `Verdict`, `FindingClass`, and report schema stable unless a contract change is documented.
- Findings must include artifact path, object path, evidence, requirement when applicable, and affected target IDs.
- Waived findings remain visible; waivers must be narrow and auditable.
- CPU analysis must distinguish declared, observed, and effective unguarded requirements.
- Ordinary unguarded instructions are reported as "may fault if executed"; only startup-reachable unsupported instructions get the stronger wording.
- Handle `GLIBC_PRIVATE` separately from normal `GLIBC` version lookup.
- Do not evaluate musl targets with glibc symbol-version sets.
- Avoid `unwrap`/`expect` on untrusted input paths; return `AppError` with exit code 2.
- Production paths must not use panicking indexing, `panic!`, `unwrap`, `expect`, non-dropped futures, or locks held across await; internal invariant failures return controlled `AppError` values.
- Pedantic lint policy allows only `missing_errors_doc`, `struct_excessive_bools`, and `too_many_lines`; all other pedantic lints are denied through the unified `-D warnings` gate.
- Keep stdout clean: human output or JSON only; diagnostics go to stderr.

## Tests and verification coverage

- `tests/cli.rs`: CLI exit codes, output formats, JSON file output, target deduplication, byte-identical JSON, missing/unknown-target diagnostics, invalid `--format` diagnostics, and help/version lifecycle output.
- `tests/phase9.rs`: policy discovery and CWD-only search, `--policy`/`--no-policy` precedence and conflict, policy-supplied target and format defaults, narrow waivers and scoped acknowledgments with their exit-code semantics, target-scoped waivers partitioning a finding without hiding other targets' violations, unused-entry reporting and `--strict-waivers`, the invalid policy corpus, SARIF structure/levels/locations/determinism, and HTML self-containment/escaping/parity.
- `tests/phase10.rs`: the wall-clock analysis deadline - zero-budget stop with a non-waivable `RESOURCE_LIMIT` and `INCOMPLETE`, in-budget runs unchanged, budget range validation, waiver rejection for the uncertainty class, the never-partial-pass property under a live budget, and human/JSON visibility.
- `scripts/mutate_fixtures.py` / `scripts/check_malformed.py`: the seeded adversarial corpus and its invariant checker, including the golden-verdict rule that turns an INCOMPLETE-to-PASS change into a reviewable diff; the corpus is byte-identical on every host because seeds are git-blob bytes.
- `docs/phase-10/README.md` and `docs/phase-10/qualification.md`: the Phase 10 narrative, the qualification matrix with the toolchain fact behind each expectation, the runner/product findings (CET/IBT — since corrected to a non-requirement in `src/cpu.rs`, toolchain-default ISA, static-glibc pollution, missing GNU ISA property), and the drift policy.
- `scripts/check_policy_parity.py`: differential check that accepted `fixtures/phase9` policies parse to the same structure under the Rust parser and Python's `tomllib` (requires Python 3.11+), and that rejected policies are rejected.
- `scripts/verify_dataset_provenance.py`: every embedded target profile is verified against a recorded source or marked provisional; the gate fails when a profile is neither, so an uncited ABI ceiling can never be silently trusted. Verified profiles offer a compatibility verdict; provisional ones force `INCOMPLETE`.
- `scripts/check_action_pins.py`: every third-party GitHub Action reference in both workflows is an `owner/repo@<40-hex-sha>` with a version comment on a committed allowlist, so workflows run reviewed action code rather than mutable tags.
- `tests/phase2.rs`: raw-ELF ABI, loader and versioned-symbol checks, unsupported architecture, bounded/malformed input, and `--require-static`.
- `tests/phase3.rs`: observed instruction requirements, CPUID mapping, the CET IBT NOP semantics (`endbr64`/`endbr32` impose no requirement and do not mask a real one), and scan limits.
- `tests/phase4.rs`: function recovery, startup classification, and malformed unwind data.
- `tests/phase5.rs`: call edges, transitive startup reachability, and conservative dispatch findings.
- `tests/phase12.rs`: the bounded dispatch-guard proof in both directions, plus `src/dispatch.rs` unit tests.
- `tests/property_parsing.rs`: bounded property tests for bounded reads, `.eh_frame` recovery, and artifact analysis.
- `fixtures/phase2/` raw ELF fixtures.
- `fixtures/phase3/` linear-scan fixtures.
- `fixtures/phase4/` recovery/startup fixtures.
- `fixtures/phase5/` call-edge and dispatch fixtures.
- `fixtures/phase6/` ELF members plus tar/tar.gz/tar.zst/zip archive fixtures; regenerate with `python fixtures/phase6/make_archive_fixtures.py` (the `.tar.zst` member uses the locked `fixtures/phase6/zstdpack` pure-Rust packer).
- `tests/phase6.rs`: archive input, nested-object provenance, `$ORIGIN` resolution, budgets, and determinism.
- `fixtures/phase7/` wheel and Node package fixtures plus their ELF members; regenerate with `python fixtures/phase7/make_package_fixtures.py`.
- `tests/phase7.rs`: package detection, wheel tag consistency, PEP 825 variant checks, Node declarations, and determinism.
- `fixtures/phase8/` docker save and OCI image-layout fixtures plus their ELF members; regenerate with `python fixtures/phase8/make_image_fixtures.py`.
- `tests/phase8.rs`: image detection, whiteout and opaque-directory resolution, layer override provenance, multi-image and multi-platform behavior, missing layer/blob handling, non-image manifests, and determinism.
- Regenerate fixtures with the committed `python fixtures/phaseN/make_elf_fixtures.py` scripts; commit generated `.elf` files that tests depend on.

## Not implemented yet

- AArch64 and Go `.gopclntab`
- `GLIBCXX`/`CXXABI` and musl symbol inventories
- stable public Rust library API and semantic-version guarantees
