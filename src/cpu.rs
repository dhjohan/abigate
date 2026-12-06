//! Curated x86-64 CPU feature model.
//!
//! The dataset (`data/targets/build_dataset.py`) is the authoritative source
//! for level feature sets; the tables below are kept in sync with it. iced-x86
//! `CpuidFeature` values are mapped into that vocabulary by hand: per
//! `docs/phase-0/dependency-decisions.md`, `cpuid_features()` alone is not
//! sufficient for final verdicts. Any `CpuidFeature` outside the curated
//! mapping is preserved as a raw name and surfaced as `ANALYSIS_LIMIT`, never
//! silently dropped. Two named categories instead map to nothing because
//! neither imposes a CPU requirement: `BASELINE_IGNORED` (features present on
//! every x86-64 CPU) and `NO_REQUIREMENT_FEATURES` (features whose only
//! instructions are documented NOPs on CPUs that lack them).

use std::collections::BTreeSet;

use iced_x86::{CpuidFeature, Mnemonic};

/// Feature sets per x86-64 level, kept in sync with
/// `data/targets/build_dataset.py`.
#[must_use]
pub fn x86_64_feature_set(level: &str) -> BTreeSet<String> {
    let v1 = ["cmov", "cx8", "fxsr", "mmx", "sse", "sse2"];
    let v2 = [
        "cx16", "lahf_lm", "popcnt", "sse3", "sse4_1", "sse4_2", "ssse3",
    ];
    let v3 = [
        "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "lzcnt", "movbe", "osxsave", "xsave",
    ];
    let v4 = ["avx512bw", "avx512cd", "avx512dq", "avx512f", "avx512vl"];
    match level {
        "x86-64-v1" => v1.iter().map(std::string::ToString::to_string).collect(),
        "x86-64-v2" => v1
            .iter()
            .chain(v2.iter())
            .map(std::string::ToString::to_string)
            .collect(),
        "x86-64-v3" => v1
            .iter()
            .chain(v2.iter())
            .chain(v3.iter())
            .map(std::string::ToString::to_string)
            .collect(),
        "x86-64-v4" => v1
            .iter()
            .chain(v2.iter())
            .chain(v3.iter())
            .chain(v4.iter())
            .map(std::string::ToString::to_string)
            .collect(),
        _ => BTreeSet::new(),
    }
}

/// Levels in increasing order of features.
pub const X86_64_LEVELS: [&str; 4] = ["x86-64-v1", "x86-64-v2", "x86-64-v3", "x86-64-v4"];

/// Lowest level whose feature set contains all of `features`, or `None` when
/// the features exceed even x86-64-v4 (or are unknown to the level model).
#[must_use]
pub fn observed_level_for(features: &BTreeSet<String>) -> Option<&'static str> {
    X86_64_LEVELS
        .iter()
        .copied()
        .find(|level| x86_64_feature_set(level).is_superset(features))
}

/// Features present on every x86-64 CPU; they carry no compatibility
/// requirement and are mapped to nothing. This covers the legacy 8086–486
/// feature flags iced-x86 reports for old instructions such as `inc`.
const BASELINE_IGNORED: &[CpuidFeature] = &[
    CpuidFeature::X64,
    CpuidFeature::INTEL8086,
    CpuidFeature::INTEL8086_ONLY,
    CpuidFeature::INTEL186,
    CpuidFeature::INTEL286,
    CpuidFeature::INTEL286_ONLY,
    CpuidFeature::INTEL386,
    CpuidFeature::INTEL386_ONLY,
    CpuidFeature::INTEL386_A0_ONLY,
    CpuidFeature::INTEL486,
    CpuidFeature::INTEL486_A_ONLY,
    CpuidFeature::UMOV,
    CpuidFeature::FPU,
    CpuidFeature::FPU287,
    CpuidFeature::FPU287XL_ONLY,
    CpuidFeature::FPU387,
    CpuidFeature::FPU387SL_ONLY,
    CpuidFeature::CPUID,
    CpuidFeature::MSR,
    CpuidFeature::TSC,
    CpuidFeature::SYSCALL,
    CpuidFeature::SEP,
    CpuidFeature::CLFSH,
    CpuidFeature::MULTIBYTENOP,
    CpuidFeature::PAUSE,
];

/// Features that impose no CPU requirement even on CPUs that lack them: a
/// reasoned classification, not a general suppression. A feature belongs here
/// only when iced-x86 reports it *exclusively* for instructions that are
/// documented NOPs when the feature is not enforced, so an artifact containing
/// them runs on a CPU without the feature and requires nothing new. `CET_IBT`
/// is the first member: iced-x86 maps only `endbr64` and `endbr32` to it, and
/// both are NOPs unless CET IBT is enabled. `CET_SS` (shadow stack) is
/// deliberately absent — its instructions (`WRSSD`, `RDSSP*`, `INCSSP*`,
/// `CLRSSBSY`) are real requirements, not NOP-encoded markers, so it stays
/// unmapped and reports `ANALYSIS_LIMIT`.
const NO_REQUIREMENT_FEATURES: &[CpuidFeature] = &[CpuidFeature::CET_IBT];

/// Map one iced-x86 CPUID feature into the dataset feature vocabulary.
/// Returns `Some(feature_name)` for curated features, `None` for features that
/// carry no CPU requirement (`BASELINE_IGNORED`, `NO_REQUIREMENT_FEATURES`),
/// and leaves unmapped features to the caller via `unmapped`.
fn map_feature(feature: CpuidFeature, mapped: &mut BTreeSet<String>, unmapped: &mut Vec<String>) {
    let name = match feature {
        CpuidFeature::CMOV => Some("cmov"),
        CpuidFeature::CX8 => Some("cx8"),
        CpuidFeature::FXSR => Some("fxsr"),
        CpuidFeature::MMX => Some("mmx"),
        CpuidFeature::SSE => Some("sse"),
        CpuidFeature::SSE2 => Some("sse2"),
        CpuidFeature::CMPXCHG16B => Some("cx16"),
        CpuidFeature::POPCNT => Some("popcnt"),
        CpuidFeature::SSE3 => Some("sse3"),
        CpuidFeature::SSE4_1 => Some("sse4_1"),
        CpuidFeature::SSE4_2 => Some("sse4_2"),
        CpuidFeature::SSSE3 => Some("ssse3"),
        CpuidFeature::AVX => Some("avx"),
        CpuidFeature::AVX2 => Some("avx2"),
        CpuidFeature::BMI1 => Some("bmi1"),
        CpuidFeature::BMI2 => Some("bmi2"),
        CpuidFeature::F16C => Some("f16c"),
        CpuidFeature::FMA => Some("fma"),
        CpuidFeature::LZCNT => Some("lzcnt"),
        CpuidFeature::MOVBE => Some("movbe"),
        CpuidFeature::XSAVE => Some("xsave"),
        CpuidFeature::AVX512F => Some("avx512f"),
        CpuidFeature::AVX512BW => Some("avx512bw"),
        CpuidFeature::AVX512CD => Some("avx512cd"),
        CpuidFeature::AVX512DQ => Some("avx512dq"),
        CpuidFeature::AVX512VL => Some("avx512vl"),
        _ if BASELINE_IGNORED.contains(&feature) || NO_REQUIREMENT_FEATURES.contains(&feature) => {
            None
        }
        _ => {
            unmapped.push(format!("{feature:?}").to_lowercase());
            return;
        }
    };
    if let Some(name) = name {
        mapped.insert(name.to_string());
    }
}

/// Map the CPUID features of one decoded instruction into the dataset
/// vocabulary. Unmapped features are preserved raw in `unmapped` so the
/// evaluator can report `ANALYSIS_LIMIT` instead of silently dropping them.
pub fn map_cpuid_features(
    features: &[CpuidFeature],
    mapped: &mut BTreeSet<String>,
    unmapped: &mut Vec<String>,
) {
    for feature in features {
        map_feature(*feature, mapped, unmapped);
    }
}

/// Map one decoded instruction mnemonic into the dataset vocabulary.
///
/// Some dataset features have no `CpuidFeature` counterpart in iced-x86:
/// `lahf_lm` is implied by `LAHF`/`SAHF` in 64-bit mode, and `osxsave` is
/// implied by `XGETBV`, which faults unless the OS enabled `XSAVE` state.
pub fn map_mnemonic_features(mnemonic: Mnemonic, mapped: &mut BTreeSet<String>) {
    let name = match mnemonic {
        Mnemonic::Lahf | Mnemonic::Sahf => Some("lahf_lm"),
        Mnemonic::Xgetbv => Some("osxsave"),
        _ => None,
    };
    if let Some(name) = name {
        mapped.insert(name.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Code, Decoder, DecoderOptions, Instruction};

    /// Decode the first instruction from `bytes` at a fixed IP so instruction
    /// level tests assert on real decodes, not on hand-typed feature lists.
    fn decode_first(bytes: &[u8]) -> Instruction {
        let mut decoder = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE);
        let mut instruction = Instruction::default();
        decoder.decode_out(&mut instruction);
        instruction
    }

    #[test]
    fn cet_ibt_endbr_markers_impose_no_cpu_requirement() {
        // endbr64 (F3 0F 1E FA) and endbr32 (F3 0F 1E FB) are the only
        // instructions iced-x86 maps to CET_IBT; both are documented NOPs on a
        // CPU without CET IBT, so neither maps to a level feature nor enters the
        // unmapped set that would surface as ANALYSIS_LIMIT.
        for (bytes, expected) in [
            (&[0xF3u8, 0x0F, 0x1E, 0xFA][..], Code::Endbr64),
            (&[0xF3, 0x0F, 0x1E, 0xFB][..], Code::Endbr32),
        ] {
            let instruction = decode_first(bytes);
            assert_eq!(instruction.code(), expected);
            assert!(
                instruction
                    .cpuid_features()
                    .contains(&CpuidFeature::CET_IBT),
                "{expected:?} must carry CET_IBT"
            );
            let mut mapped = BTreeSet::new();
            let mut unmapped = Vec::new();
            map_cpuid_features(instruction.cpuid_features(), &mut mapped, &mut unmapped);
            assert!(
                mapped.is_empty(),
                "{expected:?} must not add a level feature"
            );
            assert!(
                unmapped.is_empty(),
                "{expected:?} must not enter the unmapped set"
            );
        }
    }

    #[test]
    fn cet_shadow_stack_instructions_stay_unmapped() {
        // CET_SS is not a NOP-encoded marker: WRSSD/RDSSPD/INCSSPD/CLRSSBSY are
        // real shadow-stack instructions, so each must remain in the unmapped
        // set and surface as ANALYSIS_LIMIT. The CET_IBT decision must not leak
        // into CET_SS.
        let cases: [(&[u8], Code); 4] = [
            (&[0x0F, 0x38, 0xF6, 0x00], Code::Wrssd_m32_r32),
            (&[0xF3, 0x0F, 0x1E, 0xC8], Code::Rdsspd_r32),
            (&[0xF3, 0x0F, 0xAE, 0xE8], Code::Incsspd_r32),
            (&[0xF3, 0x0F, 0xAE, 0x30], Code::Clrssbsy_m64),
        ];
        for (bytes, expected) in cases {
            let instruction = decode_first(bytes);
            assert_eq!(instruction.code(), expected);
            assert!(
                instruction.cpuid_features().contains(&CpuidFeature::CET_SS),
                "{expected:?} must carry CET_SS"
            );
            let mut mapped = BTreeSet::new();
            let mut unmapped = Vec::new();
            map_cpuid_features(instruction.cpuid_features(), &mut mapped, &mut unmapped);
            assert!(mapped.is_empty());
            assert_eq!(
                unmapped,
                vec!["cet_ss".to_string()],
                "{expected:?} must stay unmapped as cet_ss"
            );
        }
    }

    #[test]
    fn ignoring_cet_ibt_does_not_mask_a_real_unmapped_feature() {
        // endbr64 (ignored CET_IBT) alongside rdtscp (a genuine unmapped
        // feature): the ignored marker must not suppress the real requirement,
        // so rdtscp still surfaces the way it always has.
        let endbr = decode_first(&[0xF3, 0x0F, 0x1E, 0xFA]);
        let rdtscp = decode_first(&[0x0F, 0x01, 0xF9]);
        assert_eq!(rdtscp.code(), Code::Rdtscp);
        let mut features = endbr.cpuid_features().to_vec();
        features.extend_from_slice(rdtscp.cpuid_features());
        let mut mapped = BTreeSet::new();
        let mut unmapped = Vec::new();
        map_cpuid_features(&features, &mut mapped, &mut unmapped);
        assert!(mapped.is_empty());
        assert_eq!(unmapped, vec!["rdtscp".to_string()]);
    }

    #[test]
    fn avx2_maps_into_dataset_vocabulary() {
        let mut mapped = BTreeSet::new();
        let mut unmapped = Vec::new();
        map_cpuid_features(
            &[CpuidFeature::AVX, CpuidFeature::AVX2],
            &mut mapped,
            &mut unmapped,
        );
        assert!(mapped.contains("avx"));
        assert!(mapped.contains("avx2"));
        assert_eq!(unmapped, [] as [std::string::String; 0]);
    }

    #[test]
    fn unmapped_features_are_preserved_raw() {
        let mut mapped = BTreeSet::new();
        let mut unmapped = Vec::new();
        map_cpuid_features(&[CpuidFeature::AMX_TILE], &mut mapped, &mut unmapped);
        assert!(mapped.is_empty());
        assert_eq!(unmapped, vec!["amx_tile".to_string()]);
    }

    #[test]
    fn rdtscp_is_not_treated_as_baseline() {
        // RDTSCP is CPUID.80000001H:EDX.RDTSCP[bit 27], not universal on x86-64
        // (pre-Nehalem Intel, older AMD). It must surface as unmapped, never be
        // silently ignored.
        let mut mapped = BTreeSet::new();
        let mut unmapped = Vec::new();
        map_cpuid_features(&[CpuidFeature::RDTSCP], &mut mapped, &mut unmapped);
        assert!(mapped.is_empty());
        assert_eq!(unmapped, vec!["rdtscp".to_string()]);
    }

    #[test]
    fn baseline_features_carry_no_requirement() {
        let mut mapped = BTreeSet::new();
        let mut unmapped = Vec::new();
        map_cpuid_features(
            &[CpuidFeature::X64, CpuidFeature::TSC],
            &mut mapped,
            &mut unmapped,
        );
        assert!(mapped.is_empty());
        assert_eq!(unmapped, [] as [std::string::String; 0]);
    }

    #[test]
    fn observed_level_is_the_lowest_sufficient_level() {
        let sse2: BTreeSet<String> = ["sse2"]
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        assert_eq!(observed_level_for(&sse2), Some("x86-64-v1"));

        let avx2: BTreeSet<String> = ["avx", "avx2"]
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        assert_eq!(observed_level_for(&avx2), Some("x86-64-v3"));

        let avx512: BTreeSet<String> = ["avx512f", "avx512vl"]
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        assert_eq!(observed_level_for(&avx512), Some("x86-64-v4"));

        let unknown: BTreeSet<String> = ["amx_tile"]
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        assert_eq!(observed_level_for(&unknown), None);
    }

    #[test]
    fn level_sets_are_nested() {
        for pair in X86_64_LEVELS.windows(2) {
            let lower = x86_64_feature_set(pair[0]);
            let higher = x86_64_feature_set(pair[1]);
            assert!(
                higher.is_superset(&lower),
                "{} must nest in {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn feature_sets_match_embedded_dataset() {
        let dataset = crate::targets::Dataset::embedded().unwrap();
        for level in X86_64_LEVELS {
            let baseline = dataset
                .find_cpu("x86_64", level)
                .unwrap_or_else(|| panic!("dataset is missing {level}"));
            assert_eq!(
                x86_64_feature_set(level),
                baseline.features,
                "{level} drifted from the embedded dataset"
            );
        }
    }

    #[test]
    fn lahf_and_sahf_map_to_lahf_lm() {
        let mut mapped = BTreeSet::new();
        map_mnemonic_features(Mnemonic::Lahf, &mut mapped);
        map_mnemonic_features(Mnemonic::Sahf, &mut mapped);
        assert_eq!(mapped, ["lahf_lm".to_string()].into_iter().collect());
    }

    #[test]
    fn xgetbv_maps_to_osxsave() {
        let mut mapped = BTreeSet::new();
        map_mnemonic_features(Mnemonic::Xgetbv, &mut mapped);
        assert_eq!(mapped, ["osxsave".to_string()].into_iter().collect());
    }

    #[test]
    fn unrelated_mnemonics_map_to_nothing() {
        let mut mapped = BTreeSet::new();
        map_mnemonic_features(Mnemonic::Ret, &mut mapped);
        map_mnemonic_features(Mnemonic::Nop, &mut mapped);
        assert!(mapped.is_empty());
    }

    #[test]
    fn curated_mapping_covers_the_dataset_feature_vocabulary() {
        let mut covered: BTreeSet<String> = BTreeSet::new();
        for feature in CpuidFeature::values() {
            let mut mapped = BTreeSet::new();
            let mut unmapped = Vec::new();
            map_cpuid_features(&[feature], &mut mapped, &mut unmapped);
            covered.extend(mapped);
        }
        for mnemonic in Mnemonic::values() {
            let mut mapped = BTreeSet::new();
            map_mnemonic_features(mnemonic, &mut mapped);
            covered.extend(mapped);
        }
        let dataset = crate::targets::Dataset::embedded().unwrap();
        let baseline = dataset
            .find_cpu("x86_64", "x86-64-v4")
            .unwrap_or_else(|| panic!("dataset is missing x86-64-v4"));
        for feature in &baseline.features {
            assert!(
                covered.contains(feature),
                "dataset feature {feature} is not reachable from the curated mapping"
            );
        }
    }
}
