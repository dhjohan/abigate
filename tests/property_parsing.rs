use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use abigate::analyze;
use abigate::deadline::Deadline;
use abigate::ehframe;
use abigate::input::{self, InputFormat, MAX_FUNCTIONS};
use proptest::prelude::*;

static NEXT_CASE: AtomicUsize = AtomicUsize::new(0);

fn case_path(label: &str) -> PathBuf {
    let index = NEXT_CASE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "abigate-property-{}-{}-{label}.bin",
        std::process::id(),
        index
    ))
}

fn write_case(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write property case");
}

fn cleanup_case(path: &Path) {
    let _ = fs::remove_file(path);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn read_bounded_preserves_in_limit_bytes_and_rejects_above_limit(
        body in prop::collection::vec(any::<u8>(), 0..=64),
    ) {
        let path = case_path("read-bounded");
        write_case(&path, &body);
        let expected_len = body.len();

        let expected_limit = u64::try_from(expected_len).expect("case length fits u64");
        let exact_result = input::read_bounded(&path, expected_limit);
        match exact_result {
            Ok(actual) => prop_assert_eq!(actual, body),
            Err(error) => {
                cleanup_case(&path);
                prop_assert!(
                    false,
                    "read_bounded rejected in-limit input: {}",
                    error
                );
            }
        }

        if expected_len > 0 {
            let below_limit = u64::try_from(expected_len - 1).expect("nonzero case length fits u64");
            prop_assert!(
                input::read_bounded(&path, below_limit).is_err(),
                "read_bounded must reject input above the explicit limit"
            );
        }

        cleanup_case(&path);
    }

    #[test]
    fn fde_ranges_bound_randomized_input_without_panicking(
        data in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        if let Ok((ranges, _truncated)) = ehframe::fde_ranges(&data) {
            let range_count = u64::try_from(ranges.len()).expect("range count fits u64");
            prop_assert!(
                range_count <= MAX_FUNCTIONS,
                "FDE recovery exceeded the configured function cap"
            );
            prop_assert!(
                ranges.iter().all(|(start, end)| end >= start),
                "FDE ranges must not produce an end before their start"
            );
        }
    }

    #[test]
    fn analyze_bounded_bytes_never_panics(
        data in prop::collection::vec(any::<u8>(), 0..=1024),
    ) {
        let path = case_path("analyze");
        write_case(&path, &data);

        if let Ok(artifact) = analyze::analyze(&path, &data, InputFormat::RawElf, Deadline::disabled()) {
            prop_assert_eq!(artifact.format, InputFormat::RawElf.as_str());
        }

        if let Ok(artifact) =
            analyze::analyze(&path, &data, InputFormat::Unsupported, Deadline::disabled())
        {
            prop_assert_eq!(artifact.format, InputFormat::Unsupported.as_str());
        }

        cleanup_case(&path);
    }
}
