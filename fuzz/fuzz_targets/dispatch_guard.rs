#![no_main]

use libfuzzer_sys::fuzz_target;

use abigate::deadline::Deadline;
use abigate::dispatch::{prove_guard, GuardContext, GuardUnit};
use std::collections::BTreeSet;

fuzz_target!(|data: &[u8]| {
    // The bytes are one function's code. A wrong-length or unframed input must
    // not panic, must not hang, and must never produce a proof for bytes that
    // are not a decodable guarded function.
    let unit = GuardUnit {
        data,
        base_ip: 0x1000,
        function: None,
    };
    let starts: BTreeSet<u64> = BTreeSet::new();
    let deadline = Deadline::disabled();
    let context = GuardContext {
        call_edges: &[],
        function_starts: &starts,
        indirect_edges: 0,
        deadline: &deadline,
    };
    let proof = prove_guard(&unit, &context);
    if proof.is_some() {
        // A proof must always name a bounded, in-range region inside the unit.
        let proven = proof.expect("checked");
        for (start, end) in proven.guarded_ranges {
            assert!(end > start, "guarded range must be non-empty");
            assert!(end <= 0x1000 + data.len() as u64, "guarded range inside the function");
        }
        assert!(!proven.covered_features.is_empty(), "a proof proves features");
    }
});