#![no_main]

use std::path::Path;

use abigate::deadline::Deadline;
use abigate::input::{self, InputFormat};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let format = input::classify(data);
    if format == InputFormat::Unsupported {
        return;
    }
    let _ = abigate::analyze::analyze(Path::new("fuzz-input"), data, format, Deadline::disabled());
});
