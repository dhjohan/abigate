#![no_main]

use abigate::input::{self, InputFormat};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let format = input::classify(data);
    match format {
        InputFormat::Tar | InputFormat::TarGz | InputFormat::TarZst | InputFormat::Zip => {
            let _ = abigate::archive::extract(data, format, "fuzz-input");
        }
        InputFormat::RawElf | InputFormat::Unsupported => {}
    }
});
