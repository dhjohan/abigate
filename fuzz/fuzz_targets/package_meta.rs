#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = abigate::package::parse_wheel_tags_file(data);
    let _ = abigate::package::parse_variant_json(data);
    let _ = abigate::package::parse_node_package_json(data);
});
