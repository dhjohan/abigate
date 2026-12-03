use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use ruzstd::encoding::{compress_to_vec, CompressionLevel};

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let (source, target) = match args.as_slice() {
        [_program, source, target] => (PathBuf::from(source), PathBuf::from(target)),
        _ => return Err("usage: zstdpack <input-file> <output-file>".to_string()),
    };
    let data = fs::read(&source).map_err(|error| format!("read {}: {error}", source.display()))?;
    let packed = compress_to_vec(data.as_slice(), CompressionLevel::Fastest);
    fs::write(&target, packed).map_err(|error| format!("write {}: {error}", target.display()))?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("zstdpack: {message}");
            ExitCode::FAILURE
        }
    }
}
