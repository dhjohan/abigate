use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::{AppError, Result};

/// Raw-file inputs only in the current phases; archives are added later. The
/// limit is intentionally explicit so untrusted inputs cannot force unbounded
/// reads.
pub const MAX_RAW_INPUT_BYTES: u64 = 1 << 30;

/// Phase 3 instruction-scan caps. Executable sections are decoded linearly
/// under these explicit bounds; exceeding them is a reported `RESOURCE_LIMIT`,
/// never a panic or an unbounded loop.
pub const MAX_DECODE_BYTES: u64 = 64 << 20;
pub const MAX_INSTRUCTIONS: u64 = 2_000_000;
pub const MAX_EVIDENCE_SAMPLES: usize = 8;
pub const MAX_FUNCTIONS: u64 = 1_000_000;
pub const MAX_CALL_EDGES: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputFormat {
    RawElf,
    Unsupported,
}

impl InputFormat {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            InputFormat::RawElf => "raw-elf",
            InputFormat::Unsupported => "unsupported",
        }
    }
}

#[must_use]
pub fn classify(bytes: &[u8]) -> InputFormat {
    if bytes.starts_with(b"\x7fELF") {
        InputFormat::RawElf
    } else {
        InputFormat::Unsupported
    }
}

pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if metadata.len() > limit {
        return Err(AppError::Input(format!(
            "artifact is larger than the Phase 2 raw-input limit ({limit} bytes): {}",
            path.display()
        )));
    }
    let bounded_limit = limit
        .checked_add(1)
        .ok_or_else(|| AppError::Input(format!("input limit {limit} cannot be bounded")))?;
    let mut bytes = Vec::new();
    file.take(bounded_limit)
        .read_to_end(&mut bytes)
        .map_err(AppError::Io)?;
    if bytes.len() as u64 > limit {
        return Err(AppError::Input(format!(
            "artifact is larger than the Phase 2 raw-input limit ({limit} bytes): {}",
            path.display()
        )));
    }
    Ok(bytes)
}

pub fn read_input(path: &Path) -> Result<(Vec<u8>, InputFormat)> {
    let bytes = read_bounded(path, MAX_RAW_INPUT_BYTES)?;
    let format = classify(&bytes);
    Ok((bytes, format))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("abigate-input-{}-{name}", std::process::id()))
    }

    fn write_fixture(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = temp_path(name);
        std::fs::write(&path, bytes).expect("write temporary input");
        path
    }

    fn cleanup(path: &Path) {
        if path.exists() {
            std::fs::remove_file(path).expect("remove temporary input");
        }
    }

    #[test]
    fn read_bounded_accepts_empty_input_at_zero_limit() {
        let path = write_fixture("empty", b"");
        let bytes = read_bounded(&path, 0).expect("empty input is allowed");
        assert_eq!(bytes, [] as [u8; 0]);
        cleanup(&path);
    }

    #[test]
    fn read_bounded_accepts_input_at_exact_limit() {
        let path = write_fixture("exact", b"abcdef");
        let bytes = read_bounded(&path, 6).expect("exact limit is allowed");
        assert_eq!(bytes, b"abcdef");
        cleanup(&path);
    }

    #[test]
    fn read_bounded_rejects_input_above_limit() {
        let path = write_fixture("above", b"abcdefg");
        let error = read_bounded(&path, 6).expect_err("above limit is rejected");
        let message = error.to_string();
        assert!(
            message.contains("larger than"),
            "unexpected error: {message}"
        );
        assert_eq!(error.exit_code(), 2);
        cleanup(&path);
    }

    #[test]
    fn read_bounded_missing_file_is_io_error() {
        let path = temp_path("missing");
        cleanup(&path);
        let error = read_bounded(&path, 16).expect_err("missing file is rejected");
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn read_bounded_rejects_limit_that_cannot_be_bounded() {
        let path = write_fixture("max-limit", b"");
        let error =
            read_bounded(&path, u64::MAX).expect_err("unbounded limit is rejected before reading");
        assert!(error.to_string().contains("cannot be bounded"));
        cleanup(&path);
    }
}
