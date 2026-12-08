use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::{AppError, Result};

/// Raw-file and archive inputs share one explicit file-size limit so untrusted
/// inputs cannot force unbounded reads.
pub const MAX_RAW_INPUT_BYTES: u64 = 1 << 30;

/// Archive inputs use the same explicit file-size cap; decompressed payloads
/// are bounded separately so a compression bomb cannot expand without bound.
pub const MAX_ARCHIVE_INPUT_BYTES: u64 = 1 << 30;
pub const MAX_ARCHIVE_ENTRIES: usize = 65_536;
pub const MAX_ARCHIVE_ENTRY_BYTES: u64 = 64 << 20;
pub const MAX_ARCHIVE_TOTAL_BYTES: u64 = 256 << 20;

/// Phase 8 image bounds. A container image archive carries one nested tar per
/// layer, so the layer count and the accumulated final-filesystem size are
/// capped separately from the outer archive budget; exceeding either is a
/// reported `RESOURCE_LIMIT`, never an unbounded walk.
pub const MAX_IMAGE_LAYERS: usize = 1_024;
pub const MAX_IMAGE_TOTAL_BYTES: u64 = 512 << 20;

/// Phase 8 aggregate image bounds. A malformed manifest may reference the same
/// layer repeatedly, so resource caps must bound all resolved images and the
/// retained final filesystem, not one image only.
pub const MAX_IMAGE_COUNT: usize = 64;
pub const MAX_IMAGE_FILES: usize = 65_536;
pub const MAX_IMAGE_NOTES: usize = 4_096;
pub const MAX_IMAGE_OVERLAY_WORK: u64 = 16_000_000;

/// Phase 3 instruction-scan caps. Executable sections are decoded linearly
/// under these explicit bounds; exceeding them is a reported `RESOURCE_LIMIT`,
/// never a panic or an unbounded loop.
pub const MAX_DECODE_BYTES: u64 = 64 << 20;
pub const MAX_INSTRUCTIONS: u64 = 2_000_000;
pub const MAX_EVIDENCE_SAMPLES: usize = 8;
pub const MAX_FUNCTIONS: u64 = 1_000_000;
pub const MAX_CALL_EDGES: u64 = 1_000_000;

/// Phase 12 dispatch-guard proof bounds. A guard proof re-decodes one
/// recovered function and walks its direct-branch graph, so both the function
/// size and the derived block count are capped: exceeding either bound means
/// no proof for that function, which keeps the site `UNKNOWN_DISPATCH` instead
/// of an unbounded walk. `MAX_PREDICATE_WINDOW` bounds how far a CPUID or
/// XGETBV result may travel before its conditional-branch predicate, and
/// `MAX_GUARD_PREDICATES` bounds how many predicates one proof may conjoin.
pub const MAX_GUARD_BYTES: u64 = 64 << 10;
pub const MAX_GUARD_INSTRUCTIONS: u64 = 4_096;
pub const MAX_GUARD_BLOCKS: usize = 512;
pub const MAX_PREDICATE_WINDOW: u64 = 24;
pub const MAX_GUARD_PREDICATES: usize = 3;
pub const MAX_GUARD_HYPOTHESES: u64 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputFormat {
    RawElf,
    Tar,
    TarGz,
    TarZst,
    Zip,
    Unsupported,
}

impl InputFormat {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            InputFormat::RawElf => "raw-elf",
            InputFormat::Tar => "tar",
            InputFormat::TarGz => "tar.gz",
            InputFormat::TarZst => "tar.zst",
            InputFormat::Zip => "zip",
            InputFormat::Unsupported => "unsupported",
        }
    }
}

#[must_use]
pub fn classify(bytes: &[u8]) -> InputFormat {
    if bytes.starts_with(b"\x7fELF") {
        InputFormat::RawElf
    } else if bytes.starts_with(&[0x1f, 0x8b]) {
        InputFormat::TarGz
    } else if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        InputFormat::TarZst
    } else if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        InputFormat::Zip
    } else if is_ustar_header(bytes) {
        InputFormat::Tar
    } else {
        InputFormat::Unsupported
    }
}

fn is_ustar_header(bytes: &[u8]) -> bool {
    bytes.len() >= 262 && bytes.get(257..262) == Some(b"ustar")
}

pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if metadata.len() > limit {
        return Err(AppError::Input(format!(
            "artifact is larger than the input limit ({limit} bytes): {}",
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
            "artifact is larger than the input limit ({limit} bytes): {}",
            path.display()
        )));
    }
    Ok(bytes)
}

pub fn read_input(path: &Path) -> Result<(Vec<u8>, InputFormat)> {
    let limit = MAX_RAW_INPUT_BYTES.max(MAX_ARCHIVE_INPUT_BYTES);
    let bytes = read_bounded(path, limit)?;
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
