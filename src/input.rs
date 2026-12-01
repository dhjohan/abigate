use std::path::Path;

use crate::error::{AppError, Result};

/// Raw-file inputs only in the current phases; archives are added later. The
/// limit is intentionally explicit so untrusted inputs cannot force unbounded
/// reads.
pub const MAX_RAW_INPUT_BYTES: u64 = 1 << 30;

/// Phase 3 instruction-scan caps. Executable sections are decoded linearly
/// under these explicit bounds; exceeding them is a reported RESOURCE_LIMIT,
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
    pub fn as_str(self) -> &'static str {
        match self {
            InputFormat::RawElf => "raw-elf",
            InputFormat::Unsupported => "unsupported",
        }
    }
}

pub fn classify(bytes: &[u8]) -> InputFormat {
    if bytes.starts_with(b"\x7fELF") {
        InputFormat::RawElf
    } else {
        InputFormat::Unsupported
    }
}

pub fn read_input(path: &Path) -> Result<(Vec<u8>, InputFormat)> {
    let metadata = std::fs::metadata(path)?;
    if metadata.len() > MAX_RAW_INPUT_BYTES {
        return Err(AppError::Input(format!(
            "artifact is larger than the Phase 2 raw-input limit ({MAX_RAW_INPUT_BYTES} bytes): {}",
            path.display()
        )));
    }
    let bytes = std::fs::read(path)?;
    let format = classify(&bytes);
    Ok((bytes, format))
}
