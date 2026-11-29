use std::path::Path;

use crate::error::{AppError, Result};

/// Phase 2 only reads raw files; archives are added in later phases. The limit
/// is intentionally explicit so untrusted inputs cannot force unbounded reads.
pub const MAX_RAW_INPUT_BYTES: u64 = 1 << 30;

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
