use gimli::read::{CieOrFde, UnwindSection};
use gimli::{BaseAddresses, EhFrame, LittleEndian};

use crate::error::{AppError, Result};
use crate::input::MAX_FUNCTIONS;

fn input_error(context: &str, error: impl std::fmt::Display) -> AppError {
    AppError::Input(format!("malformed ELF ({context}): {error}"))
}

pub fn fde_ranges(data: &[u8]) -> Result<(Vec<(u64, u64)>, bool)> {
    fde_ranges_with_limit(data, MAX_FUNCTIONS)
}

fn fde_ranges_with_limit(data: &[u8], max_functions: u64) -> Result<(Vec<(u64, u64)>, bool)> {
    let eh_frame = EhFrame::new(data, LittleEndian);
    let bases = BaseAddresses::default();
    let mut entries = eh_frame.entries(&bases);
    let mut ranges = Vec::new();
    let mut truncated = false;
    loop {
        let entry = entries
            .next()
            .map_err(|error| input_error("eh_frame entry", error))?;
        let Some(entry) = entry else { break };
        if let CieOrFde::Fde(partial) = entry {
            if ranges.len() as u64 >= max_functions {
                truncated = true;
                break;
            }
            let fde = partial
                .parse(|section, bases, offset| section.cie_from_offset(bases, offset))
                .map_err(|error| input_error("eh_frame FDE", error))?;
            let start = fde.initial_address();
            ranges.push((start, start.saturating_add(fde.len())));
        }
    }
    Ok((ranges, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uleb(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut value = value;
        loop {
            let byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                out.push(byte | 0x80);
            } else {
                out.push(byte);
                return out;
            }
        }
    }

    fn sleb(value: i64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut value = value;
        loop {
            let byte = (value & 0x7F) as u8;
            value >>= 7;
            if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    fn sample_eh_frame(addr: u64, len: u64) -> Vec<u8> {
        let cie_body = [
            0u32.to_le_bytes().to_vec(),
            vec![1, 0],
            uleb(1),
            sleb(-8),
            uleb(16),
        ]
        .concat();
        let mut cie = (cie_body.len() as u32).to_le_bytes().to_vec();
        cie.extend_from_slice(&cie_body);
        let fde_cie_pointer = cie.len() as u32 + 4;
        let mut fde_body = fde_cie_pointer.to_le_bytes().to_vec();
        fde_body.extend_from_slice(&addr.to_le_bytes());
        fde_body.extend_from_slice(&len.to_le_bytes());
        let mut fde = (fde_body.len() as u32).to_le_bytes().to_vec();
        fde.extend_from_slice(&fde_body);
        cie.extend_from_slice(&fde);
        cie
    }

    #[test]
    fn recovers_fde_range() {
        let (ranges, truncated) = fde_ranges(&sample_eh_frame(0x1000, 0x20)).unwrap();
        assert!(!truncated);
        assert_eq!(ranges, vec![(0x1000, 0x1020)]);
    }

    fn sample_eh_frame_many(ranges: &[(u64, u64)]) -> Vec<u8> {
        let cie_body = [
            0u32.to_le_bytes().to_vec(),
            vec![1, 0],
            uleb(1),
            sleb(-8),
            uleb(16),
        ]
        .concat();
        let mut out = (cie_body.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&cie_body);
        for &(addr, len) in ranges {
            let cie_pointer = (out.len() + 4) as u32;
            let mut body = cie_pointer.to_le_bytes().to_vec();
            body.extend_from_slice(&addr.to_le_bytes());
            body.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&body);
        }
        out
    }

    #[test]
    fn fde_cap_truncates_and_reports_truncation() {
        let data = sample_eh_frame_many(&[(0x1000, 0x10), (0x2000, 0x10), (0x3000, 0x10)]);
        let (ranges, truncated) = fde_ranges_with_limit(&data, 2).unwrap();
        assert!(truncated);
        assert_eq!(ranges, vec![(0x1000, 0x1010), (0x2000, 0x2010)]);
        let (ranges, truncated) = fde_ranges(&data).unwrap();
        assert!(!truncated);
        assert_eq!(ranges.len(), 3);
    }

    #[test]
    fn malformed_eh_frame_is_controlled_error() {
        let err = fde_ranges(b"\xff\xff\xff\xffgarbage").unwrap_err();
        assert!(err.to_string().contains("malformed ELF"), "{err}");
        assert_eq!(err.exit_code(), 2);
    }
}
