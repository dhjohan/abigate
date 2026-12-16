use gimli::read::{CieOrFde, UnwindSection};
use gimli::{BaseAddresses, EhFrame, LittleEndian};

use crate::deadline::Deadline;
use crate::error::{elf_input_error as input_error, Result};
use crate::input::MAX_FUNCTIONS;

pub fn fde_ranges(data: &[u8]) -> Result<(Vec<(u64, u64)>, bool)> {
    fde_ranges_with_limit(data, MAX_FUNCTIONS, None, None)
}

pub fn fde_ranges_with_base(
    data: &[u8],
    section_addr: u64,
    deadline: &Deadline,
) -> Result<(Vec<(u64, u64)>, bool)> {
    fde_ranges_with_limit(data, MAX_FUNCTIONS, Some(section_addr), Some(deadline))
}

fn fde_ranges_with_limit(
    data: &[u8],
    max_functions: u64,
    section_addr: Option<u64>,
    deadline: Option<&Deadline>,
) -> Result<(Vec<(u64, u64)>, bool)> {
    let mut eh_frame = EhFrame::new(data, LittleEndian);
    eh_frame.set_address_size(8);
    let bases = match section_addr {
        Some(addr) => BaseAddresses::default().set_eh_frame(addr),
        None => BaseAddresses::default(),
    };
    let mut entries = eh_frame.entries(&bases);
    let mut ranges = Vec::new();
    let mut truncated = false;
    let mut entries_seen = 0u64;
    loop {
        if entries_seen.is_multiple_of(64) && deadline.is_some_and(Deadline::expired) {
            return Err(input_error(
                "eh_frame entry",
                "analysis deadline exceeded while traversing .eh_frame",
            ));
        }
        entries_seen = entries_seen.saturating_add(1);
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
                .parse(gimli::UnwindSection::cie_from_offset)
                .map_err(|error| input_error("eh_frame FDE", error))?;
            let start = fde.initial_address();
            ranges.push((start, start.saturating_add(fde.len())));
        }
    }
    Ok((ranges, truncated))
}

#[cfg(test)]
pub(crate) fn uleb(value: u64) -> Vec<u8> {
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

#[cfg(test)]
pub(crate) fn sleb(value: i64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut value = value;
    loop {
        let byte = u8::try_from(value & 0x7F).expect("masked sleb byte fits u8");
        value >>= 7;
        if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// Build a `.eh_frame` whose FDE encodes the initial location as
/// `DW_EH_PE_pcrel | DW_EH_PE_sdata4`, the encoding GNU linkers emit.
#[cfg(test)]
pub(crate) fn sample_pcrel_eh_frame(section_addr: u64, target_addr: u64, len: u64) -> Vec<u8> {
    let cie_content = [
        0u32.to_le_bytes().to_vec(),
        vec![1],
        b"zR\0".to_vec(),
        uleb(1),
        sleb(-8),
        vec![16],
        uleb(1),
        vec![0x1b],
    ]
    .concat();
    let mut out = u32::try_from(cie_content.len())
        .expect("cie content length fits u32")
        .to_le_bytes()
        .to_vec();
    out.extend_from_slice(&cie_content);

    let fde_start = out.len();
    let cie_pointer = u32::try_from(fde_start + 4).expect("cie pointer fits u32");
    let initial_offset = fde_start + 8;
    let initial_offset = i64::try_from(initial_offset).expect("initial location offset fits i64");
    let relative = i64::try_from(target_addr)
        .expect("target address fits i64")
        .saturating_sub(i64::try_from(section_addr).expect("section address fits i64"))
        .saturating_sub(initial_offset);
    let relative = i32::try_from(relative).expect("pc-relative offset fits i32");

    let mut fde_content = cie_pointer.to_le_bytes().to_vec();
    fde_content.extend_from_slice(&relative.to_le_bytes());
    fde_content.extend_from_slice(
        &i32::try_from(len)
            .expect("fde length fits i32")
            .to_le_bytes(),
    );
    fde_content.extend_from_slice(&uleb(0));
    out.extend_from_slice(
        &u32::try_from(fde_content.len())
            .expect("fde content length fits u32")
            .to_le_bytes(),
    );
    out.extend_from_slice(&fde_content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_eh_frame(addr: u64, len: u64) -> Vec<u8> {
        sample_eh_frame_many(&[(addr, len)])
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
        let mut out = u32::try_from(cie_body.len())
            .expect("cie body length fits u32")
            .to_le_bytes()
            .to_vec();
        out.extend_from_slice(&cie_body);
        for &(addr, len) in ranges {
            let cie_pointer = u32::try_from(out.len() + 4).expect("cie offset fits u32");
            let mut body = cie_pointer.to_le_bytes().to_vec();
            body.extend_from_slice(&addr.to_le_bytes());
            body.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(
                &u32::try_from(body.len())
                    .expect("fde body length fits u32")
                    .to_le_bytes(),
            );
            out.extend_from_slice(&body);
        }
        out
    }

    #[test]
    fn recovers_fde_range() {
        let (ranges, truncated) = fde_ranges(&sample_eh_frame(0x1000, 0x20)).unwrap();
        assert!(!truncated);
        assert_eq!(ranges, vec![(0x1000, 0x1020)]);
    }

    #[test]
    fn fde_cap_truncates_and_reports_truncation() {
        let data = sample_eh_frame_many(&[(0x1000, 0x10), (0x2000, 0x10), (0x3000, 0x10)]);
        let (ranges, truncated) = fde_ranges_with_limit(&data, 2, None, None).unwrap();
        assert!(truncated);
        assert_eq!(ranges, vec![(0x1000, 0x1010), (0x2000, 0x2010)]);
        let (ranges, truncated) = fde_ranges(&data).unwrap();
        assert!(!truncated);
        assert_eq!(ranges.len(), 3);
    }

    #[test]
    fn pc_relative_fde_recovers_link_time_address() {
        let section_addr = 0x20_0000u64;
        let target_addr = 0x40_1000u64;
        let data = sample_pcrel_eh_frame(section_addr, target_addr, 0x20);
        let (ranges, truncated) =
            fde_ranges_with_base(&data, section_addr, &Deadline::disabled()).unwrap();
        assert!(!truncated);
        assert_eq!(ranges, vec![(target_addr, target_addr + 0x20)]);
    }

    #[test]
    fn pc_relative_fde_without_base_is_a_controlled_error() {
        let data = sample_pcrel_eh_frame(0x20_0000, 0x40_1000, 0x20);
        let err = fde_ranges(&data).unwrap_err();
        assert!(err.to_string().contains("malformed ELF"), "{err}");
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn pc_relative_fde_ignores_a_wrong_section_base() {
        let section_addr = 0x20_0000u64;
        let target_addr = 0x40_1000u64;
        let data = sample_pcrel_eh_frame(section_addr, target_addr, 0x20);
        let (ranges, truncated) =
            fde_ranges_with_base(&data, section_addr + 0x1000, &Deadline::disabled()).unwrap();
        assert!(!truncated);
        assert_eq!(ranges, vec![(target_addr + 0x1000, target_addr + 0x1020)]);
    }

    #[test]
    fn expired_deadline_stops_traversal() {
        let data = sample_eh_frame(0x1000, 0x20);
        let err = fde_ranges_with_base(&data, 0, &Deadline::from_seconds(0))
            .expect_err("expired deadline is a controlled error");
        assert!(err.to_string().contains("deadline"), "{err}");
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn malformed_eh_frame_is_controlled_error() {
        let err = fde_ranges(b"\xff\xff\xff\xffgarbage").unwrap_err();
        assert!(err.to_string().contains("malformed ELF"), "{err}");
        assert_eq!(err.exit_code(), 2);
    }
}
