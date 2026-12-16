use std::collections::HashSet;
use std::io::Read;

use flate2::read::{DeflateDecoder, MultiGzDecoder};

use crate::error::{AppError, Result};
use crate::input::{
    InputFormat, MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_ENTRY_BYTES, MAX_ARCHIVE_TOTAL_BYTES,
};

const TAR_BLOCK: usize = 512;
const ZIP_LOCAL_SIG: &[u8] = b"PK\x03\x04";
const ZIP_EOCD_SIG: &[u8] = b"PK\x05\x06";
const ZIP_CENTRAL_SIG: &[u8] = b"PK\x01\x02";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArchiveBudget {
    entries: usize,
    entry_bytes: u64,
    total_bytes: u64,
}

enum Inflated {
    Within(Vec<u8>),
    OverBudget,
}

fn default_budget() -> ArchiveBudget {
    ArchiveBudget {
        entries: MAX_ARCHIVE_ENTRIES,
        entry_bytes: MAX_ARCHIVE_ENTRY_BYTES,
        total_bytes: MAX_ARCHIVE_TOTAL_BYTES,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberKind {
    Regular,
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveMember {
    pub path: String,
    pub kind: MemberKind,
    pub data: Vec<u8>,
    pub skip_reason: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveContents {
    pub members: Vec<ArchiveMember>,
    pub notes: Vec<String>,
    /// True when the reader knowingly left content out (budget caps, unreadable
    /// payload, zip64 sentinels). Callers that analyze only `members` must
    /// surface this as uncertainty rather than treat the archive as complete.
    pub incomplete: bool,
}

pub fn extract(bytes: &[u8], format: InputFormat, bare_name: &str) -> Result<ArchiveContents> {
    let budget = default_budget();
    match format {
        InputFormat::Tar => read_tar(bytes, budget),
        InputFormat::TarGz => finish_compressed(inflate_gzip(bytes)?, bare_name, budget),
        InputFormat::TarZst => finish_compressed(inflate_zstd(bytes)?, bare_name, budget),
        InputFormat::Zip => read_zip(bytes, budget),
        InputFormat::RawElf | InputFormat::Unsupported => Err(AppError::Config(format!(
            "input format {} is not an archive",
            format.as_str()
        ))),
    }
}

fn over_budget(format: &str) -> ArchiveContents {
    ArchiveContents {
        members: Vec::new(),
        notes: vec![format!(
            "{format} payload expands past the {MAX_ARCHIVE_TOTAL_BYTES}-byte decompression budget; no member was analyzed"
        )],
        incomplete: true,
    }
}

fn finish_compressed(
    inflated: Inflated,
    bare_name: &str,
    budget: ArchiveBudget,
) -> Result<ArchiveContents> {
    let data = match inflated {
        Inflated::Within(data) => data,
        Inflated::OverBudget => return Ok(over_budget("compressed")),
    };
    if looks_like_tar(&data) {
        read_tar(&data, budget)
    } else if data.starts_with(b"\x7fELF") {
        let Some(path) = normalize_member_path(bare_name) else {
            return Ok(ArchiveContents {
                members: Vec::new(),
                notes: vec!["compressed ELF member has an unusable name".to_string()],
                incomplete: true,
            });
        };
        Ok(ArchiveContents {
            members: vec![ArchiveMember {
                path,
                kind: MemberKind::Regular,
                data,
                skip_reason: None,
            }],
            notes: vec![format!(
                "compressed payload holds a single bare ELF object ({bare_name}), not a tar stream"
            )],
            incomplete: false,
        })
    } else {
        Ok(ArchiveContents {
            members: Vec::new(),
            notes: vec![
                "decompressed payload is neither a tar stream nor an ELF object".to_string(),
            ],
            incomplete: true,
        })
    }
}

fn looks_like_tar(data: &[u8]) -> bool {
    data.len() >= 262 && data.get(257..262) == Some(b"ustar")
}

pub(crate) fn load_layer_tar(label: &str, bytes: &[u8]) -> Result<ArchiveContents> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return finish_layer_tar(label, inflate_gzip(bytes)?);
    }
    if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return finish_layer_tar(label, inflate_zstd(bytes)?);
    }
    read_tar(bytes, default_budget())
}

fn finish_layer_tar(label: &str, inflated: Inflated) -> Result<ArchiveContents> {
    let data = match inflated {
        Inflated::Within(data) => data,
        Inflated::OverBudget => return Ok(over_budget("image layer")),
    };
    if data.starts_with(b"\x7fELF") {
        return Err(input_error(
            "image layer",
            format!("layer {label} decompresses to a bare ELF object, not a tar stream"),
        ));
    }
    if !looks_like_tar(&data) {
        return Ok(ArchiveContents {
            members: Vec::new(),
            notes: vec![format!(
                "layer {label} decompressed payload is neither a tar stream nor an ELF object"
            )],
            incomplete: true,
        });
    }
    read_tar(&data, default_budget())
}

fn input_error(context: &str, message: impl std::fmt::Display) -> AppError {
    AppError::Input(format!("malformed archive ({context}): {message}"))
}

fn inflate_gzip(data: &[u8]) -> Result<Inflated> {
    let limit = MAX_ARCHIVE_TOTAL_BYTES
        .checked_add(1)
        .ok_or_else(|| AppError::Config("archive budget cannot be bounded".to_string()))?;
    let mut out = Vec::new();
    MultiGzDecoder::new(data)
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|error| input_error("gzip stream", error))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_ARCHIVE_TOTAL_BYTES {
        return Ok(Inflated::OverBudget);
    }
    Ok(Inflated::Within(out))
}

struct CountingReader<'data> {
    data: &'data [u8],
    position: usize,
}

impl<'data> CountingReader<'data> {
    fn new(data: &'data [u8]) -> Self {
        CountingReader { data, position: 0 }
    }
}

impl std::io::Read for CountingReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.position >= self.data.len() {
            return Ok(0);
        }
        let available = self.data.len().saturating_sub(self.position);
        let count = out.len().min(available);
        let end = self.position.saturating_add(count);
        if let Some(source) = self.data.get(self.position..end) {
            if let Some(destination) = out.get_mut(..count) {
                destination.copy_from_slice(source);
            }
        }
        self.position = end;
        Ok(count)
    }
}

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

fn zstd_budget() -> Result<u64> {
    MAX_ARCHIVE_TOTAL_BYTES
        .checked_add(1)
        .ok_or_else(|| AppError::Config("archive budget cannot be bounded".to_string()))
}

fn inflate_zstd(data: &[u8]) -> Result<Inflated> {
    let limit = zstd_budget()?;
    let mut out: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let Some(remaining) = data.get(offset..) else {
            return Ok(Inflated::OverBudget);
        };
        if !remaining.starts_with(&ZSTD_MAGIC) {
            return Err(input_error(
                "zstd stream",
                "trailing bytes after a zstd frame",
            ));
        }
        let mut reader = CountingReader::new(remaining);
        let mut decoder =
            ruzstd::decoding::StreamingDecoder::new(&mut reader).map_err(|error| {
                input_error("zstd frame", format!("frame at offset {offset}: {error}"))
            })?;
        let remaining_limit = limit.saturating_sub(u64::try_from(out.len()).unwrap_or(u64::MAX));
        if let Err(error) = (&mut decoder).take(remaining_limit).read_to_end(&mut out) {
            if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_ARCHIVE_TOTAL_BYTES {
                return Ok(Inflated::OverBudget);
            }
            return Err(input_error(
                "zstd stream",
                format!("frame at offset {offset}: {error}"),
            ));
        }
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_ARCHIVE_TOTAL_BYTES {
            return Ok(Inflated::OverBudget);
        }
        let consumed = reader.position;
        let next = offset
            .checked_add(consumed)
            .ok_or_else(|| input_error("zstd stream", "frame offset is out of bounds"))?;
        if consumed == 0 || next > data.len() {
            return Err(input_error(
                "zstd stream",
                "decoder did not advance past a zstd frame",
            ));
        }
        offset = next;
    }
    Ok(Inflated::Within(out))
}

fn align_up_block(value: usize) -> Option<usize> {
    let remainder = value % TAR_BLOCK;
    if remainder == 0 {
        Some(value)
    } else {
        value.checked_add(TAR_BLOCK - remainder)
    }
}

fn parse_tar_number(field: Option<&[u8]>) -> Result<u64> {
    let Some(field) = field else {
        return Err(input_error("tar size field", "field is missing"));
    };
    if let Some(first) = field.first() {
        if *first & 0x80 != 0 {
            if *first & 0x40 != 0 {
                return Err(input_error("tar size field", "base-256 value is negative"));
            }
            let mut value: u64 = u64::from(*first & 0x7f);
            for byte in field.iter().skip(1) {
                value = value
                    .checked_mul(256)
                    .and_then(|shifted| shifted.checked_add(u64::from(*byte)))
                    .ok_or_else(|| input_error("tar size field", "value is too large"))?;
            }
            return Ok(value);
        }
    }
    let text = String::from_utf8_lossy(field);
    let digits = text.trim_matches(|c: char| c == '\0' || c == ' ');
    if digits.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(digits, 8).map_err(|error| input_error("tar size field", error))
}

fn c_string_bytes(field: Option<&[u8]>) -> Vec<u8> {
    let Some(field) = field else {
        return Vec::new();
    };
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    field.get(..end).unwrap_or(&[]).to_vec()
}

fn checksum_matches(header: &[u8]) -> bool {
    let Some(stored) = parse_octal(header.get(148..156)) else {
        return false;
    };
    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (index, byte) in header.iter().enumerate() {
        let in_checksum_field = (148..156).contains(&index);
        let contribution = if in_checksum_field {
            32
        } else {
            i64::from(*byte)
        };
        unsigned += u64::try_from(contribution).unwrap_or(0);
        signed = signed.saturating_add(contribution);
    }
    stored == unsigned || i64::try_from(stored).is_ok_and(|stored| stored == signed)
}

fn parse_octal(field: Option<&[u8]>) -> Option<u64> {
    let field = field?;
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    let text = String::from_utf8_lossy(field.get(..end).unwrap_or(&[]));
    let digits = text.trim();
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, 8).ok()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PaxOverrides {
    path: Option<String>,
    size: Option<u64>,
}

fn parse_pax_records(records: &[u8]) -> Result<PaxOverrides> {
    let mut overrides = PaxOverrides::default();
    let mut offset = 0usize;
    while offset < records.len() {
        let Some(relative_space) = records
            .get(offset..)
            .and_then(|remaining| remaining.iter().position(|byte| *byte == b' '))
        else {
            return Err(input_error("tar pax record", "length separator is missing"));
        };
        let length_end = offset.saturating_add(relative_space);
        let Some(length_bytes) = records.get(offset..length_end) else {
            return Err(input_error("tar pax record", "length is out of bounds"));
        };
        if length_bytes.is_empty() || !length_bytes.iter().all(u8::is_ascii_digit) {
            return Err(input_error("tar pax record", "length is not numeric"));
        }
        let length_text = String::from_utf8_lossy(length_bytes);
        let record_length = length_text
            .parse::<usize>()
            .map_err(|error| input_error("tar pax record", error))?;
        let record_end = offset
            .checked_add(record_length)
            .ok_or_else(|| input_error("tar pax record", "record length is out of bounds"))?;
        if record_length <= length_end.saturating_sub(offset) + 1
            || record_end > records.len()
            || records.get(record_end.saturating_sub(1)) != Some(&b'\n')
        {
            return Err(input_error("tar pax record", "declared length is invalid"));
        }
        let body_start = length_end.saturating_add(1);
        let body_end = record_end.saturating_sub(1);
        let Some(body) = records.get(body_start..body_end) else {
            return Err(input_error(
                "tar pax record",
                "record body is out of bounds",
            ));
        };
        let body = String::from_utf8(body.to_vec())
            .map_err(|_| input_error("tar pax record", "record body is not UTF-8"))?;
        let (key, value) = body
            .split_once('=')
            .ok_or_else(|| input_error("tar pax record", "record is not key=value"))?;
        match key {
            "path" => overrides.path = Some(value.to_string()),
            "size" => {
                let size = value
                    .parse::<u64>()
                    .map_err(|error| input_error("tar pax size", error))?;
                overrides.size = Some(size);
            }
            _ => {}
        }
        offset = record_end;
    }
    Ok(overrides)
}

pub(crate) fn normalize_member_path(raw: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn read_tar(data: &[u8], budget: ArchiveBudget) -> Result<ArchiveContents> {
    let mut contents = ArchiveContents::default();
    let mut offset = 0usize;
    let mut pending_name: Option<Vec<u8>> = None;
    let mut pending_size: Option<u64> = None;
    let mut global_overrides = PaxOverrides::default();
    let mut total: u64 = 0;
    let mut records_seen: usize = 0;
    let mut terminated = false;
    let mut stopped_early = false;
    let mut seen_paths: HashSet<String> = HashSet::new();
    while let Some(header) = data.get(offset..offset + TAR_BLOCK) {
        if header.iter().all(|byte| *byte == 0) {
            terminated = true;
            break;
        }
        if records_seen >= budget.entries {
            contents.incomplete = true;
            contents.notes.push(format!(
                "archive entry cap ({}) reached; remaining members were not enumerated",
                budget.entries
            ));
            stopped_early = true;
            break;
        }
        records_seen += 1;
        if !checksum_matches(header) {
            return Err(input_error(
                "tar header",
                format!("checksum mismatch at offset {offset}"),
            ));
        }
        let size = parse_tar_number(header.get(124..136))?;
        let Some(&typeflag) = header.get(156) else {
            return Err(input_error("tar header", "type flag is missing"));
        };
        let name_bytes = c_string_bytes(header.get(0..100));
        let prefix_bytes = c_string_bytes(header.get(345..500));
        let raw_name_bytes = if prefix_bytes.is_empty() {
            name_bytes
        } else {
            let mut joined = prefix_bytes;
            joined.push(b'/');
            joined.extend(name_bytes);
            joined
        };
        let raw_name = String::from_utf8_lossy(&raw_name_bytes).into_owned();
        let data_start = offset + TAR_BLOCK;
        let overridden_size = pending_size.or(global_overrides.size).unwrap_or(size);
        let bounds_size = match typeflag {
            b'L' | b'K' | b'x' | b'g' | b'X' => size,
            _ => overridden_size,
        };
        let declared_len = usize::try_from(bounds_size)
            .map_err(|_| input_error("tar member", "size is too large"))?;
        let data_end = data_start
            .checked_add(declared_len)
            .ok_or_else(|| input_error("tar member", "size is out of bounds"))?;
        let Some(next_offset) = align_up_block(data_end) else {
            return Err(input_error("tar member", "size is out of bounds"));
        };
        if next_offset > data.len() {
            return Err(input_error(
                "tar member",
                format!("member {raw_name} extends past the end of the archive"),
            ));
        }
        let member_data = data.get(data_start..data_end).unwrap_or(&[]);

        match typeflag {
            b'L' => {
                pending_name = Some(c_string_bytes(Some(member_data)));
            }
            b'K' => {
                contents.incomplete = true;
                contents
                    .notes
                    .push("tar long link metadata members are not extracted".to_string());
            }
            b'x' | b'X' => {
                let overrides = parse_pax_records(member_data)?;
                if overrides.path.is_some() {
                    pending_name = overrides.path.map(String::into_bytes);
                }
                pending_size = overrides.size;
            }
            b'g' => {
                global_overrides = parse_pax_records(member_data)?;
            }
            _ => {
                let effective_bytes = pending_name
                    .take()
                    .or_else(|| global_overrides.path.clone().map(String::into_bytes))
                    .unwrap_or_else(|| raw_name_bytes.clone());
                let effective_size = pending_size
                    .take()
                    .or(global_overrides.size)
                    .unwrap_or(size);
                let (kind, skip_reason) = match typeflag {
                    b'0' | 0 => (MemberKind::Regular, None),
                    b'5' => (MemberKind::Skipped, Some("directory entry".to_string())),
                    b'1' => (
                        MemberKind::Skipped,
                        Some("hard link member is not extracted".to_string()),
                    ),
                    b'2' => (
                        MemberKind::Skipped,
                        Some("symbolic link member is not extracted".to_string()),
                    ),
                    b'3' | b'4' | b'6' => (
                        MemberKind::Skipped,
                        Some("device/fifo member is not extracted".to_string()),
                    ),
                    _ => (
                        MemberKind::Skipped,
                        Some("unsupported tar member type".to_string()),
                    ),
                };
                if kind == MemberKind::Skipped && typeflag != b'5' {
                    contents.incomplete = true;
                }
                let Ok(effective) = std::str::from_utf8(&effective_bytes) else {
                    contents.incomplete = true;
                    contents.members.push(ArchiveMember {
                        path: String::from_utf8_lossy(&effective_bytes).into_owned(),
                        kind: MemberKind::Skipped,
                        data: Vec::new(),
                        skip_reason: Some("member name is not valid UTF-8".to_string()),
                    });
                    offset = next_offset;
                    continue;
                };
                let effective = effective.to_string();
                if kind == MemberKind::Regular {
                    if let Some(reason) =
                        budget_exceeded(&mut contents, &effective, effective_size, total, budget)
                    {
                        if reason.is_terminal {
                            stopped_early = true;
                            break;
                        }
                        offset = next_offset;
                        continue;
                    }
                    total = total.saturating_add(effective_size);
                    let Some(path) = normalize_member_path(&effective) else {
                        contents.incomplete = true;
                        contents.members.push(ArchiveMember {
                            path: effective.clone(),
                            kind: MemberKind::Skipped,
                            data: Vec::new(),
                            skip_reason: Some(
                                "unsafe member path (absolute or escaping)".to_string(),
                            ),
                        });
                        offset = next_offset;
                        continue;
                    };
                    if !seen_paths.insert(path.clone()) {
                        contents.incomplete = true;
                        contents.notes.push(format!(
                            "duplicate member path {path}; every occurrence was analyzed"
                        ));
                    }
                    contents.members.push(ArchiveMember {
                        path,
                        kind: MemberKind::Regular,
                        data: member_data.to_vec(),
                        skip_reason: None,
                    });
                } else if let Some(path) = normalize_member_path(&effective) {
                    contents.members.push(ArchiveMember {
                        path,
                        kind,
                        data: Vec::new(),
                        skip_reason,
                    });
                }
            }
        }
        offset = next_offset;
    }
    if terminated {
        let remaining = data.get(offset..).unwrap_or(&[]);
        if remaining.len() < TAR_BLOCK * 2 {
            return Err(input_error(
                "tar footer",
                format!(
                    "the end-of-archive marker is truncated ({} trailing byte(s) where two zero blocks are required)",
                    remaining.len()
                ),
            ));
        }
        if remaining.iter().any(|byte| *byte != 0) {
            return Err(input_error(
                "tar footer",
                "nonzero trailing data follows the end-of-archive marker",
            ));
        }
    } else if !stopped_early {
        let trailing = data.len().saturating_sub(offset);
        return Err(input_error(
            "tar footer",
            format!(
                "the end-of-archive marker is missing ({trailing} trailing byte(s) after the last member block)"
            ),
        ));
    }
    Ok(contents)
}

struct BudgetExceeded {
    is_terminal: bool,
}

fn budget_exceeded(
    contents: &mut ArchiveContents,
    path: &str,
    size: u64,
    total: u64,
    budget: ArchiveBudget,
) -> Option<BudgetExceeded> {
    if size > budget.entry_bytes {
        contents.notes.push(format!(
            "member {path} declares {size} bytes, above the per-entry budget ({}); it was not analyzed",
            budget.entry_bytes
        ));
        contents.incomplete = true;
        return Some(BudgetExceeded { is_terminal: false });
    }
    if total.saturating_add(size) > budget.total_bytes {
        contents.notes.push(format!(
            "archive decompressed payload exceeds the total budget ({}); analysis stopped at member {path}",
            budget.total_bytes
        ));
        contents.incomplete = true;
        return Some(BudgetExceeded { is_terminal: true });
    }
    None
}

enum ZipName {
    Valid(String),
    Unsupported { display: String, reason: String },
}

struct ZipEntry {
    name: ZipName,
    method: u16,
    encrypted: bool,
    compressed_size: u64,
    uncompressed_size: u64,
    crc: u32,
    local_offset: u64,
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

fn decode_zip_name(name_bytes: &[u8], flags: u16) -> ZipName {
    let utf8_flag = flags & 0x0800 != 0;
    let Ok(text) = std::str::from_utf8(name_bytes) else {
        let reason = if utf8_flag {
            "zip member name is flagged UTF-8 but is not valid UTF-8"
        } else {
            "zip member name is not valid UTF-8 and is not flagged UTF-8 (CP437 names are not supported)"
        };
        return ZipName::Unsupported {
            display: String::from_utf8_lossy(name_bytes).into_owned(),
            reason: reason.to_string(),
        };
    };
    if !utf8_flag && !text.is_ascii() {
        return ZipName::Unsupported {
            display: text.to_string(),
            reason:
                "zip member name is not flagged UTF-8 and holds non-ASCII bytes (CP437 names are not supported)"
                    .to_string(),
        };
    }
    ZipName::Valid(text.to_string())
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([
        *bytes.first()?,
        *bytes.get(1)?,
        *bytes.get(2)?,
        *bytes.get(3)?,
    ]))
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    let min_length = 22;
    if data.len() < min_length {
        return None;
    }
    let window = min_length.saturating_add(0xFFFF);
    let start = data.len().saturating_sub(window);
    let mut found = None;
    let mut offset = start;
    while offset + min_length <= data.len() {
        if data.get(offset..offset + 4) == Some(ZIP_EOCD_SIG) {
            found = Some(offset);
        }
        offset += 1;
    }
    found
}

fn read_zip_entries(
    data: &[u8],
    budget: ArchiveBudget,
) -> Result<(Vec<ZipEntry>, Vec<String>, bool)> {
    let mut notes: Vec<String> = Vec::new();
    let eocd = find_eocd(data)
        .ok_or_else(|| input_error("zip end-of-central-directory", "record not found"))?;
    let disk_number = u16_at(data, eocd + 4)
        .ok_or_else(|| input_error("zip end-of-central-directory", "disk number is unreadable"))?;
    let central_disk = u16_at(data, eocd + 6).ok_or_else(|| {
        input_error(
            "zip end-of-central-directory",
            "central-directory disk is unreadable",
        )
    })?;
    let disk_entries = u16_at(data, eocd + 8).ok_or_else(|| {
        input_error(
            "zip end-of-central-directory",
            "per-disk entry count is unreadable",
        )
    })?;
    let entry_count = u16_at(data, eocd + 10)
        .ok_or_else(|| input_error("zip end-of-central-directory", "entry count is unreadable"))?;
    let central_size = u32_at(data, eocd + 12)
        .ok_or_else(|| input_error("zip central directory", "size is unreadable"))?;
    let central_offset = u32_at(data, eocd + 16)
        .ok_or_else(|| input_error("zip central directory", "offset is unreadable"))?;
    if disk_number != 0 || central_disk != 0 {
        notes.push("multi-disk zip archives are not analyzed".to_string());
        return Ok((Vec::new(), notes, true));
    }
    if entry_count == 0xFFFF || central_size == 0xFFFF_FFFF || central_offset == 0xFFFF_FFFF {
        notes.push(
            "zip64 markers present in the end-of-central-directory record; zip64 entries are not analyzed in Phase 6"
                .to_string(),
        );
        return Ok((Vec::new(), notes, true));
    }
    if disk_entries != entry_count {
        return Err(input_error(
            "zip end-of-central-directory",
            format!("declares {entry_count} total entries but {disk_entries} entries on the starting disk"),
        ));
    }

    let central_start = usize::try_from(central_offset)
        .map_err(|_| input_error("zip central directory", "offset is out of bounds"))?;
    let mut incomplete = false;
    let central_end = central_start
        .checked_add(usize::try_from(central_size).unwrap_or(usize::MAX))
        .ok_or_else(|| input_error("zip central directory", "size is out of bounds"))?;
    let central = data
        .get(central_start..central_end)
        .ok_or_else(|| input_error("zip central directory", "directory is out of bounds"))?;

    let mut entries = Vec::new();
    let mut position = 0usize;
    let mut records = 0usize;
    let mut capped = false;
    while let Some(header) = central.get(position..position + 46) {
        if header.get(..4) != Some(ZIP_CENTRAL_SIG) {
            return Err(input_error(
                "zip central directory",
                format!("bad record signature at entry {position}"),
            ));
        }
        if records >= budget.entries {
            notes.push(format!(
                "archive entry cap ({}) reached; remaining members were not enumerated",
                budget.entries
            ));
            incomplete = true;
            capped = true;
            break;
        }
        let flags = u16_at(central, position + 8).ok_or_else(|| {
            input_error(
                "zip central directory",
                "general-purpose flags are unreadable",
            )
        })?;
        let method = u16_at(central, position + 10).ok_or_else(|| {
            input_error("zip central directory", "compression method is unreadable")
        })?;
        let crc = u32_at(central, position + 16)
            .ok_or_else(|| input_error("zip central directory", "CRC-32 is unreadable"))?;
        let compressed_size = u32_at(central, position + 20)
            .ok_or_else(|| input_error("zip central directory", "compressed size is unreadable"))?;
        let uncompressed_size = u32_at(central, position + 24).ok_or_else(|| {
            input_error("zip central directory", "uncompressed size is unreadable")
        })?;
        let name_len = u16_at(central, position + 28)
            .ok_or_else(|| input_error("zip central directory", "name length is unreadable"))?;
        let extra_len = u16_at(central, position + 30)
            .ok_or_else(|| input_error("zip central directory", "extra length is unreadable"))?;
        let comment_len = u16_at(central, position + 32)
            .ok_or_else(|| input_error("zip central directory", "comment length is unreadable"))?;
        let local_offset = u32_at(central, position + 42)
            .ok_or_else(|| input_error("zip central directory", "local offset is unreadable"))?;
        let name_start = position + 46;
        let name_end = name_start
            .checked_add(usize::from(name_len))
            .ok_or_else(|| input_error("zip central directory", "name length is out of bounds"))?;
        let name_bytes = central
            .get(name_start..name_end)
            .ok_or_else(|| input_error("zip central directory", "name is out of bounds"))?;
        if name_bytes.is_empty() {
            return Err(input_error(
                "zip central directory",
                "a central-directory record has an empty member name",
            ));
        }
        let next = position
            .checked_add(46)
            .and_then(|base| base.checked_add(usize::from(name_len)))
            .and_then(|base| base.checked_add(usize::from(extra_len)))
            .and_then(|base| base.checked_add(usize::from(comment_len)))
            .ok_or_else(|| input_error("zip central directory", "entry size is out of bounds"))?;
        if next <= position {
            return Err(input_error(
                "zip central directory",
                "entry does not advance",
            ));
        }
        records += 1;
        position = next;
        entries.push(ZipEntry {
            name: decode_zip_name(name_bytes, flags),
            method,
            encrypted: flags & 0x0001 != 0 || flags & 0x0040 != 0,
            compressed_size: u64::from(compressed_size),
            uncompressed_size: u64::from(uncompressed_size),
            crc,
            local_offset: u64::from(local_offset),
        });
    }
    if !capped {
        if position != central.len() {
            notes.push(
                "zip central directory has trailing bytes after the last complete record"
                    .to_string(),
            );
            incomplete = true;
        }
        if usize::from(entry_count) != records {
            return Err(input_error(
                "zip central directory",
                format!(
                    "end-of-central-directory declares {entry_count} entries but {records} central records were parsed"
                ),
            ));
        }
    }
    Ok((entries, notes, incomplete))
}

fn read_zip(data: &[u8], budget: ArchiveBudget) -> Result<ArchiveContents> {
    let (entries, notes, incomplete) = read_zip_entries(data, budget)?;
    let mut contents = ArchiveContents {
        members: Vec::new(),
        notes,
        incomplete,
    };
    let mut total: u64 = 0;
    let mut seen_paths: HashSet<String> = HashSet::new();
    for entry in entries {
        let name = match entry.name {
            ZipName::Valid(text) => text,
            ZipName::Unsupported { display, reason } => {
                contents.incomplete = true;
                contents.members.push(ArchiveMember {
                    path: display,
                    kind: MemberKind::Skipped,
                    data: Vec::new(),
                    skip_reason: Some(reason),
                });
                continue;
            }
        };
        if name.ends_with('/') {
            if let Some(path) = normalize_member_path(&name) {
                contents.members.push(ArchiveMember {
                    path,
                    kind: MemberKind::Skipped,
                    data: Vec::new(),
                    skip_reason: Some("directory entry".to_string()),
                });
            }
            continue;
        }
        if entry.encrypted {
            contents.incomplete = true;
            contents.members.push(ArchiveMember {
                path: name.clone(),
                kind: MemberKind::Skipped,
                data: Vec::new(),
                skip_reason: Some("encrypted zip entries are not supported".to_string()),
            });
            continue;
        }
        if entry.compressed_size == 0xFFFF_FFFF
            || entry.uncompressed_size == 0xFFFF_FFFF
            || entry.local_offset == 0xFFFF_FFFF
        {
            contents.incomplete = true;
            contents.members.push(ArchiveMember {
                path: name.clone(),
                kind: MemberKind::Skipped,
                data: Vec::new(),
                skip_reason: Some("zip64 entry markers are not analyzed".to_string()),
            });
            continue;
        }
        let local_offset = usize::try_from(entry.local_offset)
            .map_err(|_| input_error("zip local header", "offset is out of bounds"))?;
        let Some(signature) = data.get(local_offset..local_offset + 4) else {
            return Err(input_error(
                "zip local header",
                format!("member {name} has no local header"),
            ));
        };
        if signature != ZIP_LOCAL_SIG {
            return Err(input_error(
                "zip local header",
                format!("member {name} has a bad local header signature"),
            ));
        }
        let name_len = u16_at(data, local_offset + 26)
            .ok_or_else(|| input_error("zip local header", "name length is unreadable"))?;
        let extra_len = u16_at(data, local_offset + 28)
            .ok_or_else(|| input_error("zip local header", "extra length is unreadable"))?;
        let data_start = local_offset
            .checked_add(30)
            .and_then(|base| base.checked_add(usize::from(name_len)))
            .and_then(|base| base.checked_add(usize::from(extra_len)))
            .ok_or_else(|| input_error("zip local header", "data offset is out of bounds"))?;
        let compressed_len = usize::try_from(entry.compressed_size)
            .map_err(|_| input_error("zip member", "compressed size is out of bounds"))?;
        let data_end = data_start
            .checked_add(compressed_len)
            .ok_or_else(|| input_error("zip member", "compressed size is out of bounds"))?;
        let Some(compressed) = data.get(data_start..data_end) else {
            return Err(input_error(
                "zip member",
                format!("member {name} extends past the end of the archive"),
            ));
        };
        let Some(path) = normalize_member_path(&name) else {
            contents.incomplete = true;
            contents.members.push(ArchiveMember {
                path: name.clone(),
                kind: MemberKind::Skipped,
                data: Vec::new(),
                skip_reason: Some("unsafe member path (absolute or escaping)".to_string()),
            });
            continue;
        };
        let limit = budget
            .entry_bytes
            .checked_add(1)
            .ok_or_else(|| AppError::Config("archive budget cannot be bounded".to_string()))?;
        let entry_limit = limit.min(budget.total_bytes.saturating_sub(total).saturating_add(1));
        let decoded = match entry.method {
            0 => {
                let stored_len = u64::try_from(compressed.len()).unwrap_or(u64::MAX);
                if stored_len > budget.entry_bytes
                    || total.saturating_add(stored_len) > budget.total_bytes
                {
                    contents.notes.push(format!(
                        "member {path} declares {stored_len} stored bytes, above the archive budget ({} byte entry cap, {} byte total cap); it was not analyzed",
                        budget.entry_bytes, budget.total_bytes
                    ));
                    contents.incomplete = true;
                    continue;
                }
                let mut out = Vec::new();
                if out.try_reserve_exact(compressed.len()).is_err() {
                    return Err(input_error(
                        "zip member",
                        format!("member {path} cannot be allocated within the archive budget"),
                    ));
                }
                out.extend_from_slice(compressed);
                out
            }
            8 => {
                let mut out = Vec::new();
                DeflateDecoder::new(compressed)
                    .take(entry_limit)
                    .read_to_end(&mut out)
                    .map_err(|error| {
                        input_error("zip deflate stream", format!("member {name}: {error}"))
                    })?;
                out
            }
            method => {
                contents.incomplete = true;
                contents.members.push(ArchiveMember {
                    path,
                    kind: MemberKind::Skipped,
                    data: Vec::new(),
                    skip_reason: Some(format!("unsupported zip compression method {method}")),
                });
                continue;
            }
        };
        let decoded_len = u64::try_from(decoded.len()).unwrap_or(u64::MAX);
        if decoded_len > budget.entry_bytes
            || total.saturating_add(decoded_len) > budget.total_bytes
        {
            contents.notes.push(format!(
                "member {} expands above the archive budget ({} byte entry cap, {} byte total cap); it was not analyzed",
                path, budget.entry_bytes, budget.total_bytes
            ));
            contents.incomplete = true;
            continue;
        }
        if decoded_len != entry.uncompressed_size {
            return Err(input_error(
                "zip member",
                format!(
                    "member {path} decodes to {decoded_len} bytes but the central directory declares {} bytes",
                    entry.uncompressed_size
                ),
            ));
        }
        let actual_crc = crc32(&decoded);
        if actual_crc != entry.crc {
            return Err(input_error(
                "zip member",
                format!(
                    "member {path} fails its CRC-32 check (declared {:#010x}, computed {:#010x})",
                    entry.crc, actual_crc
                ),
            ));
        }
        if !seen_paths.insert(path.clone()) {
            contents.incomplete = true;
            contents.notes.push(format!(
                "duplicate member path {path}; every occurrence was analyzed"
            ));
        }
        total = total.saturating_add(decoded_len);
        contents.members.push(ArchiveMember {
            path,
            kind: MemberKind::Regular,
            data: decoded,
            skip_reason: None,
        });
    }
    Ok(contents)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn budget() -> ArchiveBudget {
        ArchiveBudget {
            entries: 16,
            entry_bytes: 1024,
            total_bytes: 4096,
        }
    }

    fn checksum_field_value(stored: u64) -> [u8; 8] {
        let mut field = [b'0'; 8];
        let digits = format!("{stored:o}");
        let digit_bytes = digits.as_bytes();
        let keep = digit_bytes.len().min(6);
        let start = 6 - keep;
        let source = digit_bytes.get(digit_bytes.len() - keep..).unwrap_or(&[]);
        if let Some(slice) = field.get_mut(start..6) {
            slice.copy_from_slice(source);
        }
        field
    }

    fn fix_checksum(header: &mut [u8]) {
        header[148..156].copy_from_slice(b"        ");
        let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        let mut field = checksum_field_value(checksum);
        field[6] = 0;
        field[7] = b' ';
        header[148..156].copy_from_slice(&field);
    }

    fn tar_header(name: &str, size: u64, typeflag: u8) -> Vec<u8> {
        let mut header = vec![0u8; TAR_BLOCK];
        let name_bytes = name.as_bytes();
        let end = name_bytes.len().min(100);
        header[0..end].copy_from_slice(&name_bytes[0..end]);
        let size_text = format!("{size:o}");
        let size_start = 124usize;
        header[size_start..size_start + size_text.len()].copy_from_slice(size_text.as_bytes());
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        fix_checksum(&mut header);
        header
    }

    fn tar_bytes(entries: &[(&str, u64, u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, size, typeflag, data) in entries {
            out.extend(tar_header(name, *size, *typeflag));
            out.extend_from_slice(data);
            let remainder = data.len() % TAR_BLOCK;
            if remainder != 0 {
                out.extend(std::iter::repeat_n(0u8, TAR_BLOCK - remainder));
            }
        }
        out.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
        out
    }

    #[test]
    fn reads_regular_tar_members_and_skips_directories() {
        let data = tar_bytes(&[
            ("bin/", 0, b'5', b""),
            ("bin/app.elf", 8, b'0', b"APPBIN01"),
            ("docs/readme.txt", 3, b'0', b"hi\n"),
            ("link", 0, b'2', b""),
        ]);
        let contents = read_tar(&data, budget()).expect("tar parses");
        let regular: Vec<&str> = contents
            .members
            .iter()
            .filter(|member| member.kind == MemberKind::Regular)
            .map(|member| member.path.as_str())
            .collect();
        assert_eq!(regular, ["bin/app.elf", "docs/readme.txt"]);
        let skipped = contents
            .members
            .iter()
            .find(|member| member.path == "link")
            .expect("symlink member recorded");
        assert_eq!(skipped.kind, MemberKind::Skipped);
        assert_eq!(contents.notes, [] as [String; 0]);
    }

    #[test]
    fn rejects_trailing_truncation_after_the_last_block() {
        let mut data = tar_bytes(&[("app.elf", 4, b'0', b"abcd")]);
        let len = data.len();
        data.truncate(len - TAR_BLOCK - TAR_BLOCK + 16);
        let error = read_tar(&data, budget()).expect_err("truncated tar is rejected");
        assert!(error.to_string().contains("trailing"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn rejects_bad_header_checksum() {
        let mut data = tar_bytes(&[("app.elf", 4, b'0', b"abcd")]);
        data[0] = b'X';
        let error = read_tar(&data, budget()).expect_err("bad checksum is rejected");
        assert!(error.to_string().contains("checksum"));
    }

    #[test]
    fn oversized_entry_is_a_budget_note_not_an_error() {
        let data = tar_bytes(&[("big.elf", 2048, b'0', &[0u8; 2048])]);
        let contents = read_tar(&data, budget()).expect("budget note is not an error");
        assert!(contents
            .members
            .iter()
            .all(|member| member.kind == MemberKind::Skipped || member.data.len() <= 1024));
        assert!(contents
            .notes
            .iter()
            .any(|note| note.contains("per-entry budget")));
        assert!(contents.incomplete, "dropped content must be signaled");
    }

    #[test]
    fn fully_read_archive_is_not_marked_incomplete() {
        let data = tar_bytes(&[("app.elf", 8, b'0', b"APPBIN01")]);
        let contents = read_tar(&data, budget()).expect("tar parses");
        assert!(!contents.incomplete);
    }

    #[test]
    fn total_budget_stops_enumeration() {
        let mut data = Vec::new();
        for index in 0..8 {
            let name = format!("file{index}.bin");
            data.extend(tar_header(&name, 1024, b'0'));
            data.extend(std::iter::repeat_n(0u8, 1024));
        }
        data.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
        let contents = read_tar(&data, budget()).expect("total budget stops parsing");
        assert!(contents
            .notes
            .iter()
            .any(|note| note.contains("total budget")));
    }

    #[test]
    fn nonzero_trailing_data_after_the_marker_is_rejected() {
        let mut data = tar_bytes(&[("app.elf", 4, b'0', b"abcd")]);
        data.extend(std::iter::repeat_n(b'X', TAR_BLOCK));
        let error = read_tar(&data, budget()).expect_err("nonzero trailing data is rejected");
        assert!(error.to_string().contains("trailing"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn missing_end_of_archive_marker_is_rejected() {
        let mut data = tar_bytes(&[("app.elf", 4, b'0', b"abcd")]);
        let len = data.len();
        data.truncate(len - TAR_BLOCK * 2);
        let error = read_tar(&data, budget()).expect_err("missing marker is rejected");
        assert!(error.to_string().contains("trailing"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn truncated_end_of_archive_marker_is_rejected() {
        let mut data = tar_bytes(&[("app.elf", 4, b'0', b"abcd")]);
        let len = data.len();
        data.truncate(len - TAR_BLOCK);
        let error = read_tar(&data, budget()).expect_err("truncated marker is rejected");
        assert!(error.to_string().contains("trailing"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn base256_tar_sizes_reject_overflow_and_negative_values() {
        let mut overflowing = vec![0x80u8];
        overflowing.extend(std::iter::repeat_n(0xFF, 11));
        let error = parse_tar_number(Some(&overflowing)).expect_err("overflow is rejected");
        assert!(error.to_string().contains("too large"));
        assert_eq!(error.exit_code(), 2);

        let mut negative = vec![0xC0u8];
        negative.extend(std::iter::repeat_n(0, 11));
        let error = parse_tar_number(Some(&negative)).expect_err("negative values are rejected");
        assert!(error.to_string().contains("negative"));
        assert_eq!(error.exit_code(), 2);

        let mut valid = vec![0x80u8];
        valid.extend(std::iter::repeat_n(0, 10));
        valid.push(0x08);
        assert_eq!(
            parse_tar_number(Some(&valid)).expect("valid base-256 parses"),
            8
        );
    }

    #[test]
    fn duplicate_normalized_member_paths_flag_incomplete() {
        let data = tar_bytes(&[
            ("a/../dup.elf", 4, b'0', b"abcd"),
            ("dup.elf", 4, b'0', b"efgh"),
        ]);
        let contents = read_tar(&data, budget()).expect("tar parses");
        assert_eq!(contents.members.len(), 2);
        assert!(contents.incomplete);
        assert!(contents.notes.iter().any(|note| note.contains("duplicate")));
    }

    #[test]
    fn metadata_records_exhaust_the_entry_budget() {
        let count = budget().entries + 1;
        let mut data = Vec::new();
        for index in 0..count {
            data.extend(tar_header(&format!("PaxHeaders/{index}"), 0, b'x'));
        }
        data.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
        let contents = read_tar(&data, budget()).expect("cap handling is not an error");
        assert_eq!(contents.members, [] as [ArchiveMember; 0]);
        assert!(contents.incomplete);
        assert!(contents.notes.iter().any(|note| note.contains("entry cap")));
    }

    #[test]
    fn invalid_utf8_tar_member_names_are_skipped_as_unsupported() {
        let mut header = tar_header("placeholder", 4, b'0');
        header[0] = 0xFF;
        header[1] = 0xFE;
        header[2] = b'.';
        fix_checksum(&mut header);
        let mut data = header;
        data.extend_from_slice(b"abcd");
        data.extend(std::iter::repeat_n(0u8, TAR_BLOCK - 4));
        data.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
        let contents = read_tar(&data, budget()).expect("invalid names are skipped, not an error");
        let member = contents.members.first().expect("member recorded");
        assert_eq!(member.kind, MemberKind::Skipped);
        assert!(member
            .skip_reason
            .as_deref()
            .unwrap_or("")
            .contains("UTF-8"));
        assert!(contents.incomplete);
    }

    #[test]
    fn gzip_payload_expands_to_tar_members() {
        let tar = tar_bytes(&[("app.elf", 8, b'0', b"APPBIN01")]);
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar).expect("compress tar");
        let compressed = encoder.finish().expect("finish gzip stream");
        let contents = extract(&compressed, InputFormat::TarGz, "app.elf").expect("gzip extracts");
        assert_eq!(contents.members.len(), 1);
        assert_eq!(
            contents.members.first().map(|m| m.path.as_str()),
            Some("app.elf")
        );
    }

    #[test]
    fn corrupt_gzip_is_a_controlled_input_error() {
        let error = extract(b"\x1f\x8bnot-gzip-at-all", InputFormat::TarGz, "app.elf")
            .expect_err("corrupt gzip is rejected");
        assert!(error.to_string().contains("gzip"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn gzip_between_entry_and_total_caps_stays_within_budget() {
        let tar = tar_bytes(&[("app.elf", 8, b'0', b"APPBIN01")]);
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar).expect("compress tar");
        let compressed = encoder.finish().expect("finish gzip stream");
        match inflate_gzip(&compressed).expect("gzip inflates") {
            Inflated::Within(data) => assert_eq!(data, tar),
            Inflated::OverBudget => panic!("small fixture must not exceed the budget"),
        }
    }

    #[test]
    fn compressed_non_tar_non_elf_payload_yields_a_note() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(b"just some text").expect("compress text");
        let compressed = encoder.finish().expect("finish gzip stream");
        let contents = extract(&compressed, InputFormat::TarGz, "notes.txt").expect("extracts");
        assert_eq!(contents.members, [] as [ArchiveMember; 0]);
        assert!(contents.notes.iter().any(|note| note.contains("neither")));
    }

    #[test]
    fn unsafe_member_paths_are_skipped() {
        let data = tar_bytes(&[("../escape.elf", 4, b'0', b"abcd")]);
        let contents = read_tar(&data, budget()).expect("tar parses");
        let member = contents.members.first().expect("member recorded");
        assert_eq!(member.kind, MemberKind::Skipped);
        assert!(member
            .skip_reason
            .as_deref()
            .unwrap_or("")
            .contains("unsafe"));
    }

    #[test]
    fn multi_member_gzip_streams_are_fully_decoded() {
        let tar = tar_bytes(&[("app.elf", 8, b'0', b"APPBIN01")]);
        let split = TAR_BLOCK.saturating_add(8);
        let mut first = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        first
            .write_all(tar.get(..split).unwrap_or(&[]))
            .expect("write first gzip member");
        let first = first.finish().expect("finish first gzip member");
        let mut second = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        second
            .write_all(tar.get(split..).unwrap_or(&[]))
            .expect("write second gzip member");
        let second = second.finish().expect("finish second gzip member");
        let mut compressed = first;
        compressed.extend_from_slice(&second);
        let contents = extract(&compressed, InputFormat::TarGz, "app.elf").expect("gzip extracts");
        assert_eq!(contents.members.len(), 1);
        assert_eq!(
            contents.members.first().map(|member| member.path.as_str()),
            Some("app.elf")
        );
        assert!(!contents.incomplete);
    }

    #[test]
    fn pax_size_override_changes_member_bounds() {
        let record = b"22 path=pax/sized.elf\n11 size=42\n";
        let data = vec![b'D'; 42];
        let mut archive = Vec::new();
        archive.extend(tar_header("pax/sized.elf", record.len() as u64, b'x'));
        archive.extend_from_slice(record);
        archive.extend(std::iter::repeat_n(0u8, TAR_BLOCK - record.len()));
        archive.extend(tar_header("sized.elf", 0, b'0'));
        archive.extend_from_slice(&data);
        archive.extend(std::iter::repeat_n(0u8, TAR_BLOCK - data.len()));
        archive.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
        let contents = read_tar(&archive, budget()).expect("pax size tar parses");
        let member = contents.members.first().expect("member recorded");
        assert_eq!(member.path, "pax/sized.elf");
        assert_eq!(member.data.len(), 42);
        assert_eq!(member.data, data);
    }

    #[test]
    fn solaris_x_header_applies_to_the_next_member_only() {
        let record = b"10 size=8\n";
        let mut archive = Vec::new();
        archive.extend(tar_header("PaxHeaders/X", record.len() as u64, b'X'));
        archive.extend_from_slice(record);
        archive.extend(std::iter::repeat_n(0u8, TAR_BLOCK - record.len()));
        archive.extend(tar_header("one.bin", 0, b'0'));
        archive.extend_from_slice(b"ONEBIN!!");
        archive.extend(std::iter::repeat_n(0u8, TAR_BLOCK - 8));
        archive.extend(tar_header("two.bin", 4, b'0'));
        archive.extend_from_slice(b"two!");
        archive.extend(std::iter::repeat_n(0u8, TAR_BLOCK - 4));
        archive.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
        let contents = read_tar(&archive, budget()).expect("solaris X tar parses");
        assert_eq!(contents.members.len(), 2);
        let first = &contents.members[0];
        assert_eq!(first.path, "one.bin");
        assert_eq!(first.data, b"ONEBIN!!");
        let second = &contents.members[1];
        assert_eq!(second.path, "two.bin");
        assert_eq!(second.data, b"two!");
    }

    #[test]
    fn pax_records_are_length_prefixed_and_declare_overrides() {
        let record = b"20 path=bin/app.elf\n10 size=8\n";
        let overrides = parse_pax_records(record).expect("valid pax records");
        assert_eq!(overrides.path.as_deref(), Some("bin/app.elf"));
        assert_eq!(overrides.size, Some(8));

        let malformed = b"30 path=short\n";
        let error = parse_pax_records(malformed).expect_err("malformed length is rejected");
        assert!(error.to_string().contains("pax record"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn tar_member_name_comes_from_a_pax_path_record() {
        let record = b"26 path=pax/long-name.elf\n";
        let mut data = Vec::new();
        data.extend(tar_header(
            "PaxHeaders/short.elf",
            record.len() as u64,
            b'x',
        ));
        data.extend(record);
        data.extend(std::iter::repeat_n(0u8, TAR_BLOCK - record.len()));
        data.extend(tar_header("short.elf", 4, b'0'));
        data.extend(b"abcd");
        data.extend(std::iter::repeat_n(0u8, TAR_BLOCK - 4));
        data.extend(tar_header("other.elf", 4, b'0'));
        data.extend(b"efgh");
        data.extend(std::iter::repeat_n(0u8, TAR_BLOCK - 4));
        data.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
        let contents = read_tar(&data, budget()).expect("pax tar parses");
        let paths: Vec<&str> = contents
            .members
            .iter()
            .map(|member| member.path.as_str())
            .collect();
        assert!(paths.contains(&"pax/long-name.elf"), "paths were {paths:?}");
        assert!(paths.contains(&"other.elf"), "paths were {paths:?}");
        assert!(!paths.contains(&"short.elf"), "paths were {paths:?}");
    }

    #[test]
    fn zip_roundtrip_extracts_regular_entries() {
        let zip = build_zip(&[TestZipEntry::stored("bin/app.elf", b"APPBIN01")]);
        let contents = read_zip(&zip, budget()).expect("zip parses");
        assert_eq!(contents.members.len(), 1);
        assert_eq!(
            contents.members.first().map(|m| m.path.as_str()),
            Some("bin/app.elf")
        );
        assert_eq!(
            contents.members.first().map(|m| m.data.as_slice()),
            Some(b"APPBIN01".as_slice())
        );
        assert!(!contents.incomplete);
    }

    #[test]
    fn unsafe_zip_member_paths_mark_the_archive_incomplete() {
        let zip = build_zip(&[
            TestZipEntry::stored("app/good.elf", b"GOOD"),
            TestZipEntry::stored("../evil.so", b"EVIL"),
        ]);
        let contents = read_zip(&zip, budget()).expect("zip parses");
        assert!(contents.incomplete);
        let regular: Vec<&str> = contents
            .members
            .iter()
            .filter(|member| member.kind == MemberKind::Regular)
            .map(|member| member.path.as_str())
            .collect();
        assert_eq!(regular, ["app/good.elf"]);
        assert!(contents.members.iter().any(|member| {
            member.path == "../evil.so"
                && member
                    .skip_reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("unsafe")
        }));
    }

    #[test]
    fn zip_without_eocd_is_rejected() {
        let error = read_zip(b"not a zip archive at all", budget()).expect_err("rejected");
        assert!(error.to_string().contains("end-of-central-directory"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn zip64_markers_yield_an_explicit_note_not_a_silent_empty_archive() {
        let mut zip = Vec::new();
        zip.extend(ZIP_EOCD_SIG);
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0xFFFFu16.to_le_bytes());
        zip.extend(0xFFFFu16.to_le_bytes());
        zip.extend(0xFFFF_FFFFu32.to_le_bytes());
        zip.extend(0xFFFF_FFFFu32.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        let contents = read_zip(&zip, budget()).expect("zip64 marker archive parses");
        assert_eq!(contents.members, [] as [ArchiveMember; 0]);
        assert!(
            contents
                .notes
                .iter()
                .any(|note| note.contains("zip64") && note.contains("not analyzed")),
            "notes were {:?}",
            contents.notes
        );
    }

    #[test]
    fn unsupported_zip_method_is_skipped_with_reason() {
        let mut entry = TestZipEntry::stored("app.bin", b"");
        entry.method = 99;
        entry.crc = crc32(b"");
        let zip = build_zip(&[entry]);
        let contents = read_zip(&zip, budget()).expect("zip parses");
        let member = contents.members.first().expect("member recorded");
        assert_eq!(member.kind, MemberKind::Skipped);
        assert!(member
            .skip_reason
            .as_deref()
            .unwrap_or("")
            .contains("compression method"));
    }

    #[test]
    fn encrypted_zip_entries_are_skipped_with_incomplete() {
        let mut entry = TestZipEntry::stored("secret.bin", b"ENCRYPTED");
        entry.flags = 0x0001;
        let zip = build_zip(&[entry]);
        let contents =
            read_zip(&zip, budget()).expect("encrypted entries are skipped, not an error");
        let member = contents.members.first().expect("member recorded");
        assert_eq!(member.kind, MemberKind::Skipped);
        assert!(member
            .skip_reason
            .as_deref()
            .unwrap_or("")
            .contains("encrypted"));
        assert!(contents.incomplete);
    }

    #[test]
    fn corrupted_deflate_crc_is_a_controlled_error() {
        let payload = b"APPBIN01";
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(payload).expect("compress payload");
        let compressed = encoder.finish().expect("finish deflate stream");
        let compressed_len = u64::try_from(compressed.len()).unwrap_or(u64::MAX);
        let entry = TestZipEntry {
            name: b"app.elf".to_vec(),
            flags: 0x0800,
            method: 8,
            crc: crc32(payload).wrapping_add(1),
            payload: compressed,
            compressed_size: compressed_len,
            uncompressed_size: u64::try_from(payload.len()).unwrap_or(u64::MAX),
        };
        let zip = build_zip(&[entry]);
        let error = read_zip(&zip, budget()).expect_err("CRC mismatch is rejected");
        let message = error.to_string();
        assert!(message.contains("app.elf"), "message was {message}");
        assert!(message.contains("CRC"), "message was {message}");
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn duplicate_zip_member_paths_flag_incomplete() {
        let zip = build_zip(&[
            TestZipEntry::stored("dup.elf", b"AAAA"),
            TestZipEntry::stored("dup.elf", b"BBBB"),
        ]);
        let contents = read_zip(&zip, budget()).expect("zip parses");
        assert_eq!(contents.members.len(), 2);
        assert!(contents.incomplete);
        assert!(contents.notes.iter().any(|note| note.contains("duplicate")));
    }

    #[test]
    fn stored_zip_entry_over_the_entry_budget_is_not_analyzed() {
        let payload = vec![0u8; 2048];
        let zip = build_zip(&[TestZipEntry::stored("big.bin", &payload)]);
        let contents = read_zip(&zip, budget()).expect("budget handling is not an error");
        assert_eq!(contents.members, [] as [ArchiveMember; 0]);
        assert!(contents
            .notes
            .iter()
            .any(|note| note.contains("stored bytes")));
        assert!(contents.incomplete);
    }

    #[test]
    fn invalid_utf8_zip_member_names_are_skipped_as_unsupported() {
        let mut entry = TestZipEntry::stored("placeholder.bin", b"DATA");
        entry.name = vec![0xC3, 0x28];
        let zip = build_zip(&[entry]);
        let contents = read_zip(&zip, budget()).expect("invalid names are skipped, not an error");
        let member = contents.members.first().expect("member recorded");
        assert_eq!(member.kind, MemberKind::Skipped);
        assert!(member
            .skip_reason
            .as_deref()
            .unwrap_or("")
            .contains("UTF-8"));
        assert!(contents.incomplete);
    }

    #[test]
    fn unflagged_non_ascii_zip_member_names_are_skipped_as_unsupported() {
        let mut entry = TestZipEntry::stored("placeholder.bin", b"DATA");
        entry.name = vec![0xC3, 0xA9, b'.', b'e', b'l', b'f'];
        entry.flags = 0;
        let zip = build_zip(&[entry]);
        let contents = read_zip(&zip, budget()).expect("CP437 names are skipped, not an error");
        let member = contents.members.first().expect("member recorded");
        assert_eq!(member.kind, MemberKind::Skipped);
        assert!(member
            .skip_reason
            .as_deref()
            .unwrap_or("")
            .contains("CP437"));
        assert!(contents.incomplete);
    }

    #[test]
    fn zip_entry_count_mismatch_is_a_controlled_error() {
        let mut zip = build_zip(&[TestZipEntry::stored("app.elf", b"DATA")]);
        let eocd_start = zip.len() - 22;
        zip[eocd_start + 8..eocd_start + 10].copy_from_slice(&3u16.to_le_bytes());
        zip[eocd_start + 10..eocd_start + 12].copy_from_slice(&3u16.to_le_bytes());
        let error = read_zip(&zip, budget()).expect_err("count mismatch is rejected");
        assert!(error.to_string().contains("declares"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn zip_central_records_with_empty_names_are_rejected() {
        let mut entry = TestZipEntry::stored("app.elf", b"DATA");
        entry.name.clear();
        let zip = build_zip(&[entry]);
        let error = read_zip(&zip, budget()).expect_err("empty names are rejected");
        assert_eq!(error.exit_code(), 2);
    }

    struct TestZipEntry {
        name: Vec<u8>,
        flags: u16,
        method: u16,
        crc: u32,
        payload: Vec<u8>,
        compressed_size: u64,
        uncompressed_size: u64,
    }

    impl TestZipEntry {
        fn stored(name: &str, payload: &[u8]) -> TestZipEntry {
            let size = u64::try_from(payload.len()).unwrap_or(u64::MAX);
            TestZipEntry {
                name: name.as_bytes().to_vec(),
                flags: 0x0800,
                method: 0,
                crc: crc32(payload),
                payload: payload.to_vec(),
                compressed_size: size,
                uncompressed_size: size,
            }
        }
    }

    fn build_zip(entries: &[TestZipEntry]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut offsets: Vec<u32> = Vec::new();
        for entry in entries {
            offsets.push(u32::try_from(out.len()).unwrap_or(u32::MAX));
            out.extend_from_slice(ZIP_LOCAL_SIG);
            out.extend(20u16.to_le_bytes());
            out.extend(entry.flags.to_le_bytes());
            out.extend(entry.method.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(entry.crc.to_le_bytes());
            out.extend(
                u32::try_from(entry.compressed_size)
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend(
                u32::try_from(entry.uncompressed_size)
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend(
                u16::try_from(entry.name.len())
                    .unwrap_or(u16::MAX)
                    .to_le_bytes(),
            );
            out.extend(0u16.to_le_bytes());
            out.extend_from_slice(&entry.name);
            out.extend_from_slice(&entry.payload);
        }
        let central_start = out.len();
        for (entry, offset) in entries.iter().zip(offsets) {
            out.extend_from_slice(ZIP_CENTRAL_SIG);
            out.extend(20u16.to_le_bytes());
            out.extend(20u16.to_le_bytes());
            out.extend(entry.flags.to_le_bytes());
            out.extend(entry.method.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(entry.crc.to_le_bytes());
            out.extend(
                u32::try_from(entry.compressed_size)
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend(
                u32::try_from(entry.uncompressed_size)
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend(
                u16::try_from(entry.name.len())
                    .unwrap_or(u16::MAX)
                    .to_le_bytes(),
            );
            out.extend(0u16.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(0u32.to_le_bytes());
            out.extend(offset.to_le_bytes());
            out.extend_from_slice(&entry.name);
        }
        let central_size = out.len() - central_start;
        out.extend_from_slice(ZIP_EOCD_SIG);
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(
            u16::try_from(entries.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        out.extend(
            u16::try_from(entries.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        out.extend(
            u32::try_from(central_size)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend(
            u32::try_from(central_start)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend(0u16.to_le_bytes());
        out
    }
}
