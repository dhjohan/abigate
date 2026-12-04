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
            let mut value: u64 = 0;
            for byte in field.iter().skip(1) {
                value = value
                    .checked_shl(8)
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

fn c_string(field: Option<&[u8]>) -> String {
    let Some(field) = field else {
        return String::new();
    };
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    String::from_utf8_lossy(field.get(..end).unwrap_or(&[])).into_owned()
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
    let mut pending_name: Option<String> = None;
    let mut pending_size: Option<u64> = None;
    let mut global_overrides = PaxOverrides::default();
    let mut total: u64 = 0;
    while let Some(header) = data.get(offset..offset + TAR_BLOCK) {
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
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
        let name = c_string(header.get(0..100));
        let prefix = c_string(header.get(345..500));
        let raw_name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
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
                pending_name = Some(c_string(Some(member_data)));
            }
            b'K' => {
                contents.incomplete = true;
                contents
                    .notes
                    .push("tar long link metadata members are not extracted".to_string());
            }
            b'x' => {
                let overrides = parse_pax_records(member_data)?;
                if overrides.path.is_some() {
                    pending_name = overrides.path;
                }
                pending_size = overrides.size;
            }
            b'g' | b'X' => {
                global_overrides = parse_pax_records(member_data)?;
            }
            _ => {
                let effective = pending_name
                    .take()
                    .or_else(|| global_overrides.path.clone())
                    .unwrap_or(raw_name);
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
                if kind == MemberKind::Regular {
                    if let Some(reason) =
                        budget_exceeded(&mut contents, &effective, effective_size, total, budget)
                    {
                        if reason.is_terminal {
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
                    contents.members.push(ArchiveMember {
                        path,
                        kind: MemberKind::Regular,
                        data: member_data.to_vec(),
                        skip_reason: None,
                    });
                    if contents.members.len() >= budget.entries {
                        let has_more = data
                            .get(next_offset..)
                            .is_some_and(|rest| !rest.is_empty() && !rest.iter().all(|b| *b == 0));
                        if has_more {
                            contents.incomplete = true;
                            contents.notes.push(format!(
                                "archive entry cap ({}) reached; remaining members were not enumerated",
                                budget.entries
                            ));
                            break;
                        }
                    }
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
    let trailing = data.len().saturating_sub(offset);
    if trailing > 0 && trailing < TAR_BLOCK {
        return Err(input_error(
            "tar footer",
            format!("{trailing} trailing byte(s) after the last 512-byte block"),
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

struct ZipEntry {
    name: String,
    method: u16,
    compressed_size: u64,
    local_offset: u64,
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

fn read_zip_entries(data: &[u8]) -> Result<(Vec<ZipEntry>, Vec<String>, bool)> {
    let mut notes: Vec<String> = Vec::new();
    let eocd = find_eocd(data)
        .ok_or_else(|| input_error("zip end-of-central-directory", "record not found"))?;
    let entry_count = u16_at(data, eocd + 10)
        .ok_or_else(|| input_error("zip end-of-central-directory", "entry count is unreadable"))?;
    let central_size = u32_at(data, eocd + 12)
        .ok_or_else(|| input_error("zip central directory", "size is unreadable"))?;
    let central_offset = u32_at(data, eocd + 16)
        .ok_or_else(|| input_error("zip central directory", "offset is unreadable"))?;
    if entry_count == 0xFFFF || central_size == 0xFFFF_FFFF || central_offset == 0xFFFF_FFFF {
        notes.push(
            "zip64 markers present in the end-of-central-directory record; zip64 entries are not analyzed in Phase 6"
                .to_string(),
        );
        return Ok((Vec::new(), notes, true));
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
    while let Some(header) = central.get(position..position + 46) {
        if header.get(..4) != Some(ZIP_CENTRAL_SIG) {
            return Err(input_error(
                "zip central directory",
                format!("bad record signature at entry {position}"),
            ));
        }
        let method = u16_at(central, position + 10).ok_or_else(|| {
            input_error("zip central directory", "compression method is unreadable")
        })?;
        let compressed_size = u32_at(central, position + 20).unwrap_or(0);
        let name_len = u16_at(central, position + 28).unwrap_or(0);
        let extra_len = u16_at(central, position + 30).unwrap_or(0);
        let comment_len = u16_at(central, position + 32).unwrap_or(0);
        let local_offset = u32_at(central, position + 42).unwrap_or(0);
        let name_start = position + 46;
        let name_end = name_start
            .checked_add(usize::from(name_len))
            .ok_or_else(|| input_error("zip central directory", "name length is out of bounds"))?;
        let name = c_string(central.get(name_start..name_end));
        let next = position
            .checked_add(46)
            .and_then(|base| base.checked_add(usize::from(name_len)))
            .and_then(|base| base.checked_add(usize::from(extra_len)))
            .and_then(|base| base.checked_add(usize::from(comment_len)))
            .ok_or_else(|| input_error("zip central directory", "entry size is out of bounds"))?;
        if !name.is_empty() {
            entries.push(ZipEntry {
                name,
                method,
                compressed_size: u64::from(compressed_size),
                local_offset: u64::from(local_offset),
            });
        }
        if next <= position {
            return Err(input_error(
                "zip central directory",
                "entry does not advance",
            ));
        }
        position = next;
    }
    if position != central.len() {
        notes.push(
            "zip central directory has trailing bytes after the last complete record".to_string(),
        );
        incomplete = true;
    }
    let declared_entries = usize::from(entry_count);
    if declared_entries != entries.len() {
        notes.push(format!(
            "zip end-of-central-directory declares {declared_entries} entries but {count} complete central records were parsed",
            count = entries.len()
        ));
        incomplete = true;
    }
    Ok((entries, notes, incomplete))
}

fn read_zip(data: &[u8], budget: ArchiveBudget) -> Result<ArchiveContents> {
    let (entries, notes, incomplete) = read_zip_entries(data)?;
    let mut contents = ArchiveContents {
        members: Vec::new(),
        notes,
        incomplete,
    };
    let mut total: u64 = 0;
    for entry in entries {
        if entry.name.ends_with('/') {
            if let Some(path) = normalize_member_path(&entry.name) {
                contents.members.push(ArchiveMember {
                    path,
                    kind: MemberKind::Skipped,
                    data: Vec::new(),
                    skip_reason: Some("directory entry".to_string()),
                });
            }
            continue;
        }
        if contents.members.len() >= budget.entries {
            contents.notes.push(format!(
                "archive entry cap ({}) reached; remaining members were not enumerated",
                budget.entries
            ));
            contents.incomplete = true;
            break;
        }
        let local_offset = usize::try_from(entry.local_offset)
            .map_err(|_| input_error("zip local header", "offset is out of bounds"))?;
        let Some(signature) = data.get(local_offset..local_offset + 4) else {
            return Err(input_error(
                "zip local header",
                format!("member {} has no local header", entry.name),
            ));
        };
        if signature != ZIP_LOCAL_SIG {
            return Err(input_error(
                "zip local header",
                format!("member {} has a bad local header signature", entry.name),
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
                format!("member {} extends past the end of the archive", entry.name),
            ));
        };
        let Some(path) = normalize_member_path(&entry.name) else {
            contents.members.push(ArchiveMember {
                path: entry.name.clone(),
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
                        input_error("zip deflate stream", format!("{}: {error}", entry.name))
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
        header[148..156].copy_from_slice(b"        ");
        let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        let mut field = checksum_field_value(checksum);
        field[6] = 0;
        field[7] = b' ';
        header[148..156].copy_from_slice(&field);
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
        let mut zip = Vec::new();
        let name = b"bin/app.elf";
        let data = b"APPBIN01";
        let crc = crc32(data);
        zip.extend(ZIP_LOCAL_SIG);
        zip.extend(20u16.to_le_bytes());
        zip.extend(2048u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(crc.to_le_bytes());
        zip.extend(u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
        zip.extend(u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
        zip.extend(u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend_from_slice(name);
        zip.extend_from_slice(data);
        let local_size = zip.len();
        let central_start = local_size;
        zip.extend(ZIP_CENTRAL_SIG);
        zip.extend(20u16.to_le_bytes());
        zip.extend(20u16.to_le_bytes());
        zip.extend(2048u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(crc.to_le_bytes());
        zip.extend(u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
        zip.extend(u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
        zip.extend(u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u32.to_le_bytes());
        zip.extend(0u32.to_le_bytes());
        zip.extend_from_slice(name);
        let central_size = zip.len() - central_start;
        zip.extend(ZIP_EOCD_SIG);
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(1u16.to_le_bytes());
        zip.extend(1u16.to_le_bytes());
        zip.extend(
            u32::try_from(central_size)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        zip.extend(
            u32::try_from(central_start)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        zip.extend(0u16.to_le_bytes());
        let contents = read_zip(&zip, budget()).expect("zip parses");
        assert_eq!(contents.members.len(), 1);
        assert_eq!(
            contents.members.first().map(|m| m.path.as_str()),
            Some("bin/app.elf")
        );
        assert_eq!(
            contents.members.first().map(|m| m.data.as_slice()),
            Some(data.as_slice())
        );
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
        let mut zip = Vec::new();
        let name = b"app.bin";
        let crc = crc32(b"");
        zip.extend(ZIP_LOCAL_SIG);
        zip.extend(20u16.to_le_bytes());
        zip.extend(2048u16.to_le_bytes());
        zip.extend(99u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(crc.to_le_bytes());
        zip.extend(0u32.to_le_bytes());
        zip.extend(0u32.to_le_bytes());
        zip.extend(u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend_from_slice(name);
        let local_size = zip.len();
        zip.extend(ZIP_CENTRAL_SIG);
        zip.extend(20u16.to_le_bytes());
        zip.extend(20u16.to_le_bytes());
        zip.extend(2048u16.to_le_bytes());
        zip.extend(99u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(crc.to_le_bytes());
        zip.extend(0u32.to_le_bytes());
        zip.extend(0u32.to_le_bytes());
        zip.extend(u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u32.to_le_bytes());
        zip.extend(0u32.to_le_bytes());
        zip.extend_from_slice(name);
        let central_size = zip.len() - local_size;
        zip.extend(ZIP_EOCD_SIG);
        zip.extend(0u16.to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        zip.extend(1u16.to_le_bytes());
        zip.extend(1u16.to_le_bytes());
        zip.extend(
            u32::try_from(central_size)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        zip.extend(u32::try_from(local_size).unwrap_or(u32::MAX).to_le_bytes());
        zip.extend(0u16.to_le_bytes());
        let contents = read_zip(&zip, budget()).expect("zip parses");
        let member = contents.members.first().expect("member recorded");
        assert_eq!(member.kind, MemberKind::Skipped);
        assert!(member
            .skip_reason
            .as_deref()
            .unwrap_or("")
            .contains("compression method"));
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for byte in data {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                let mask = (!crc & 1).wrapping_sub(1) & 0xEDB8_8320;
                crc = (crc >> 1) ^ mask;
            }
        }
        !crc
    }
}
