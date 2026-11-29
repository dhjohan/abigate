use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use gimli::read::{CieOrFde, UnwindSection};
use gimli::{BaseAddresses, EhFrame, LittleEndian};
use iced_x86::{CpuidFeature, Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter};
use object::read::{Object, ObjectSection};
use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{compress_to_vec, CompressionLevel};
use ruzstd::io::Read;

fn fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/minimal-x86_64.elf")
}

fn inspect_elf(path: &Path) -> Result<(Vec<String>, Vec<u8>, Vec<u8>), Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let file = object::File::parse(bytes.as_slice())?;

    if file.architecture() != object::Architecture::X86_64 {
        return Err(format!("expected x86-64 fixture, got {:?}", file.architecture()).into());
    }

    let mut section_names = Vec::new();
    let mut text = Vec::new();
    let mut eh_frame = Vec::new();
    for section in file.sections() {
        let name = section.name()?.to_string();
        section_names.push(name.clone());
        match name.as_str() {
            ".text" => text = section.data()?.to_vec(),
            ".eh_frame" => eh_frame = section.data()?.to_vec(),
            _ => {}
        }
    }

    if text.is_empty() || eh_frame.is_empty() {
        return Err("fixture is missing .text or .eh_frame".into());
    }
    Ok((section_names, text, eh_frame))
}

fn recover_eh_frame_ranges(eh_frame: &[u8]) -> Result<Vec<std::ops::Range<u64>>, Box<dyn Error>> {
    let eh_frame = EhFrame::new(eh_frame, LittleEndian);
    let bases = BaseAddresses::default();
    let mut entries = eh_frame.entries(&bases);
    let mut ranges = Vec::new();

    while let Some(entry) = entries.next()? {
        if let CieOrFde::Fde(partial) = entry {
            let fde =
                partial.parse(|section, bases, offset| section.cie_from_offset(bases, offset))?;
            let start = fde.initial_address();
            let len = fde.len();
            ranges.push(start..start.saturating_add(len));
        }
    }

    Ok(ranges)
}

fn decode_x86(text: &[u8]) -> Result<(Vec<String>, bool), Box<dyn Error>> {
    let mut decoder = Decoder::with_ip(64, text, 0x1000, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut instruction = Instruction::default();
    let mut formatted = Vec::new();
    let mut saw_avx2 = false;

    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            return Err(format!("invalid instruction at {:#x}", instruction.ip()).into());
        }
        let mut text_repr = String::new();
        formatter.format(&instruction, &mut text_repr);
        if instruction.cpuid_features().contains(&CpuidFeature::AVX2) {
            saw_avx2 = true;
        }
        formatted.push(format!("{:#x}: {}", instruction.ip(), text_repr));
    }

    Ok((formatted, saw_avx2))
}

fn roundtrip_zstd() -> Result<(usize, usize), Box<dyn Error>> {
    let original: Vec<u8> = b"abigate phase 0 zstd spike\n"
        .iter()
        .copied()
        .cycle()
        .take(4096)
        .collect();
    let compressed = compress_to_vec(original.as_slice(), CompressionLevel::Fastest);
    let mut decoder = StreamingDecoder::new(compressed.as_slice())?;
    let mut decoded = Vec::new();
    decoder.read_to_end(&mut decoded)?;
    if decoded != original {
        return Err("ruzstd round trip mismatch".into());
    }
    Ok((compressed.len(), decoded.len()))
}

fn run_all() -> Result<(), Box<dyn Error>> {
    let path = fixture_path();
    let (sections, text, eh_frame) = inspect_elf(&path)?;
    println!("object: parsed {} as x86-64", path.display());
    println!("object: sections = {}", sections.join(", "));

    let ranges = recover_eh_frame_ranges(&eh_frame)?;
    if ranges.len() != 1 || (ranges[0].end - ranges[0].start) as usize != text.len() {
        return Err(format!(
            "gimli: unexpected FDE ranges {ranges:?} for {} text bytes",
            text.len()
        )
        .into());
    }
    println!(
        "gimli: recovered {} FDE range(s): {:?}",
        ranges.len(),
        ranges
    );

    let (instructions, saw_avx2) = decode_x86(&text)?;
    if !saw_avx2 {
        return Err("iced-x86: AVX2 CPUID feature was not detected".into());
    }
    println!(
        "iced-x86: decoded {} instructions; AVX2 detected",
        instructions.len()
    );
    for instruction in &instructions {
        println!("  {instruction}");
    }

    let (compressed_len, decoded_len) = roundtrip_zstd()?;
    println!(
        "ruzstd: {decoded_len} bytes -> {compressed_len} compressed bytes -> {decoded_len} bytes"
    );

    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    run_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_dependency_spikes_pass() {
        run_all().expect("dependency spike failed");
    }
}
