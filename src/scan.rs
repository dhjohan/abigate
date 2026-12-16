use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic};
use object::elf;
use object::read::elf::{ElfFile64, ProgramHeader};
use object::read::{Object, ObjectSection, ObjectSymbol};
use object::{Endianness, SectionFlags};

use crate::cpu;
use crate::deadline::Deadline;
use crate::dispatch;
use crate::ehframe;
use crate::error::elf_input_error as input_error;
use crate::error::Result;
use crate::input::{MAX_CALL_EDGES, MAX_FUNCTIONS};

/// One decoded instruction kept as evidence (capped at `MAX_EVIDENCE_SAMPLES`,
/// in decode order, so output is deterministic).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstructionSample {
    pub virtual_address: u64,
    pub file_offset: u64,
    pub section: String,
    pub code: String,
    pub features: Vec<String>,
    pub function: Option<String>,
    pub startup: bool,
    pub startup_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionRange {
    pub start: u64,
    pub end: u64,
    pub section_index: usize,
    pub name: Option<String>,
    pub startup: bool,
    pub startup_reason: Option<String>,
    pub features: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchIdiom {
    pub function: Option<String>,
    pub start: u64,
    pub cpuid: bool,
    pub xgetbv: bool,
    /// Phase 12 proof that the idiom's conditional branch gates every
    /// requirement-bearing instruction of this function. `None` for every
    /// unproven site, which keeps the `UNKNOWN_DISPATCH` finding.
    pub proof: Option<crate::dispatch::GuardProof>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupRange {
    pub start: u64,
    pub end: u64,
    pub reason: String,
}

/// Where the recovered function ranges came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FunctionRecovery {
    /// No `.eh_frame` section and no usable symbol-table range.
    #[default]
    None,
    /// Function ranges came from `.eh_frame` FDEs.
    EhFrame,
    /// Function ranges came from the symbol table; the artifact has no
    /// `.eh_frame` section.
    Symtab,
    /// `.eh_frame` was present but yielded no usable executable range, so
    /// function ranges came from the symbol table and unwind-based function
    /// boundaries are unknown.
    SymtabFallback,
    /// `.eh_frame` was present but yielded no usable executable range and no
    /// symbol table was available.
    EhFrameUnusable,
}

/// The sweep decodes raw bytes, so it may include non-code data (jump tables,
/// constant pools); evaluators must word findings accordingly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstructionScan {
    pub observed_features: BTreeSet<String>,
    pub startup_features: BTreeSet<String>,
    /// CPUID features outside the curated mapping, preserved raw so the
    /// evaluator can report `ANALYSIS_LIMIT` instead of dropping them.
    pub unmapped_features: Vec<String>,
    pub observed_level: Option<String>,
    pub executable_bytes: u64,
    pub decoded_bytes: u64,
    pub instruction_count: u64,
    pub unknown_instructions: u32,
    pub truncated: bool,
    pub samples: Vec<InstructionSample>,
    pub functions: Vec<FunctionRange>,
    pub has_eh_frame: bool,
    pub has_symtab: bool,
    pub functions_total_estimate: Option<u32>,
    pub eh_frame_truncated: bool,
    pub duplicate_functions: u32,
    pub uncovered_executable_bytes: u64,
    pub init_array_partial: bool,
    pub eh_frame_error: Option<String>,
    pub call_edges: Vec<(u64, u64)>,
    pub unresolved_indirect_edges: u32,
    pub dispatch: Vec<DispatchIdiom>,
    /// Features observed outside every recovered function range. Such an
    /// instruction has no function provenance, so no guard proof can cover it
    /// and the evaluator must keep its `UNGUARDED_ISA` finding.
    pub linear_region_features: BTreeSet<String>,
    /// Function recovery stopped early because a limit was reached.
    pub functions_capped: bool,
    /// Direct call-edge collection stopped early because `MAX_CALL_EDGES`
    /// was reached.
    pub call_edges_capped: bool,
    /// Which source the recovered function ranges came from.
    pub function_recovery: FunctionRecovery,
}

struct ScanUnit<'a> {
    data: &'a [u8],
    base_ip: u64,
    base_file_offset: u64,
    section: String,
    function: Option<String>,
    function_index: Option<usize>,
    startup: bool,
    startup_reason: Option<String>,
}

struct ScanLimits {
    bytes: u64,
    instructions: u64,
    samples: usize,
    call_edges: u64,
}

fn scan_slice(unit: &ScanUnit<'_>, limits: &ScanLimits, scan: &mut InstructionScan) -> Result<()> {
    scan.executable_bytes += unit.data.len() as u64;
    let mut decoder = Decoder::with_ip(64, unit.data, unit.base_ip, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut has_cpuid = false;
    let mut has_xgetbv = false;
    let mut pos = 0usize;
    while pos < unit.data.len() {
        if scan.decoded_bytes >= limits.bytes || scan.instruction_count >= limits.instructions {
            scan.truncated = true;
            return Ok(());
        }
        decoder
            .set_position(pos)
            .map_err(|error| input_error("decoder position", error))?;
        decoder.set_ip(unit.base_ip + pos as u64);
        decoder.decode_out(&mut instruction);
        let len = instruction.len();
        if instruction.is_invalid() || len == 0 {
            scan.unknown_instructions += 1;
            scan.decoded_bytes += 1;
            pos += 1;
            continue;
        }
        match instruction.mnemonic() {
            Mnemonic::Cpuid => has_cpuid = true,
            Mnemonic::Xgetbv => has_xgetbv = true,
            _ => {}
        }
        match instruction.flow_control() {
            FlowControl::Call => {
                if (scan.call_edges.len() as u64) < limits.call_edges {
                    scan.call_edges
                        .push((instruction.ip(), instruction.near_branch_target()));
                } else {
                    scan.call_edges_capped = true;
                }
            }
            FlowControl::IndirectCall => {
                scan.unresolved_indirect_edges += 1;
            }
            _ => {}
        }
        let mut mapped = BTreeSet::new();
        let mut unmapped = Vec::new();
        cpu::map_cpuid_features(instruction.cpuid_features(), &mut mapped, &mut unmapped);
        cpu::map_mnemonic_features(instruction.mnemonic(), &mut mapped);
        for feature in &mapped {
            scan.observed_features.insert(feature.clone());
            if unit.startup {
                scan.startup_features.insert(feature.clone());
            }
        }
        if let Some(index) = unit.function_index {
            let Some(function) = scan.functions.get_mut(index) else {
                return Err(input_error(
                    "scan function index",
                    format!("index {index} is out of bounds"),
                ));
            };
            function.features.extend(mapped.iter().cloned());
        } else {
            scan.linear_region_features.extend(mapped.iter().cloned());
        }
        for feature in &unmapped {
            if !scan.unmapped_features.contains(feature) {
                scan.unmapped_features.push(feature.clone());
            }
        }
        let class_samples = scan
            .samples
            .iter()
            .filter(|s| s.startup == unit.startup)
            .count();
        if class_samples < limits.samples && !mapped.is_empty() {
            scan.samples.push(InstructionSample {
                virtual_address: instruction.ip(),
                file_offset: unit.base_file_offset + pos as u64,
                section: unit.section.clone(),
                code: format!("{:?}", instruction.code()),
                features: mapped.iter().cloned().collect(),
                function: unit.function.clone(),
                startup: unit.startup,
                startup_reason: unit.startup_reason.clone(),
            });
        }
        scan.instruction_count += 1;
        scan.decoded_bytes += len as u64;
        pos += len;
    }
    if has_cpuid || has_xgetbv {
        scan.dispatch.push(DispatchIdiom {
            function: unit.function.clone(),
            start: unit.base_ip,
            cpuid: has_cpuid,
            xgetbv: has_xgetbv,
            proof: None,
        });
    }
    Ok(())
}

struct ExecSection<'a> {
    name: String,
    addr: u64,
    end: u64,
    data: &'a [u8],
    file_offset: u64,
}

fn checked_address_end(addr: u64, len: usize, context: &str) -> Result<u64> {
    addr.checked_add(len as u64)
        .ok_or_else(|| input_error(context, "address range overflow"))
}

fn checked_section_slice<'data>(
    section: &ExecSection<'data>,
    start: u64,
    end: u64,
) -> Result<(u64, &'data [u8])> {
    if start < section.addr || end < start || end > section.end {
        return Err(input_error(
            "executable section range",
            format!(
                "range {start:#x}..{end:#x} is outside {} at {:#x}..{:#x}",
                section.name, section.addr, section.end
            ),
        ));
    }
    let offset = usize::try_from(start - section.addr)
        .map_err(|error| input_error("executable section offset", error))?;
    let end_offset = usize::try_from(end - section.addr)
        .map_err(|error| input_error("executable section offset", error))?;
    let data = section.data.get(offset..end_offset).ok_or_else(|| {
        input_error(
            "executable section range",
            format!("range {start:#x}..{end:#x} exceeds the file-backed section data"),
        )
    })?;
    let file_offset = section
        .file_offset
        .checked_add(offset as u64)
        .ok_or_else(|| input_error("executable section file offset", "offset overflow"))?;
    Ok((file_offset, data))
}

fn add_startup_point(
    addr: u64,
    reason: String,
    exec_sections: &[ExecSection],
    functions: &mut [FunctionRange],
    startup_ranges: &mut Vec<StartupRange>,
) {
    if functions.is_empty() {
        return;
    }
    if let Some(function) = functions
        .iter_mut()
        .find(|f| addr >= f.start && addr < f.end)
    {
        function.startup = true;
        function.startup_reason = Some(reason.clone());
        startup_ranges.push(StartupRange {
            start: function.start,
            end: function.end,
            reason,
        });
        return;
    }
    if let Some(section) = exec_sections
        .iter()
        .find(|s| addr >= s.addr && addr < s.end)
    {
        let end = addr.saturating_add(32).min(section.end);
        startup_ranges.push(StartupRange {
            start: addr,
            end,
            reason,
        });
    }
}

struct FunctionRecoveryInput<'ranges, 'data> {
    eh_frame_ranges: &'ranges [(u64, u64)],
    symtab_ranges: &'ranges [(u64, u64)],
    func_symbols: &'ranges BTreeMap<u64, String>,
    exec_sections: &'ranges [ExecSection<'data>],
    eh_frame_present: bool,
    use_symtab: bool,
    max_functions: u64,
}

fn build_function_ranges(
    raw_ranges: &[(u64, u64)],
    exec_sections: &[ExecSection<'_>],
    func_symbols: &BTreeMap<u64, String>,
    max_functions: u64,
    duplicate_functions: &mut u32,
) -> (Vec<FunctionRange>, bool) {
    let mut functions: Vec<FunctionRange> = Vec::new();
    let mut capped = false;
    for &(start_raw, end_raw) in raw_ranges {
        let Some((section_index, section)) = exec_sections
            .iter()
            .enumerate()
            .find(|(_, section)| start_raw >= section.addr && start_raw < section.end)
        else {
            continue;
        };
        let start = start_raw.max(section.addr);
        let end = end_raw.min(section.end);
        if end <= start {
            continue;
        }
        if functions.len() as u64 >= max_functions {
            capped = true;
            break;
        }
        functions.push(FunctionRange {
            start,
            end,
            section_index,
            name: func_symbols
                .get(&start)
                .cloned()
                .or_else(|| Some(format!("fcn_{start:#x}"))),
            startup: false,
            startup_reason: None,
            features: BTreeSet::new(),
        });
    }
    functions.sort_by(|a, b| a.start.cmp(&b.start).then(a.end.cmp(&b.end)));
    let mut deduped: Vec<FunctionRange> = Vec::with_capacity(functions.len());
    for function in functions {
        if let Some(last) = deduped.last() {
            if function.start < last.end {
                *duplicate_functions += 1;
                continue;
            }
        }
        deduped.push(function);
    }
    (deduped, capped)
}

fn recover_function_ranges(
    input: &FunctionRecoveryInput<'_, '_>,
    duplicate_functions: &mut u32,
) -> (Vec<FunctionRange>, FunctionRecovery, bool) {
    let (functions, mut capped) = build_function_ranges(
        input.eh_frame_ranges,
        input.exec_sections,
        input.func_symbols,
        input.max_functions,
        duplicate_functions,
    );
    if !functions.is_empty() {
        return (functions, FunctionRecovery::EhFrame, capped);
    }
    if input.use_symtab {
        let symtab_ranges: Vec<(u64, u64)> = input
            .symtab_ranges
            .iter()
            .copied()
            .filter(|(start, end)| end > start)
            .collect();
        let (functions, symtab_capped) = build_function_ranges(
            &symtab_ranges,
            input.exec_sections,
            input.func_symbols,
            input.max_functions,
            duplicate_functions,
        );
        capped |= symtab_capped;
        if !functions.is_empty() {
            let recovery = if input.eh_frame_present {
                FunctionRecovery::SymtabFallback
            } else {
                FunctionRecovery::Symtab
            };
            return (functions, recovery, capped);
        }
    }
    let recovery = if input.eh_frame_present {
        FunctionRecovery::EhFrameUnusable
    } else {
        FunctionRecovery::None
    };
    (Vec::new(), recovery, capped)
}

pub(crate) fn scan_executable_regions<'data>(
    file: &ElfFile64<'data, Endianness>,
    byte_limit: u64,
    instruction_limit: u64,
    sample_limit: usize,
    deadline: Deadline,
) -> Result<(InstructionScan, bool)> {
    let endian = file.endian();
    let mut scan = InstructionScan::default();
    let mut init_array_partial = false;

    let mut exec_sections: Vec<ExecSection<'data>> = Vec::new();
    let mut eh_frame: Option<(&'data [u8], u64)> = None;
    let mut init_array: Vec<u64> = Vec::new();
    let mut init_section: Option<(u64, u64)> = None;
    for section in file.sections() {
        let SectionFlags::Elf { sh_type, sh_flags } = section.flags() else {
            continue;
        };
        let name = section
            .name()
            .map_err(|error| input_error("section name", error))?;
        let data = section
            .data()
            .map_err(|error| input_error("section data", error))?;
        if sh_type == elf::SHT_SYMTAB {
            scan.has_symtab = true;
        }
        if sh_type == elf::SHT_INIT_ARRAY {
            init_array_partial = data.len() % 8 != 0;
            for offset in (0..data.len()).step_by(8) {
                let end = offset.saturating_add(8);
                let Some(chunk) = data.get(offset..end) else {
                    continue;
                };
                let bytes: [u8; 8] = chunk.try_into().map_err(|e| input_error("init_array", e))?;
                init_array.push(u64::from_le_bytes(bytes));
            }
        }
        if name == ".eh_frame" {
            eh_frame = Some((data, section.address()));
        }
        if name == ".init" && sh_flags.contains(elf::SHF_EXECINSTR) {
            let start = section.address();
            let end = checked_address_end(start, data.len(), ".init section address")?;
            init_section = Some((start, end));
        }
        if sh_flags.contains(elf::SHF_EXECINSTR) && !data.is_empty() {
            let file_offset = section.file_range().map_or(0, |range| range.0);
            let addr = section.address();
            let end = checked_address_end(addr, data.len(), "executable section address")?;
            exec_sections.push(ExecSection {
                name: name.to_string(),
                addr,
                end,
                data,
                file_offset,
            });
        }
    }
    exec_sections.sort_by_key(|section| section.addr);
    if exec_sections.is_empty() {
        for segment in file.elf_program_headers() {
            if segment.p_type(endian) != elf::PT_LOAD {
                continue;
            }
            if segment.p_flags(endian).0 & 0x1 == 0 {
                continue;
            }
            let filesz = usize::try_from(segment.p_filesz(endian))
                .map_err(|error| input_error("executable program segment", error))?;
            if filesz == 0 {
                continue;
            }
            let file_offset = usize::try_from(segment.p_offset(endian))
                .map_err(|error| input_error("executable program segment offset", error))?;
            let data_end = file_offset.checked_add(filesz).ok_or_else(|| {
                input_error("executable program segment", "range is out of bounds")
            })?;
            let Some(data) = file.data().get(file_offset..data_end) else {
                return Err(input_error(
                    "executable program segment",
                    format!(
                        "segment range {file_offset:#x}..{data_end:#x} exceeds the file-backed ELF data"
                    ),
                ));
            };
            let addr = segment.p_vaddr(endian);
            let end = checked_address_end(addr, data.len(), "executable program segment address")?;
            let entry = file.elf_header().e_entry.get(endian);
            let start_addr = if entry >= addr && entry < end {
                entry
            } else {
                addr
            };
            let start_offset = usize::try_from(start_addr.saturating_sub(addr))
                .map_err(|error| input_error("executable program segment offset", error))?;
            let data = data.get(start_offset..).ok_or_else(|| {
                input_error(
                    "executable program segment",
                    "entry point is outside the file-backed segment data",
                )
            })?;
            exec_sections.push(ExecSection {
                name: "<executable PT_LOAD>".to_string(),
                addr: start_addr,
                end,
                data,
                file_offset: u64::try_from(file_offset.saturating_add(start_offset))
                    .unwrap_or(u64::MAX),
            });
        }
        exec_sections.sort_by_key(|section| section.addr);
    }

    let mut func_symbols: BTreeMap<u64, String> = BTreeMap::new();
    let mut func_symbol_ranges: Vec<(u64, u64)> = Vec::new();
    let mut seen_symbols: BTreeSet<(u64, String)> = BTreeSet::new();
    for symbol in file.symbols().chain(file.dynamic_symbols()) {
        let elf_symbol = symbol.elf_symbol();
        let value = elf_symbol.st_value.get(endian);
        if elf_symbol.st_type() != elf::STT_FUNC || value == 0 {
            continue;
        }
        let Ok(name) = symbol.name() else { continue };
        if !seen_symbols.insert((value, name.to_string())) {
            continue;
        }
        func_symbol_ranges.push((value, value.saturating_add(elf_symbol.st_size.get(endian))));
        func_symbols
            .entry(value)
            .or_insert_with(|| name.to_string());
    }
    if scan.has_symtab {
        scan.functions_total_estimate = Some(u32::try_from(seen_symbols.len()).unwrap_or(u32::MAX));
    }

    let entry_raw = file.elf_header().e_entry.get(endian);
    let entry_point = (entry_raw != 0).then_some(entry_raw);

    let mut eh_frame_ranges: Vec<(u64, u64)> = Vec::new();
    let mut eh_frame_present = false;
    if let Some((data, section_addr)) = eh_frame {
        eh_frame_present = true;
        match ehframe::fde_ranges_with_base(data, section_addr, &deadline) {
            Ok((ranges, truncated)) => {
                scan.eh_frame_truncated = truncated;
                scan.functions_capped = truncated;
                eh_frame_ranges = ranges;
            }
            Err(error) => {
                scan.eh_frame_error = Some(error.to_string());
            }
        }
    }

    let recovery_input = FunctionRecoveryInput {
        eh_frame_ranges: &eh_frame_ranges,
        symtab_ranges: &func_symbol_ranges,
        func_symbols: &func_symbols,
        exec_sections: &exec_sections,
        eh_frame_present,
        use_symtab: scan.has_symtab,
        max_functions: MAX_FUNCTIONS,
    };
    let (functions, recovery, capped) =
        recover_function_ranges(&recovery_input, &mut scan.duplicate_functions);
    scan.function_recovery = recovery;
    scan.functions_capped |= capped;
    let mut functions = functions;

    let mut startup_ranges: Vec<StartupRange> = Vec::new();
    if let Some(entry) = entry_point {
        add_startup_point(
            entry,
            "entry point".to_string(),
            &exec_sections,
            &mut functions,
            &mut startup_ranges,
        );
    }
    for pointer in init_array {
        add_startup_point(
            pointer,
            ".init_array".to_string(),
            &exec_sections,
            &mut functions,
            &mut startup_ranges,
        );
    }
    if let Some((start, end)) = init_section {
        startup_ranges.push(StartupRange {
            start,
            end,
            reason: ".init section".to_string(),
        });
    }
    let startup_symbols: Vec<(u64, String)> = func_symbols
        .iter()
        .filter(|(_, name)| name.as_str() == "_init" || name.as_str() == "_start")
        .map(|(addr, name)| (*addr, name.clone()))
        .collect();
    for (addr, name) in startup_symbols {
        add_startup_point(
            addr,
            format!("symbol {name}"),
            &exec_sections,
            &mut functions,
            &mut startup_ranges,
        );
    }
    for function in &mut functions {
        if !function.startup {
            if let Some(range) = startup_ranges
                .iter()
                .find(|r| r.start < function.end && function.start < r.end)
            {
                function.startup = true;
                function.startup_reason = Some(range.reason.clone());
            }
        }
    }
    scan.has_eh_frame = eh_frame_present;
    scan.init_array_partial = init_array_partial;
    scan.functions = functions;

    let mut units: Vec<ScanUnit> = Vec::new();
    let mut units_capped = false;
    let mut deadline_stopped = false;
    'units: {
        for (index, function) in scan.functions.iter().enumerate() {
            if deadline.expired() {
                deadline_stopped = true;
                break 'units;
            }
            if units.len() as u64 >= MAX_FUNCTIONS {
                units_capped = true;
                break 'units;
            }
            let section = exec_sections.get(function.section_index).ok_or_else(|| {
                input_error(
                    "executable section index",
                    format!("missing section {}", function.section_index),
                )
            })?;
            let (base_file_offset, data) =
                checked_section_slice(section, function.start, function.end)?;
            units.push(ScanUnit {
                data,
                base_ip: function.start,
                base_file_offset,
                section: section.name.clone(),
                function: function.name.clone(),
                function_index: Some(index),
                startup: function.startup,
                startup_reason: function.startup_reason.clone(),
            });
        }
        for (section_index, section) in exec_sections.iter().enumerate() {
            let section_end = section.end;
            let mut cursor = section.addr;
            for function in scan
                .functions
                .iter()
                .filter(|function| function.section_index == section_index)
            {
                if function.start > cursor {
                    if units.len() as u64 >= MAX_FUNCTIONS {
                        units_capped = true;
                        break 'units;
                    }
                    let startup = startup_ranges
                        .iter()
                        .any(|range| range.start < function.start && cursor < range.end);
                    let (base_file_offset, data) =
                        checked_section_slice(section, cursor, function.start)?;
                    units.push(ScanUnit {
                        data,
                        base_ip: cursor,
                        base_file_offset,
                        section: section.name.clone(),
                        function: None,
                        function_index: None,
                        startup,
                        startup_reason: None,
                    });
                }
                cursor = cursor.max(function.end);
            }
            if cursor < section_end {
                if units.len() as u64 >= MAX_FUNCTIONS {
                    units_capped = true;
                    break 'units;
                }
                let startup = startup_ranges
                    .iter()
                    .any(|range| range.start < section_end && cursor < range.end);
                let (base_file_offset, data) = checked_section_slice(section, cursor, section_end)?;
                units.push(ScanUnit {
                    data,
                    base_ip: cursor,
                    base_file_offset,
                    section: section.name.clone(),
                    function: None,
                    function_index: None,
                    startup,
                    startup_reason: None,
                });
            }
        }
    }
    scan.functions_capped |= units_capped;

    for (section_index, section) in exec_sections.iter().enumerate() {
        let mut cursor = section.addr;
        for function in scan
            .functions
            .iter()
            .filter(|function| function.section_index == section_index)
        {
            if function.start > cursor {
                scan.uncovered_executable_bytes += function.start - cursor;
            }
            cursor = cursor.max(function.end);
        }
        if cursor < section.end {
            scan.uncovered_executable_bytes += section.end - cursor;
        }
    }

    let limits = ScanLimits {
        bytes: byte_limit,
        instructions: instruction_limit,
        samples: sample_limit,
        call_edges: MAX_CALL_EDGES,
    };
    for unit in &units {
        if deadline.expired() {
            deadline_stopped = true;
            break;
        }
        scan_slice(unit, &limits, &mut scan)?;
        if scan.truncated {
            break;
        }
    }

    let mut queue: Vec<usize> = scan
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.startup)
        .map(|(i, _)| i)
        .collect();
    let mut visited: BTreeSet<usize> = queue.iter().copied().collect();
    while let Some(index) = queue.pop() {
        let Some(function) = scan.functions.get(index) else {
            return Err(input_error(
                "startup function index",
                format!("index {index} is out of bounds"),
            ));
        };
        let (start, end) = (function.start, function.end);
        for (from, to) in &scan.call_edges {
            if *from < start || *from >= end {
                continue;
            }
            let Some(target) = scan
                .functions
                .iter()
                .position(|f| *to >= f.start && *to < f.end)
            else {
                continue;
            };
            if visited.insert(target) {
                let Some(function) = scan.functions.get_mut(target) else {
                    return Err(input_error(
                        "startup call-edge target",
                        format!("index {target} is out of bounds"),
                    ));
                };
                function.startup = true;
                function.startup_reason = Some("startup call edge".to_string());
                scan.startup_features
                    .extend(function.features.iter().cloned());
                queue.push(target);
            }
        }
    }

    for sample in &mut scan.samples {
        if sample.function.is_some() {
            if let Some(function) = scan
                .functions
                .iter()
                .find(|f| sample.virtual_address >= f.start && sample.virtual_address < f.end)
            {
                sample.startup = function.startup;
                sample.startup_reason = function.startup_reason.clone();
            }
        }
    }

    // Phase 12: prove the dispatch guards. This runs last because a proof needs
    // the completed direct call-edge set, the final startup classification, and
    // a scan that stopped for no budget reason. Every disqualifying condition
    // either skips the function or makes `prove_guard` return `None`, so a
    // capped, truncated, deadline-exhausted, or unrecovered object keeps all of
    // its `UNKNOWN_DISPATCH` findings.
    if !scan.dispatch.is_empty()
        && !deadline_stopped
        && !scan.truncated
        && !scan.functions_capped
        && !scan.call_edges_capped
    {
        let call_edges = scan.call_edges.clone();
        let function_starts: BTreeSet<u64> = scan.functions.iter().map(|f| f.start).collect();
        let context = dispatch::GuardContext {
            call_edges: &call_edges,
            function_starts: &function_starts,
            indirect_edges: scan.unresolved_indirect_edges,
            deadline: &deadline,
        };
        for unit in &units {
            if deadline.expired() {
                break;
            }
            let Some(index) = unit.function_index else {
                continue;
            };
            let Some(function) = scan.functions.get(index) else {
                continue;
            };
            if function.startup
                || scan.eh_frame_error.is_some()
                || scan.eh_frame_truncated
                || scan.duplicate_functions > 0
            {
                continue;
            }
            let candidate = dispatch::GuardUnit {
                data: unit.data,
                base_ip: unit.base_ip,
                function: unit.function.clone(),
            };
            if let Some(proof) = dispatch::prove_guard(&candidate, &context) {
                for idiom in &mut scan.dispatch {
                    if idiom.start == unit.base_ip {
                        idiom.proof = Some(proof.clone());
                    }
                }
            }
        }
    }

    scan.unmapped_features.sort();
    scan.unmapped_features.dedup();
    scan.observed_level = cpu::observed_level_for(&scan.observed_features).map(str::to_string);
    Ok((scan, deadline_stopped))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_bytes(data: &[u8]) -> InstructionScan {
        let mut scan = InstructionScan::default();
        let unit = ScanUnit {
            data,
            base_ip: 0x1000,
            base_file_offset: 0,
            section: ".text".to_string(),
            function: None,
            function_index: None,
            startup: false,
            startup_reason: None,
        };
        let limits = ScanLimits {
            bytes: u64::MAX,
            instructions: u64::MAX,
            samples: 8,
            call_edges: MAX_CALL_EDGES,
        };
        scan_slice(&unit, &limits, &mut scan).expect("scan in-memory buffer");
        scan.observed_level = cpu::observed_level_for(&scan.observed_features).map(str::to_string);
        scan
    }

    #[test]
    fn scan_detects_avx2_instruction() {
        // vpbroadcastd ymm0, xmm0
        let scan = scan_bytes(&[0xC4, 0xE2, 0x7D, 0x58, 0xC0]);
        assert!(scan.observed_features.contains("avx2"));
        assert_eq!(scan.observed_level.as_deref(), Some("x86-64-v3"));
        assert_eq!(scan.unknown_instructions, 0);
        assert_eq!(scan.samples.len(), 1);
        assert!(scan.samples[0].code.to_lowercase().contains("vpbroadcastd"));
    }

    #[test]
    fn scan_detects_avx512_instruction() {
        // vmovdqu64 zmm0, zmm1
        let scan = scan_bytes(&[0x62, 0xF1, 0xFD, 0x48, 0x6F, 0xC1]);
        assert!(scan.observed_features.contains("avx512f"));
        assert_eq!(scan.observed_level.as_deref(), Some("x86-64-v4"));
    }

    #[test]
    fn scan_counts_undecodable_bytes_and_resyncs() {
        // push rbp; mov rbp,rsp; <invalid FF FF>; ret
        let scan = scan_bytes(&[0x55, 0x48, 0x89, 0xE5, 0xFF, 0xFF, 0xC3]);
        assert!(scan.unknown_instructions >= 1);
        assert!(scan.instruction_count >= 3);
        assert!(!scan.truncated);
    }

    #[test]
    fn scan_respects_instruction_cap() {
        let mut scan = InstructionScan::default();
        let data = [0x90; 16];
        let unit = ScanUnit {
            data: &data,
            base_ip: 0x1000,
            base_file_offset: 0,
            section: ".text".to_string(),
            function: None,
            function_index: None,
            startup: false,
            startup_reason: None,
        };
        let limits = ScanLimits {
            bytes: u64::MAX,
            instructions: 4,
            samples: 8,
            call_edges: MAX_CALL_EDGES,
        };
        scan_slice(&unit, &limits, &mut scan).expect("scan in-memory buffer");
        assert!(scan.truncated);
        assert_eq!(scan.instruction_count, 4);
    }

    #[test]
    fn scan_records_file_offset_of_samples() {
        // vpbroadcastd ymm0, xmm0 at file offset 0x40 within the slice
        let mut scan = InstructionScan::default();
        let mut data = vec![0x90; 0x40];
        data.extend_from_slice(&[0xC4, 0xE2, 0x7D, 0x58, 0xC0]);
        let unit = ScanUnit {
            data: &data,
            base_ip: 0x1000,
            base_file_offset: 0x1000,
            section: ".text".to_string(),
            function: Some("main".to_string()),
            function_index: None,
            startup: true,
            startup_reason: Some("entry point".to_string()),
        };
        let limits = ScanLimits {
            bytes: u64::MAX,
            instructions: u64::MAX,
            samples: 8,
            call_edges: MAX_CALL_EDGES,
        };
        scan_slice(&unit, &limits, &mut scan).expect("scan in-memory buffer");
        assert_eq!(scan.samples.len(), 1);
        assert_eq!(scan.samples[0].file_offset, 0x1000 + 0x40);
        assert_eq!(scan.samples[0].virtual_address, 0x1000 + 0x40);
        assert_eq!(scan.samples[0].function.as_deref(), Some("main"));
        assert!(scan.samples[0].startup);
        assert!(scan.startup_features.contains("avx2"));
    }

    fn exec_section<'a>(name: &str, addr: u64, data: &'a [u8]) -> ExecSection<'a> {
        ExecSection {
            name: name.to_string(),
            addr,
            end: addr + data.len() as u64,
            data,
            file_offset: 0,
        }
    }

    fn recovery_input<'a>(
        exec_sections: &'a [ExecSection<'a>],
        eh_frame_ranges: &'a [(u64, u64)],
        symtab_ranges: &'a [(u64, u64)],
        func_symbols: &'a BTreeMap<u64, String>,
        eh_frame_present: bool,
        use_symtab: bool,
    ) -> FunctionRecoveryInput<'a, 'a> {
        FunctionRecoveryInput {
            eh_frame_ranges,
            symtab_ranges,
            func_symbols,
            exec_sections,
            eh_frame_present,
            use_symtab,
            max_functions: MAX_FUNCTIONS,
        }
    }

    #[test]
    fn eh_frame_ranges_are_preferred_over_the_symbol_table() {
        let text = [0x90u8; 0x40];
        let sections = vec![exec_section(".text", 0x1000, &text)];
        let symbols = BTreeMap::from([(0x1000u64, "main".to_string())]);
        let eh_frame_ranges = vec![(0x1010u64, 0x1020u64)];
        let symtab_ranges = vec![(0x1000u64, 0x1040u64)];
        let input = recovery_input(
            &sections,
            &eh_frame_ranges,
            &symtab_ranges,
            &symbols,
            true,
            true,
        );
        let mut duplicates = 0;
        let (functions, recovery, capped) = recover_function_ranges(&input, &mut duplicates);
        assert_eq!(recovery, FunctionRecovery::EhFrame);
        assert!(!capped);
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].start, 0x1010);
        assert_eq!(functions[0].end, 0x1020);
    }

    #[test]
    fn unusable_eh_frame_falls_back_to_the_symbol_table() {
        let text = [0x90u8; 0x40];
        let sections = vec![exec_section(".text", 0x1000, &text)];
        let symbols = BTreeMap::from([(0x1000u64, "main".to_string())]);
        let eh_frame_ranges = vec![(0x9000u64, 0x9020u64)];
        let symtab_ranges = vec![(0x1000u64, 0x1040u64)];
        let input = recovery_input(
            &sections,
            &eh_frame_ranges,
            &symtab_ranges,
            &symbols,
            true,
            true,
        );
        let mut duplicates = 0;
        let (functions, recovery, capped) = recover_function_ranges(&input, &mut duplicates);
        assert_eq!(recovery, FunctionRecovery::SymtabFallback);
        assert!(!capped);
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].start, 0x1000);
        assert_eq!(functions[0].end, 0x1040);
        assert_eq!(functions[0].name.as_deref(), Some("main"));
    }

    #[test]
    fn missing_eh_frame_uses_the_symbol_table_without_a_fallback() {
        let text = [0x90u8; 0x40];
        let sections = vec![exec_section(".text", 0x1000, &text)];
        let symbols = BTreeMap::from([(0x1000u64, "main".to_string())]);
        let symtab_ranges = vec![(0x1000u64, 0x1040u64)];
        let input = recovery_input(&sections, &[], &symtab_ranges, &symbols, false, true);
        let mut duplicates = 0;
        let (functions, recovery, capped) = recover_function_ranges(&input, &mut duplicates);
        assert_eq!(recovery, FunctionRecovery::Symtab);
        assert!(!capped);
        assert_eq!(functions.len(), 1);
    }

    #[test]
    fn unusable_eh_frame_without_a_symbol_table_recovers_nothing() {
        let text = [0x90u8; 0x40];
        let sections = vec![exec_section(".text", 0x1000, &text)];
        let symbols = BTreeMap::new();
        let eh_frame_ranges = vec![(0x9000u64, 0x9020u64)];
        let input = recovery_input(&sections, &eh_frame_ranges, &[], &symbols, true, false);
        let mut duplicates = 0;
        let (functions, recovery, capped) = recover_function_ranges(&input, &mut duplicates);
        assert_eq!(recovery, FunctionRecovery::EhFrameUnusable);
        assert!(!capped);
        assert_eq!(functions.len(), 0);
    }

    #[test]
    fn missing_eh_frame_without_a_symbol_table_recovers_nothing() {
        let text = [0x90u8; 0x40];
        let sections = vec![exec_section(".text", 0x1000, &text)];
        let symbols = BTreeMap::new();
        let input = recovery_input(&sections, &[], &[], &symbols, false, false);
        let mut duplicates = 0;
        let (functions, recovery, capped) = recover_function_ranges(&input, &mut duplicates);
        assert_eq!(recovery, FunctionRecovery::None);
        assert!(!capped);
        assert_eq!(functions.len(), 0);
    }

    #[test]
    fn function_recovery_reports_the_function_cap() {
        let text = [0x90u8; 0x100];
        let sections = vec![exec_section(".text", 0x1000, &text)];
        let symbols = BTreeMap::new();
        let eh_frame_ranges = vec![(0x1000u64, 0x1010), (0x1010, 0x1020), (0x1020, 0x1030)];
        let mut input = recovery_input(&sections, &eh_frame_ranges, &[], &symbols, true, false);
        input.max_functions = 2;
        let mut duplicates = 0;
        let (functions, recovery, capped) = recover_function_ranges(&input, &mut duplicates);
        assert_eq!(recovery, FunctionRecovery::EhFrame);
        assert!(capped);
        assert_eq!(functions.len(), 2);
    }

    #[test]
    fn function_recovery_applies_the_cap_to_symbol_table_ranges() {
        let text = [0x90u8; 0x100];
        let sections = vec![exec_section(".text", 0x1000, &text)];
        let symbols = BTreeMap::new();
        let symtab_ranges = vec![(0x1000u64, 0x1010), (0x1010, 0x1020), (0x1020, 0x1030)];
        let mut input = recovery_input(&sections, &[], &symtab_ranges, &symbols, false, true);
        input.max_functions = 2;
        let mut duplicates = 0;
        let (functions, recovery, capped) = recover_function_ranges(&input, &mut duplicates);
        assert_eq!(recovery, FunctionRecovery::Symtab);
        assert!(capped);
        assert_eq!(functions.len(), 2);
    }

    #[test]
    fn scan_reports_the_call_edge_cap() {
        let mut scan = InstructionScan::default();
        let data = [0xE8, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00, 0x00];
        let unit = ScanUnit {
            data: &data,
            base_ip: 0x1000,
            base_file_offset: 0,
            section: ".text".to_string(),
            function: None,
            function_index: None,
            startup: false,
            startup_reason: None,
        };
        let limits = ScanLimits {
            bytes: u64::MAX,
            instructions: u64::MAX,
            samples: 8,
            call_edges: 1,
        };
        scan_slice(&unit, &limits, &mut scan).expect("scan in-memory buffer");
        assert_eq!(scan.call_edges.len(), 1);
        assert!(scan.call_edges_capped);
    }

    #[test]
    fn scan_does_not_report_a_call_edge_cap_below_the_limit() {
        let mut scan = InstructionScan::default();
        let data = [0xE8, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00, 0x00];
        let unit = ScanUnit {
            data: &data,
            base_ip: 0x1000,
            base_file_offset: 0,
            section: ".text".to_string(),
            function: None,
            function_index: None,
            startup: false,
            startup_reason: None,
        };
        let limits = ScanLimits {
            bytes: u64::MAX,
            instructions: u64::MAX,
            samples: 8,
            call_edges: MAX_CALL_EDGES,
        };
        scan_slice(&unit, &limits, &mut scan).expect("scan in-memory buffer");
        assert_eq!(scan.call_edges.len(), 2);
        assert!(!scan.call_edges_capped);
    }

    #[test]
    fn scan_detects_lahf_lm_and_osxsave() {
        // lahf; sahf; xgetbv
        let scan = scan_bytes(&[0x9F, 0x9E, 0x0F, 0x01, 0xD0]);
        assert!(scan.observed_features.contains("lahf_lm"));
        assert!(scan.observed_features.contains("osxsave"));
        assert_eq!(scan.observed_level.as_deref(), Some("x86-64-v3"));
    }

    #[test]
    fn scan_carries_no_requirement_for_endbr() {
        // endbr64; endbr32
        let scan = scan_bytes(&[0xF3, 0x0F, 0x1E, 0xFA, 0xF3, 0x0F, 0x1E, 0xFB]);
        assert!(scan.observed_features.is_empty());
        assert_eq!(scan.unmapped_features, [] as [String; 0]);
        assert_eq!(scan.unknown_instructions, 0);
        assert_eq!(scan.instruction_count, 2);
        assert_eq!(scan.observed_level.as_deref(), Some("x86-64-v1"));
        assert_eq!(scan.samples.len(), 0);
    }

    #[test]
    fn scan_endbr_does_not_mask_a_real_requirement() {
        // endbr64; vpbroadcastd ymm0, xmm0
        let scan = scan_bytes(&[0xF3, 0x0F, 0x1E, 0xFA, 0xC4, 0xE2, 0x7D, 0x58, 0xC0]);
        assert!(!scan.observed_features.contains("cet_ibt"));
        assert!(scan.observed_features.contains("avx2"));
        assert_eq!(scan.unmapped_features, [] as [String; 0]);
        assert_eq!(scan.observed_level.as_deref(), Some("x86-64-v3"));
    }

    #[test]
    fn scan_cet_ss_instructions_still_require_the_feature() {
        // wrssd [disp32], esi; rdsspd eax; incsspd eax; clrssbsy [disp32]
        let bytes = [
            0x0F, 0x38, 0xF6, 0x35, 0x00, 0x00, 0x00, 0x00, // wrssd
            0xF3, 0x0F, 0x1E, 0xC8, // rdsspd eax
            0xF3, 0x0F, 0xAE, 0xE8, // incsspd eax
            0xF3, 0x0F, 0xAE, 0x35, 0x00, 0x00, 0x00, 0x00, // clrssbsy
        ];
        let scan = scan_bytes(&bytes);
        assert!(scan.observed_features.is_empty());
        assert_eq!(scan.unmapped_features, ["cet_ss".to_string()]);
        assert_eq!(scan.unknown_instructions, 0);
        assert_eq!(scan.instruction_count, 4);
    }
}
