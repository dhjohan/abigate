#!/usr/bin/env python3
"""Generate deterministic Phase 4 raw-ELF fixtures with .eh_frame, entry point,
.init_array, optional .symtab, and optional extra sections (e.g. .init).

Synthetic, never executed. Each fixture has one or two named functions in
.text, an .eh_frame CIE+FDE per function (or an explicit override), and a
controllable entry point:

- startup_avx2.elf:    entry function contains AVX2 -> STARTUP_ISA_UNSUPPORTED
- nonstartup_avx2.elf: AVX2 only in a non-startup helper -> UNGUARDED_ISA only
- init_array_avx2.elf: AVX2 in a constructor reached via .init_array -> startup
- stripped_fde_only.elf: no symtab, FDEs only -> synthetic function names
- no_eh_frame.elf:     AVX2 but no .eh_frame and no symtab -> UNGUARDED_ISA plus
                        ANALYSIS_LIMIT (function recovery unavailable)
- malformed_eh_frame.elf: corrupt .eh_frame -> degrades to ANALYSIS_LIMIT
                        (INCOMPLETE), analysis continues, no panic
- no_eh_frame_baseline.elf: baseline code, no .eh_frame, no symtab -> PASS
                        (missing recovery alone does not fail when nothing
                        unsupported was observed)
- many_sse_then_startup_avx2.elf: >8 SSE samples in a helper, AVX2 in _start;
                        startup evidence must still cite _start, not the helper
- empty_eh_frame.elf:  .eh_frame with a CIE but zero FDEs, no symtab, AVX2;
                        counts as recovery-unavailable (ANALYSIS_LIMIT)
- init_array_partial.elf: .init_array with trailing partial bytes -> coverage note
- entry_outside_fde.elf: FDEs only for a helper; e_entry points past it into
                        uncovered .text containing AVX2 -> the entry window is
                        treated as startup -> STARTUP_ISA_UNSUPPORTED
- init_section_avx2.elf: executable .init section with AVX2 (covered by an
                        FDE) plus a clean _start -> STARTUP_ISA_UNSUPPORTED
                        with reason ".init section"
- duplicate_fdes.elf: two overlapping FDEs over the same range -> de-overlapped
                        to one function plus an "overlapping/duplicate" note
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from elfgen import (
    AVX2,
    BASE_ADDR,
    BASELINE,
    FUNC_ALIGN,
    MOVAPS,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHT_PROGBITS,
    build_eh_frame,
    build_elf,
)

START = BASELINE
HELPER_AVX2 = AVX2 + b"\xC3"
INIT_ADDR = BASE_ADDR + 0x1000
INIT_CODE = AVX2 + b"\xC3"
SECOND_TEXT_ADDR = BASE_ADDR + 0x1000
ADDRESS_LIMIT = (1 << 64) - 1


def addr_of(index: int) -> int:
    return BASE_ADDR + index * FUNC_ALIGN


FIXTURES = {
    "startup_avx2.elf": build_elf(
        [("_start", START + AVX2 + b"\xC3")], entry=addr_of(0)
    ),
    "nonstartup_avx2.elf": build_elf(
        [("_start", START), ("helper", HELPER_AVX2)], entry=addr_of(0)
    ),
    "init_array_avx2.elf": build_elf(
        [("_start", START), ("ctor", HELPER_AVX2)],
        entry=addr_of(0),
        init_array=[addr_of(1)],
    ),
    "stripped_fde_only.elf": build_elf(
        [("_start", START), ("helper", HELPER_AVX2)], entry=addr_of(0), with_symtab=False
    ),
    "no_eh_frame.elf": build_elf(
        [("_start", START + AVX2 + b"\xC3")],
        entry=addr_of(0),
        with_symtab=False,
        eh_frame=False,
    ),
    "malformed_eh_frame.elf": build_elf(
        [("_start", START)],
        entry=addr_of(0),
        with_symtab=False,
        eh_frame=False,
        eh_frame_override=b"\xff\xff\xff\xffgarbage",
    ),
    "many_sse_then_startup_avx2.elf": build_elf(
        [("helper", MOVAPS * 10 + b"\xC3"), ("_start", START + AVX2 + b"\xC3")],
        entry=addr_of(2),
    ),
    "empty_eh_frame.elf": build_elf(
        [("_start", START + AVX2 + b"\xC3")],
        entry=addr_of(0),
        with_symtab=False,
        eh_frame=False,
        eh_frame_override=build_eh_frame([]),
    ),
    "init_array_partial.elf": build_elf(
        [("_start", START)],
        entry=addr_of(0),
        init_array=[addr_of(0)],
        init_array_trailing=b"\x00\x00\x00",
    ),
    "no_eh_frame_baseline.elf": build_elf(
        [("_start", START)], entry=addr_of(0), with_symtab=False, eh_frame=False
    ),
    "entry_outside_fde.elf": build_elf(
        [("helper", START), ("entry_code", AVX2 + b"\xC3")],
        entry=addr_of(1),
        with_symtab=False,
        eh_frame=False,
        eh_frame_override=build_eh_frame([(addr_of(0), len(START))]),
    ),
    "init_section_avx2.elf": build_elf(
        [("_start", START)],
        entry=addr_of(0),
        eh_frame=False,
        eh_frame_override=build_eh_frame(
            [(addr_of(0), len(START)), (INIT_ADDR, len(INIT_CODE))]
        ),
        extra_sections=[
            (b".init", INIT_ADDR, INIT_CODE, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR)
        ],
    ),
    "duplicate_fdes.elf": build_elf(
        [("_start", START), ("helper", START)],
        entry=addr_of(0),
        eh_frame=False,
        eh_frame_override=build_eh_frame(
            [(addr_of(0), FUNC_ALIGN), (addr_of(0), 2 * FUNC_ALIGN)]
        ),
    ),
    "duplicate_text_sections.elf": build_elf(
        [("_start", START)],
        entry=addr_of(0),
        with_symtab=False,
        eh_frame=False,
        eh_frame_override=build_eh_frame(
            [(addr_of(0), len(START)), (SECOND_TEXT_ADDR, len(HELPER_AVX2))]
        ),
        extra_sections=[
            (
                b".text",
                SECOND_TEXT_ADDR,
                HELPER_AVX2,
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
            )
        ],
    ),
    "oversized_fde_range.elf": build_elf(
        [("_start", START)],
        entry=addr_of(0),
        with_symtab=False,
        eh_frame=False,
        eh_frame_override=build_eh_frame([(addr_of(0), 0x100)]),
    ),
    "entry_near_address_limit.elf": build_elf(
        [("_start", START)],
        entry=ADDRESS_LIMIT - 4,
        extra_sections=[
            (
                b".text",
                ADDRESS_LIMIT - 4,
                b"\x90" * 4,
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
            )
        ],
    ),
    "section_address_overflow.elf": build_elf(
        [],
        entry=0,
        with_symtab=False,
        eh_frame=False,
        extra_sections=[
            (
                b".text",
                ADDRESS_LIMIT - 4,
                b"\x90" * 5,
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
            )
        ],
    ),
}


def main() -> None:
    out_dir = Path(__file__).parent
    for name, blob in FIXTURES.items():
        (out_dir / name).write_bytes(blob)
        print(f"wrote {name} ({len(blob)} bytes)")


if __name__ == "__main__":
    main()
