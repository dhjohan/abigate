#!/usr/bin/env python3
"""Generate deterministic Phase 4 raw-ELF fixtures with .eh_frame, entry point,
.init_array, and optional .symtab.

Synthetic, never executed. Each fixture has one or two named functions in
.text, an .eh_frame CIE+FDE per function, and a controllable entry point:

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
"""

from pathlib import Path
import struct

ET_EXEC, EM_X86_64 = 2, 62
SHT_NULL, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, SHT_INIT_ARRAY = 0, 1, 3, 2, 14
SHF_ALLOC, SHF_WRITE, SHF_EXECINSTR = 0x2, 0x1, 0x4
STB_GLOBAL, STT_FUNC = 1, 2
BASE_ADDR = 0x400000
FUNC_ALIGN = 16

BASELINE = bytes([0x55, 0x48, 0x89, 0xE5, 0xC3])        # push rbp; mov rbp,rsp; ret
AVX2 = bytes([0xC4, 0xE2, 0x7D, 0x58, 0xC0])            # vpbroadcastd ymm0, xmm0
MOVAPS = bytes([0x0F, 0x28, 0xC1])                       # movaps xmm0, xmm1 (SSE)


def align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def sleb(value: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not (byte & 0x40)) or (value == -1 and (byte & 0x40)):
            more = False
        else:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def build_eh_frame(functions: list[tuple[int, int]]) -> bytes:
    """CIE + one FDE per (addr, size)."""
    cie_body = (
        struct.pack("<I", 0) + bytes([1, 0]) + uleb(1) + sleb(-8) + uleb(16)
    )
    cie = struct.pack("<I", len(cie_body)) + cie_body
    out = bytearray(cie)
    for addr, size in functions:
        cie_ptr = len(out) + 4  # CIE sits at offset 0; pointer is relative
        body = struct.pack("<IQQ", cie_ptr, addr, size)
        out += struct.pack("<I", len(body)) + body
    return bytes(out)


def build_elf(
    funcs: list[tuple[str, bytes]],
    *,
    entry: int | None = None,
    init_array: list[int] | None = None,
    init_array_trailing: bytes = b"",
    with_symtab: bool = True,
    eh_frame: bool = True,
    eh_frame_override: bytes | None = None,
) -> bytes:
    init_array = list(init_array or [])

    # Lay out functions at 16-byte boundaries inside .text.
    text = bytearray()
    placed: list[tuple[str, int, int]] = []  # name, addr, size
    for name, code in funcs:
        while len(text) % FUNC_ALIGN:
            text.append(0x90)
        addr = BASE_ADDR + len(text)
        text += code
        placed.append((name, addr, len(code)))

    names = [b"", b".shstrtab", b".text"]
    if eh_frame or eh_frame_override is not None:
        names.append(b".eh_frame")
    if init_array:
        names.append(b".init_array")
    if with_symtab:
        names += [b".symtab", b".strtab"]
    shstrtab = b"".join(n + b"\0" for n in names)
    name_offset: dict[bytes, int] = {}
    offset = 0
    for n in names:
        name_offset[n] = offset
        offset += len(n) + 1

    ehdr_size, shentsize = 64, 64
    cursor = ehdr_size
    text_off = cursor
    cursor = align_up(cursor + len(text), 16)
    eh_frame_off = cursor
    eh_frame_data = (
        eh_frame_override
        if eh_frame_override is not None
        else (build_eh_frame([(a, s) for _, a, s in placed]) if eh_frame else b"")
    )
    if eh_frame or eh_frame_override is not None:
        cursor = align_up(cursor + len(eh_frame_data), 8)
    init_array_off = cursor
    init_array_data = b"".join(struct.pack("<Q", a) for a in init_array) + init_array_trailing
    if init_array:
        cursor = align_up(cursor + len(init_array_data), 8)
    symtab_off = cursor
    strtab = bytearray(b"\0")
    symtab = bytearray(bytes(24))  # null symbol
    if with_symtab:
        text_shndx = names.index(b".text")  # names[0] is "" == null section index 0
        for name, addr, size in placed:
            st_name = len(strtab)
            strtab += name.encode() + b"\0"
            symtab += struct.pack(
                "<IBBHQQ", st_name, (STB_GLOBAL << 4) | STT_FUNC, 0, text_shndx, addr, size
            )
        cursor = align_up(cursor + len(symtab), 8)
    strtab_off = cursor
    strtab_data = bytes(strtab)
    if with_symtab:
        cursor = align_up(cursor + len(strtab_data), 1)
    shstr_off = cursor
    cursor = align_up(cursor + len(shstrtab), 8)
    shoff = cursor

    entry_value = entry if entry is not None else (placed[0][1] if placed else 0)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident, ET_EXEC, EM_X86_64, 1,
        entry_value, 0, shoff, 0,
        ehdr_size, 0, 0, shentsize, len(names), 1,
    )

    def shdr(name, sh_type, flags, addr, off, size, link=0, entsize=0):
        return struct.pack(
            "<IIQQQQIIQQ", name_offset[name], sh_type, flags, addr, off, size, link, 0, 8, entsize
        )

    shdrs = [bytes(shentsize), shdr(b".shstrtab", SHT_STRTAB, 0, 0, shstr_off, len(shstrtab))]
    shdrs.append(shdr(b".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, BASE_ADDR, text_off, len(text)))
    if eh_frame or eh_frame_override is not None:
        shdrs.append(shdr(b".eh_frame", SHT_PROGBITS, SHF_ALLOC, 0, eh_frame_off, len(eh_frame_data)))
    if init_array:
        shdrs.append(shdr(b".init_array", SHT_INIT_ARRAY, SHF_ALLOC | SHF_WRITE, 0, init_array_off, len(init_array_data)))
    if with_symtab:
        strtab_shndx = len(shdrs) + 1
        shdrs.append(shdr(b".symtab", SHT_SYMTAB, 0, 0, symtab_off, len(symtab), link=strtab_shndx, entsize=24))
        shdrs.append(shdr(b".strtab", SHT_STRTAB, 0, 0, strtab_off, len(strtab_data)))

    blob = bytearray(shoff + shentsize * len(shdrs))
    blob[0:ehdr_size] = ehdr
    blob[text_off : text_off + len(text)] = text
    if eh_frame or eh_frame_override is not None:
        blob[eh_frame_off : eh_frame_off + len(eh_frame_data)] = eh_frame_data
    if init_array:
        blob[init_array_off : init_array_off + len(init_array_data)] = init_array_data
    if with_symtab:
        blob[symtab_off : symtab_off + len(symtab)] = symtab
        blob[strtab_off : strtab_off + len(strtab_data)] = strtab_data
    blob[shstr_off : shstr_off + len(shstrtab)] = shstrtab
    for i, sh in enumerate(shdrs):
        blob[shoff + i * shentsize : shoff + (i + 1) * shentsize] = sh
    return bytes(blob)


START = BASELINE
HELPER_AVX2 = AVX2 + b"\xC3"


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
}


def main() -> None:
    out_dir = Path(__file__).parent
    for name, blob in FIXTURES.items():
        (out_dir / name).write_bytes(blob)
        print(f"wrote {name} ({len(blob)} bytes)")


if __name__ == "__main__":
    main()
