#!/usr/bin/env python3
"""Shared deterministic raw-ELF builders for abigate synthetic fixtures.

Synthetic, never executed. Two layouts are supported:

- build_text_elf(text, rodata): one raw .text (plus optional .rodata) at
  BASE_ADDR, entry 0, no .eh_frame and no .symtab (Phase 3 fixtures).
- build_elf(funcs, ...): named functions laid out at FUNC_ALIGN boundaries in
  .text starting at BASE_ADDR, optional .eh_frame (CIE + one FDE per function,
  or an explicit byte override), optional .init_array, optional extra sections
  (e.g. an executable .init), and optional .symtab/.strtab (Phase 4 fixtures).

extra_sections entries are (name, addr, data, sh_type, sh_flags) tuples; their
data is placed after .init_array and their section headers after .init_array's.
"""

import struct

ET_EXEC, EM_X86_64 = 2, 62
SHT_NULL, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, SHT_INIT_ARRAY = 0, 1, 3, 2, 14
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4
STB_GLOBAL, STT_FUNC, STT_GNU_IFUNC = 1, 2, 10
BASE_ADDR = 0x400000
FUNC_ALIGN = 16

BASELINE = bytes([0x55, 0x48, 0x89, 0xE5, 0xC3])        # push rbp; mov rbp,rsp; ret
AVX2 = bytes([0xC4, 0xE2, 0x7D, 0x58, 0xC0])            # vpbroadcastd ymm0, xmm0
AVX512 = bytes([0x62, 0xF1, 0xFD, 0x48, 0x6F, 0xC1])    # vmovdqu64 zmm0, zmm1
JUNK = bytes([0xFF, 0xFF])                               # undecodable
RDTSCP = bytes([0x0F, 0x01, 0xF9])                       # rdtscp
MOVAPS = bytes([0x0F, 0x28, 0xC1])                       # movaps xmm0, xmm1 (SSE)
ENDBR64 = bytes([0xF3, 0x0F, 0x1E, 0xFA])                # endbr64 (CET IBT marker)
ENDBR32 = bytes([0xF3, 0x0F, 0x1E, 0xFB])                # endbr32 (CET IBT marker)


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
        cie_ptr = len(out) + 4
        body = struct.pack("<IQQ", cie_ptr, addr, size)
        out += struct.pack("<I", len(body)) + body
    return bytes(out)


def build_text_elf(text: bytes, rodata: bytes = b"") -> bytes:
    """Phase 3 layout: raw .text at BASE_ADDR, optional .rodata, entry 0."""
    names = [b"", b".shstrtab", b".text"]
    if rodata:
        names.append(b".rodata")
    shstrtab = b"".join(name + b"\0" for name in names)
    name_offset: dict[bytes, int] = {}
    offset = 0
    for name in names:
        name_offset[name] = offset
        offset += len(name) + 1

    ehdr_size = 64
    shentsize = 64
    text_off = ehdr_size
    rodata_off = text_off + len(text)
    shstr_off = rodata_off + len(rodata)
    shoff = shstr_off + len(shstrtab)

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident, ET_EXEC, EM_X86_64, 1,
        0, 0, shoff, 0,
        ehdr_size, 0, 0, shentsize, len(names), 1,
    )

    def shdr(name: bytes, sh_type: int, flags: int, addr: int, off: int, size: int) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ",
            name_offset[name], sh_type, flags, addr, off, size, 0, 0, 16, 0,
        )

    sections = [bytes(shentsize)]
    sections.append(shdr(b".shstrtab", SHT_STRTAB, 0, 0, shstr_off, len(shstrtab)))
    sections.append(shdr(b".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, BASE_ADDR, text_off, len(text)))
    if rodata:
        sections.append(shdr(b".rodata", SHT_PROGBITS, SHF_ALLOC, BASE_ADDR + len(text), rodata_off, len(rodata)))

    blob = bytearray(ehdr)
    blob += text
    blob += rodata
    blob += shstrtab
    blob += b"".join(sections)
    return bytes(blob)


def build_elf(
    funcs: list[tuple[str, bytes]],
    *,
    entry: int | None = None,
    init_array: list[int] | None = None,
    init_array_trailing: bytes = b"",
    with_symtab: bool = True,
    eh_frame: bool = True,
    eh_frame_override: bytes | None = None,
    extra_sections: list[tuple[bytes, int, bytes, int, int]] | None = None,
    ifunc: list[str] | None = None,
) -> bytes:
    """Phase 4 layout: aligned functions in .text plus optional sections."""
    init_array = list(init_array or [])
    extra_sections = list(extra_sections or [])
    ifunc = set(ifunc or [])

    text = bytearray()
    placed: list[tuple[str, int, int]] = []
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
    for name, _addr, _data, _sh_type, _flags in extra_sections:
        names.append(name)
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
    extra_offs: list[int] = []
    for _name, _addr, data, _sh_type, _flags in extra_sections:
        extra_offs.append(cursor)
        cursor = align_up(cursor + len(data), 8)
    symtab_off = cursor
    strtab = bytearray(b"\0")
    symtab = bytearray(bytes(24))
    if with_symtab:
        text_shndx = names.index(b".text")
        for name, addr, size in placed:
            st_name = len(strtab)
            strtab += name.encode() + b"\0"
            st_type = STT_GNU_IFUNC if name in ifunc else STT_FUNC
            symtab += struct.pack(
                "<IBBHQQ", st_name, (STB_GLOBAL << 4) | st_type, 0, text_shndx, addr, size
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
    for (name, addr, data, sh_type, flags), off in zip(extra_sections, extra_offs):
        shdrs.append(shdr(name, sh_type, flags, addr, off, len(data)))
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
    for (_name, _addr, data, _sh_type, _flags), off in zip(extra_sections, extra_offs):
        blob[off : off + len(data)] = data
    if with_symtab:
        blob[symtab_off : symtab_off + len(symtab)] = symtab
        blob[strtab_off : strtab_off + len(strtab_data)] = strtab_data
    blob[shstr_off : shstr_off + len(shstrtab)] = shstrtab
    for i, sh in enumerate(shdrs):
        blob[shoff + i * shentsize : shoff + (i + 1) * shentsize] = sh
    return bytes(blob)
