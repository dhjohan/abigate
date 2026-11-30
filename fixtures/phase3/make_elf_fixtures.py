#!/usr/bin/env python3
"""Generate deterministic Phase 3 raw-ELF fixtures with known .text bytes.

These are synthetic ELF files for local tests on any host. They are never
executed. The .text sections contain hand-picked machine code so instruction
scanning has exact expectations:

- baseline_v1.elf: only x86-64-v1 instructions
- avx2_text.elf:   contains vpbroadcastd ymm0, xmm0 (AVX2)
- avx512_text.elf: contains vmovdqu64 zmm0, zmm1 (AVX512F)
- mixed_junk.elf:  valid code plus undecodable bytes (FF FF)
- rodata_avx2.elf: AVX2 bytes only in non-executable .rodata (must be ignored)
- rdtscp_text.elf: contains rdtscp (unmapped feature -> ANALYSIS_LIMIT)
- sse_then_avx2.elf: movaps (SSE) before vpbroadcastd (AVX2); evidence must
  point at the AVX2 instruction, not the baseline SSE one
"""

from pathlib import Path
import struct

ET_EXEC, EM_X86_64 = 2, 62
SHT_NULL, SHT_PROGBITS, SHT_STRTAB = 0, 1, 3
SHF_ALLOC, SHF_EXECINSTR = 0x2, 0x4

BASELINE = bytes([0x55, 0x48, 0x89, 0xE5, 0xC3])        # push rbp; mov rbp,rsp; ret
AVX2 = bytes([0xC4, 0xE2, 0x7D, 0x58, 0xC0])            # vpbroadcastd ymm0, xmm0
AVX512 = bytes([0x62, 0xF1, 0xFD, 0x48, 0x6F, 0xC1])    # vmovdqu64 zmm0, zmm1
JUNK = bytes([0xFF, 0xFF])                               # undecodable
RDTSCP = bytes([0x0F, 0x01, 0xF9])                       # rdtscp
MOVAPS = bytes([0x0F, 0x28, 0xC1])                       # movaps xmm0, xmm1 (SSE)

BASE_ADDR = 0x400000


def build_elf(text: bytes, rodata: bytes = b"") -> bytes:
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


FIXTURES = {
    "baseline_v1.elf": build_elf(BASELINE),
    "avx2_text.elf": build_elf(BASELINE + AVX2 + b"\xC3"),
    "avx512_text.elf": build_elf(BASELINE + AVX512 + b"\xC3"),
    "mixed_junk.elf": build_elf(BASELINE + JUNK + b"\xC3"),
    "rodata_avx2.elf": build_elf(BASELINE, rodata=AVX2),
    "rdtscp_text.elf": build_elf(BASELINE + RDTSCP + b"\xC3"),
    "sse_then_avx2.elf": build_elf(BASELINE + MOVAPS + AVX2 + b"\xC3"),
}


def main() -> None:
    out_dir = Path(__file__).parent
    for name, blob in FIXTURES.items():
        (out_dir / name).write_bytes(blob)
        print(f"wrote {name} ({len(blob)} bytes)")


if __name__ == "__main__":
    main()
