#!/usr/bin/env python3
"""Generate a tiny x86-64 ELF fixture for the Phase 0 dependency spike.

The generated object has .text, .eh_frame, and .shstrtab, but no .symtab. It is
only a parser fixture; it is not meant to be executed.
"""

from pathlib import Path
import struct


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


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def main() -> None:
    # nop; vpbroadcastb ymm0, xmm0; ret
    text = bytes([0x90, 0xC4, 0xE2, 0x7D, 0x58, 0xC0, 0xC3])

    # Minimal CIE: version 1, no augmentation, code align 1, data align -8, RA=16.
    cie_body = b"".join(
        [
            struct.pack("<I", 0),
            bytes([1, 0]),
            uleb(1),
            sleb(-8),
            uleb(16),
        ]
    )
    cie = struct.pack("<I", len(cie_body)) + cie_body

    # In .eh_frame, the FDE CIE pointer is relative to the position immediately
    # after the FDE length field, so it points back to the CIE at offset 0.
    fde_cie_pointer = len(cie) + 4
    fde_body = struct.pack("<IQQ", fde_cie_pointer, 0, len(text))
    fde = struct.pack("<I", len(fde_body)) + fde_body
    eh_frame = cie + fde

    shstrtab = b"\0.shstrtab\0.text\0.eh_frame\0"
    name_shstrtab = 1
    name_text = shstrtab.index(b".text\0")
    name_eh_frame = shstrtab.index(b".eh_frame\0")

    ehdr_size = 64
    shdr_size = 64
    shstrtab_offset = ehdr_size
    text_offset = align_up(shstrtab_offset + len(shstrtab), 16)
    eh_frame_offset = align_up(text_offset + len(text), 8)
    shoff = align_up(eh_frame_offset + len(eh_frame), 8)

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        1,  # ET_REL
        62,  # EM_X86_64
        1,
        0,
        0,
        shoff,
        0,
        ehdr_size,
        0,
        0,
        shdr_size,
        4,
        1,
    )

    def shdr(name, typ, flags, offset, size, align):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, 0, offset, size, 0, 0, align, 0)

    shdrs = b"".join(
        [
            shdr(0, 0, 0, 0, 0, 0),
            shdr(name_shstrtab, 3, 0, shstrtab_offset, len(shstrtab), 1),
            shdr(name_text, 1, 0x6, text_offset, len(text), 16),
            shdr(name_eh_frame, 1, 0x2, eh_frame_offset, len(eh_frame), 8),
        ]
    )

    blob = bytearray(shoff + len(shdrs))
    blob[0 : len(ehdr)] = ehdr
    blob[shstrtab_offset : shstrtab_offset + len(shstrtab)] = shstrtab
    blob[text_offset : text_offset + len(text)] = text
    blob[eh_frame_offset : eh_frame_offset + len(eh_frame)] = eh_frame
    blob[shoff : shoff + len(shdrs)] = shdrs

    out = Path(__file__).with_name("minimal-x86_64.elf")
    out.write_bytes(bytes(blob))
    print(out)


if __name__ == "__main__":
    main()
