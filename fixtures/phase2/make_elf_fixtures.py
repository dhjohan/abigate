#!/usr/bin/env python3
"""Generate deterministic Phase 2 raw-ELF fixtures.

These are synthetic ELF files for local tests on any host. They are not meant to
be executed. A later phase adds CI-compiled real binaries for release
qualification.
"""

from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import elfgen

ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
EM_X86_64, EM_AARCH64 = 62, 183
SHT_NULL, SHT_PROGBITS, SHT_STRTAB, SHT_NOTE = 0, 1, 3, 7
SHT_DYNAMIC, SHT_DYNSYM = 6, 11
SHT_GNU_VERNEED, SHT_GNU_VERSYM = 0x6FFFFFFE, 0x6FFFFFFF
SHF_ALLOC, SHF_EXECINSTR = 0x2, 0x4
PT_DYNAMIC, PT_INTERP, PT_NOTE = 2, 3, 4
PF_R = 0x4
DT_NULL, DT_NEEDED, DT_STRTAB, DT_SYMTAB = 0, 1, 5, 6
DT_RUNPATH = 29
DT_VERSYM, DT_VERNEED, DT_VERNEEDNUM = 0x6FFFFFF0, 0x6FFFFFFE, 0x6FFFFFFF
STB_GLOBAL, STT_FUNC, STT_GNU_IFUNC = 1, 2, 10
SHN_UNDEF = 0
VER_NDX_LOCAL, VER_NDX_GLOBAL = 0, 1
NT_GNU_PROPERTY_TYPE_0 = 5
GNU_PROPERTY_X86_ISA_1_NEEDED = 0xC0008002
ISA_BASELINE, ISA_V2, ISA_V3 = 1, 2, 4
GLIBC_LOADER = "/lib64/ld-linux-x86-64.so.2"
MUSL_LOADER = "/lib/ld-musl-x86_64.so.1"


class StringTable:
    def __init__(self) -> None:
        self.data = bytearray(b"\0")
        self.cache: dict[str, int] = {"": 0}

    def offset(self, value: str) -> int:
        if value not in self.cache:
            self.cache[value] = len(self.data)
            self.data.extend(value.encode() + b"\0")
        return self.cache[value]

    def bytes(self) -> bytes:
        return bytes(self.data)


def build_elf(
    *,
    machine: int = EM_X86_64,
    etype: int = ET_DYN,
    interp: str | None = None,
    needed: list[str] | None = None,
    runpath: str | None = None,
    imports: list[tuple[str, str, str]] | None = None,
    unversioned: list[str] | None = None,
    ifunc: list[str] | None = None,
    gnu_property_bits: int | None = None,
    with_dynamic: bool = True,
    gnu_property_program_header: bool = True,
) -> bytes:
    needed = list(needed or [])
    imports = list(imports or [])
    unversioned = list(unversioned or [])
    ifunc = list(ifunc or [])

    strings = StringTable()
    for value in needed:
        strings.offset(value)
    if runpath:
        strings.offset(runpath)
    for symbol, version, _soname in imports:
        strings.offset(symbol)
        if version:
            strings.offset(version)
    for symbol in unversioned + ifunc:
        strings.offset(symbol)

    section_names = [b"", b".shstrtab", b".text"]
    if with_dynamic:
        section_names += [
            b".dynstr",
            b".dynsym",
            b".gnu.version",
            b".gnu.version_r",
            b".dynamic",
        ]
    if gnu_property_bits is not None:
        section_names.append(b".note.gnu.property")
    shstrtab = b"".join(name + b"\0" for name in section_names)
    name_offsets: dict[bytes, int] = {}
    offset = 0
    for name in section_names:
        name_offsets[name] = offset
        offset += len(name) + 1

    text = b"\x55\x48\x89\xe5\xc3"  # push rbp; mov rbp,rsp; ret

    dynsym = bytearray()
    versym = bytearray(struct.pack("<H", VER_NDX_LOCAL))
    dynsym += bytes(24)  # null symbol

    next_version_index = 2
    version_groups: list[tuple[str, list[tuple[str, int]]]] = []
    group_by_soname: dict[str, int] = {}
    for symbol, version, soname in imports:
        st_name = strings.offset(symbol)
        dynsym += struct.pack(
            "<IBBHQQ", st_name, (STB_GLOBAL << 4) | STT_FUNC, 0, SHN_UNDEF, 0, 0
        )
        if version not in group_by_soname:
            if soname not in group_by_soname:
                group_by_soname[soname] = len(version_groups)
                version_groups.append((soname, []))
            index = next_version_index
            next_version_index += 1
            version_groups[group_by_soname[soname]][1].append((version, index))
            versym += struct.pack("<H", index)
        else:
            raise ValueError("fixture imports must have unique version names")

    for symbol in unversioned:
        st_name = strings.offset(symbol)
        dynsym += struct.pack(
            "<IBBHQQ", st_name, (STB_GLOBAL << 4) | STT_FUNC, 0, SHN_UNDEF, 0, 0
        )
        versym += struct.pack("<H", VER_NDX_GLOBAL)

    for symbol in ifunc:
        st_name = strings.offset(symbol)
        dynsym += struct.pack(
            "<IBBHQQ", st_name, (STB_GLOBAL << 4) | STT_GNU_IFUNC, 0, 1, 0x1000, 0
        )
        versym += struct.pack("<H", VER_NDX_GLOBAL)

    verneed = bytearray()
    for group_index, (soname, aux_entries) in enumerate(version_groups):
        vn_size = 16 + 16 * len(aux_entries)
        vn_next = 0 if group_index + 1 == len(version_groups) else vn_size
        verneed += struct.pack(
            "<HHIII",
            1,
            len(aux_entries),
            strings.offset(soname),
            16,
            vn_next,
        )
        for aux_index, (version, index) in enumerate(aux_entries):
            vna_next = 0 if aux_index + 1 == len(aux_entries) else 16
            verneed += struct.pack(
                "<IHHII", 0, 0, index, strings.offset(version), vna_next
            )

    dynamic = bytearray()
    for soname in needed:
        dynamic += struct.pack("<qQ", DT_NEEDED, strings.offset(soname))
    if runpath:
        dynamic += struct.pack("<qQ", DT_RUNPATH, strings.offset(runpath))
    if with_dynamic:
        dynamic += struct.pack("<qQ", DT_STRTAB, 0)
        dynamic += struct.pack("<qQ", DT_SYMTAB, 0)
        dynamic += struct.pack("<qQ", DT_VERSYM, 0)
        dynamic += struct.pack("<qQ", DT_VERNEED, 0)
        dynamic += struct.pack("<qQ", DT_VERNEEDNUM, len(version_groups))
    dynamic += struct.pack("<qQ", DT_NULL, 0)

    note = b""
    if gnu_property_bits is not None:
        desc = struct.pack("<III", GNU_PROPERTY_X86_ISA_1_NEEDED, 4, gnu_property_bits) + b"\0\0\0\0"
        note = struct.pack("<III", 4, len(desc), NT_GNU_PROPERTY_TYPE_0)
        note += b"GNU\0" + desc

    sections: list[tuple[bytes, int, int, int, bytes, int]] = []
    sections.append((b"", SHT_NULL, 0, 0, b"", 0))
    sections.append((b".shstrtab", SHT_STRTAB, 0, len(shstrtab), shstrtab, 1))
    sections.append((b".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, len(text), text, 16))
    if with_dynamic:
        dynstr = strings.bytes()
        sections.append((b".dynstr", SHT_STRTAB, 0, len(dynstr), dynstr, 1))
        sections.append((b".dynsym", SHT_DYNSYM, 0, len(dynsym), bytes(dynsym), 8))
        sections.append((b".gnu.version", SHT_GNU_VERSYM, 0, len(versym), bytes(versym), 2))
        sections.append((b".gnu.version_r", SHT_GNU_VERNEED, 0, len(verneed), bytes(verneed), 4))
        sections.append((b".dynamic", SHT_DYNAMIC, SHF_ALLOC, len(dynamic), bytes(dynamic), 8))
    if gnu_property_bits is not None:
        sections.append((b".note.gnu.property", SHT_NOTE, SHF_ALLOC, len(note), note, 8))

    ehdr_size = 64
    phdr_size = 56
    shdr_size = 64
    phnum = 0
    if interp:
        phnum += 1
    if with_dynamic:
        phnum += 1
    if gnu_property_bits is not None and gnu_property_program_header:
        phnum += 1
    phoff = ehdr_size if phnum else 0

    offset = ehdr_size + phdr_size * phnum
    placed: list[tuple[int, int]] = []
    for name, _typ, _flags, size, data, _align in sections:
        alignment = 16 if name == b".text" else 8
        offset = elfgen.align_up(offset, alignment)
        placed.append((offset, size))
        offset += size

    interp_offset = 0
    interp_bytes = b""
    if interp:
        interp_bytes = interp.encode() + b"\0"
        interp_offset = offset
        offset += len(interp_bytes)
    shoff = elfgen.align_up(offset, 8)

    phdrs = bytearray()
    dynamic_offset = placed[[s[0] for s in sections].index(b".dynamic")][0] if with_dynamic else 0
    note_offset = placed[[s[0] for s in sections].index(b".note.gnu.property")][0] if gnu_property_bits is not None else 0
    if interp:
        phdrs += struct.pack(
            "<IIQQQQQQ", PT_INTERP, PF_R, interp_offset, 0, 0, len(interp_bytes), len(interp_bytes), 1
        )
    if with_dynamic:
        dynamic_size = len(dynamic)
        phdrs += struct.pack(
            "<IIQQQQQQ", PT_DYNAMIC, PF_R, dynamic_offset, 0, 0, dynamic_size, dynamic_size, 8
        )
    if gnu_property_bits is not None and gnu_property_program_header:
        phdrs += struct.pack(
            "<IIQQQQQQ", PT_NOTE, PF_R, note_offset, 0, 0, len(note), len(note), 8
        )

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        etype,
        machine,
        1,
        0x1000 if etype != ET_REL else 0,
        phoff,
        shoff,
        0,
        ehdr_size,
        phdr_size if phnum else 0,
        phnum,
        shdr_size,
        len(sections),
        name_offsets[b".shstrtab"],
    )

    shdrs = bytearray()
    section_index = {name: index for index, (name, *_rest) in enumerate(sections)}
    for index, (name, typ, flags, size, data, _align) in enumerate(sections):
        link = 0
        entsize = 0
        if name == b".dynsym":
            link = section_index[b".dynstr"]
            entsize = 24
        elif name == b".gnu.version":
            link = section_index[b".dynsym"]
            entsize = 2
        elif name in (b".gnu.version_r", b".dynamic", b".dynstr"):
            link = section_index[b".dynstr"]
            entsize = 16 if name == b".dynamic" else 0
        shdrs += struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[name],
            typ,
            flags,
            0x1000 if name == b".text" else 0,
            placed[index][0],
            size,
            link,
            0,
            _align,
            entsize,
        )

    blob = bytearray(shoff + len(shdrs))
    blob[0:len(ehdr)] = ehdr
    if phnum:
        blob[phoff : phoff + len(phdrs)] = phdrs
    for (name, _typ, _flags, _size, data, _align), (data_offset, _size) in zip(sections, placed):
        if data:
            blob[data_offset : data_offset + len(data)] = data
    if interp:
        blob[interp_offset : interp_offset + len(interp_bytes)] = interp_bytes
    blob[shoff : shoff + len(shdrs)] = shdrs
    return bytes(blob)


def write(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    print(path.name, len(data))


def build_sectionless_elf(text: bytes) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    code_offset = 0x80
    size = code_offset + len(text)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        ET_EXEC,
        EM_X86_64,
        1,
        0x1000 + code_offset,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    phdr = struct.pack("<IIQQQQQQ", 1, PF_R | 0x1, 0, 0x1000, 0, size, size, 0x1000)
    return ehdr + phdr + bytes([0]) * (code_offset - len(ehdr) - len(phdr)) + text


def main() -> None:
    out = Path(__file__).parent

    dynamic_glibc_2_28 = build_elf(
        interp=GLIBC_LOADER,
        needed=["libc.so.6"],
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
        unversioned=["custom_unversioned"],
    )
    write(out / "dynamic_glibc_2_28.elf", dynamic_glibc_2_28)

    write(
        out / "dynamic_modeled.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libc.so.6"],
            imports=[
                ("memcpy", "GLIBC_2.14", "libc.so.6"),
                ("strtol", "GLIBC_2.2.5", "libc.so.6"),
            ],
        ),
    )

    write(
        out / "dynamic_libgcc_unwind.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libgcc_s.so.1", "libc.so.6"],
            imports=[("_Unwind_Resume", "GCC_3.0", "libgcc_s.so.1")],
        ),
    )

    write(
        out / "dynamic_glibc_2_38.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libc.so.6"],
            imports=[("__isoc23_strtol", "GLIBC_2.38", "libc.so.6")],
        ),
    )

    write(
        out / "dynamic_glibcxx_3_4_32.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libstdc++.so.6", "libc.so.6"],
            imports=[
                ("_ZN3foo3barEv", "GLIBCXX_3.4.32", "libstdc++.so.6"),
                ("memcpy", "GLIBC_2.28", "libc.so.6"),
            ],
        ),
    )

    write(
        out / "dynamic_cxxabi_1_3_14.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libstdc++.so.6"],
            imports=[("__cxa_throw", "CXXABI_1.3.14", "libstdc++.so.6")],
        ),
    )

    write(
        out / "glibc_private.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libc.so.6"],
            imports=[("__libc_private_fn", "GLIBC_PRIVATE", "libc.so.6")],
        ),
    )

    glibc_loader = build_elf(
        interp=GLIBC_LOADER,
        needed=["libc.so.6"],
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )
    write(out / "glibc_loader.elf", glibc_loader)

    write(
        out / "musl_loader.elf",
        build_elf(interp=MUSL_LOADER, needed=[], imports=[]),
    )

    write(
        out / "dynamic_musl_glibcxx.elf",
        build_elf(
            interp=MUSL_LOADER,
            needed=["libstdc++.so.6"],
            imports=[("_ZN3foo3barEv", "GLIBCXX_3.4.32", "libstdc++.so.6")],
        ),
    )

    write(
        out / "static_no_interp.elf",
        build_elf(etype=ET_EXEC, with_dynamic=False),
    )

    write(
        out / "sectionless_avx2.elf",
        build_sectionless_elf(elfgen.AVX2 + b"\xC3"),
    )

    write(
        out / "shared_glibc_versioned.elf",
        build_elf(
            etype=ET_DYN,
            interp=None,
            needed=["libc.so.6"],
            imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
        ),
    )

    write(
        out / "gnu_property_unknown.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libc.so.6"],
            imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
            gnu_property_bits=ISA_BASELINE | ISA_V2 | ISA_V3 | 0x100,
        ),
    )

    write(
        out / "gnu_property_section_only.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libc.so.6"],
            imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
            gnu_property_bits=ISA_BASELINE | ISA_V2 | ISA_V3,
            gnu_property_program_header=False,
        ),
    )

    write(
        out / "gnu_property_v3.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libc.so.6"],
            imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
            gnu_property_bits=ISA_BASELINE | ISA_V2 | ISA_V3,
        ),
    )

    write(
        out / "gnu_property_none.elf",
        build_elf(
            interp=GLIBC_LOADER,
            needed=["libc.so.6"],
            imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
        ),
    )

    write(out / "aarch64.elf", build_elf(machine=EM_AARCH64, etype=ET_REL, with_dynamic=False))
    write(out / "truncated.elf", dynamic_glibc_2_28[:32])
    write(out / "not_elf.bin", b"this is not an ELF file\n")


if __name__ == "__main__":
    main()
