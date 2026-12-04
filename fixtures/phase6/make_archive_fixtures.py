#!/usr/bin/env python3
"""Generate deterministic Phase 6 archive fixtures plus the ELF members inside
them.

Synthetic, never executed. ELF members are minimal dynamic or static objects
with controllable .text code, DT_NEEDED, DT_RUNPATH (including $ORIGIN, $LIB,
and ${PLATFORM}), and DT_RPATH. Archives are built with the Python standard
library except for the .tar.zst member, which requires the pinned pure-Rust
zstd packer in ``zstdpack/`` (Python 3.13 has no stdlib zstd). The bundle_pax
fixture uses PAX format so long member names are carried by length-prefixed
``path=`` extended-header records; bundle_zip64.zip is a hand-built negative
fixture whose end-of-central-directory record carries zip64 sentinels.

Regeneration is host-independent: zip members pin ``create_system = 0`` and a
1980 timestamp, tar members pin mtime 0 with zero ids and empty owner names,
and gzip members use ``mtime = 0``. The deflate payload comes from the host
zlib and is stable for a given zlib build; a zlib upgrade that changes
compressed bytes must be committed together with the regenerated fixtures.

Regenerate with:

    python fixtures/phase6/make_archive_fixtures.py

The committed .elf/.tar/.tar.gz/.tar.zst/.zip files are what the integration
tests consume.
"""

import struct
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from elfgen import AVX2, BASELINE, align_up  # noqa: E402

ET_EXEC, ET_DYN = 2, 3
EM_X86_64 = 62
SHT_NULL, SHT_PROGBITS, SHT_STRTAB, SHT_DYNSYM, SHT_DYNAMIC = 0, 1, 3, 11, 6
SHT_GNU_VERNEED, SHT_GNU_VERSYM = 0x6FFFFFFE, 0x6FFFFFFF
SHF_ALLOC, SHF_WRITE, SHF_EXECINSTR = 0x2, 0x1, 0x4
PT_DYNAMIC, PT_INTERP = 2, 3
PF_R = 0x4
DT_NULL, DT_NEEDED, DT_STRTAB, DT_SYMTAB, DT_RPATH, DT_RUNPATH = 0, 1, 5, 6, 15, 29
DT_VERSYM, DT_VERNEED, DT_VERNEEDNUM = 0x6FFFFFF0, 0x6FFFFFFE, 0x6FFFFFFF
STB_GLOBAL, STT_FUNC = 1, 2
SHN_UNDEF = 0
VER_NDX_LOCAL, VER_NDX_GLOBAL = 0, 1
GLIBC_LOADER = "/lib64/ld-linux-x86-64.so.2"
TAR_HEADER = 512
TAR_MEMBER = 512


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
    text: bytes = BASELINE,
    etype: int = ET_EXEC,
    interp: str | None = None,
    needed: list[str] | None = None,
    runpath: str | None = None,
    rpath: str | None = None,
    imports: list[tuple[str, str, str]] | None = None,
) -> bytes:
    """Minimal ELF with optional dynamic linkage, versioned imports, runpaths."""
    needed = list(needed or [])
    imports = list(imports or [])

    strings = StringTable()
    for value in needed:
        strings.offset(value)
    for entry in (runpath, rpath):
        if entry:
            strings.offset(entry)
    for symbol, version, soname in imports:
        strings.offset(symbol)
        strings.offset(version)
        strings.offset(soname)

    section_names = [b"", b".shstrtab", b".text"]
    section_names += [b".dynstr", b".dynsym", b".gnu.version", b".gnu.version_r", b".dynamic"]
    if interp_bytes_needed(interp):
        section_names.append(b".interp")
    shstrtab = b"".join(name + b"\0" for name in section_names)
    name_offsets: dict[bytes, int] = {}
    offset = 0
    for name in section_names:
        name_offsets[name] = offset
        offset += len(name) + 1

    dynsym = bytearray()
    versym = bytearray(struct.pack("<H", VER_NDX_LOCAL))
    dynsym += bytes(24)
    next_version_index = 2
    version_groups: list[tuple[str, list[tuple[str, int]]]] = []
    group_index_by_soname: dict[str, int] = {}
    for symbol, version, soname in imports:
        st_name = strings.offset(symbol)
        dynsym += struct.pack(
            "<IBBHQQ", st_name, (STB_GLOBAL << 4) | STT_FUNC, 0, SHN_UNDEF, 0, 0
        )
        if soname not in group_index_by_soname:
            group_index_by_soname[soname] = len(version_groups)
            version_groups.append((soname, []))
        index = next_version_index
        next_version_index += 1
        version_groups[group_index_by_soname[soname]][1].append((version, index))
        versym += struct.pack("<H", index)

    verneed = bytearray()
    for group_index, (soname, aux_entries) in enumerate(version_groups):
        vn_size = 16 + 16 * len(aux_entries)
        vn_next = 0 if group_index + 1 == len(version_groups) else vn_size
        verneed += struct.pack(
            "<HHIII", 1, len(aux_entries), strings.offset(soname), 16, vn_next
        )
        for aux_index, (version, index) in enumerate(aux_entries):
            vna_next = 0 if aux_index + 1 == len(aux_entries) else 16
            verneed += struct.pack("<IHHII", 0, 0, index, strings.offset(version), vna_next)

    dynamic = bytearray()
    for soname in needed:
        dynamic += struct.pack("<qQ", DT_NEEDED, strings.offset(soname))
    if runpath:
        dynamic += struct.pack("<qQ", DT_RUNPATH, strings.offset(runpath))
    if rpath:
        dynamic += struct.pack("<qQ", DT_RPATH, strings.offset(rpath))
    dynamic += struct.pack("<qQ", DT_STRTAB, 0)
    dynamic += struct.pack("<qQ", DT_SYMTAB, 0)
    dynamic += struct.pack("<qQ", DT_VERSYM, 0)
    dynamic += struct.pack("<qQ", DT_VERNEED, 0)
    dynamic += struct.pack("<qQ", DT_VERNEEDNUM, len(version_groups))
    dynamic += struct.pack("<qQ", DT_NULL, 0)

    sections: list[tuple[bytes, int, int, int, bytes, int]] = []
    sections.append((b"", SHT_NULL, 0, 0, b"", 0))
    sections.append((b".shstrtab", SHT_STRTAB, 0, 0, shstrtab, 1))
    sections.append((b".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0x1000, text, 16))
    sections.append((b".dynstr", SHT_STRTAB, 0, 0, strings.bytes(), 1))
    sections.append((b".dynsym", SHT_DYNSYM, 0, 0, bytes(dynsym), 8))
    sections.append((b".gnu.version", SHT_GNU_VERSYM, 0, 0, bytes(versym), 2))
    sections.append((b".gnu.version_r", SHT_GNU_VERNEED, 0, 0, bytes(verneed), 4))
    sections.append((b".dynamic", SHT_DYNAMIC, SHF_ALLOC, 0, bytes(dynamic), 8))
    interp_data = b""
    if interp_bytes_needed(interp):
        interp_data = interp.encode() + b"\0"
        sections.append((b".interp", SHT_PROGBITS, SHF_ALLOC, 0, interp_data, 1))

    ehdr_size, phdr_size, shdr_size = 64, 56, 64
    phnum = 1 + (1 if interp_bytes_needed(interp) else 0)
    phoff = ehdr_size if phnum else 0
    section_index = {name: index for index, (name, *_rest) in enumerate(sections)}

    cursor = ehdr_size + phdr_size * phnum
    placed: list[tuple[int, int]] = []
    for name, _typ, _flags, _addr, data, _align in sections:
        alignment = 16 if name == b".text" else 8
        cursor = align_up(cursor, alignment)
        placed.append((cursor, len(data)))
        cursor += len(data)
    if interp_bytes_needed(interp):
        cursor += len(interp_data)
    shoff = align_up(cursor, 8)

    phdrs = bytearray()
    dynamic_off = placed[section_index[b".dynamic"]][0]
    dynamic_size = len(dynamic)
    phdrs += struct.pack(
        "<IIQQQQQQ", PT_DYNAMIC, PF_R, dynamic_off, 0, 0, dynamic_size, dynamic_size, 8
    )
    if interp_bytes_needed(interp):
        phdrs += struct.pack(
            "<IIQQQQQQ",
            PT_INTERP,
            PF_R,
            placed[section_index[b".interp"]][0],
            0,
            0,
            len(interp_data),
            len(interp_data),
            1,
        )

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident, etype, EM_X86_64, 1,
        0, phoff, shoff, 0,
        ehdr_size, phdr_size if phnum else 0, phnum,
        shdr_size, len(sections), name_offsets[b".shstrtab"],
    )

    shdrs = bytearray()
    for index, (name, typ, flags, addr, data, align) in enumerate(sections):
        link, entsize = 0, 0
        if name == b".dynsym":
            link = section_index[b".dynstr"]
            entsize = 24
        elif name in (b".gnu.version",):
            link = section_index[b".dynsym"]
            entsize = 2
        elif name in (b".gnu.version_r", b".dynamic", b".dynstr"):
            link = section_index[b".dynstr"]
            entsize = 16 if name == b".dynamic" else 0
        shdrs += struct.pack(
            "<IIQQQQIIQQ", name_offsets[name], typ, flags, addr, placed[index][0],
            len(data), link, 0, align, entsize,
        )

    blob = bytearray(shoff + len(shdrs))
    blob[0:len(ehdr)] = ehdr
    blob[phoff : phoff + len(phdrs)] = phdrs
    for index, (_name, _typ, _flags, _addr, data, _align) in enumerate(sections):
        data_off = placed[index][0]
        if data:
            blob[data_off : data_off + len(data)] = data
    blob[shoff : shoff + len(shdrs)] = shdrs
    return bytes(blob)


def interp_bytes_needed(interp: str | None) -> bool:
    return bool(interp)


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print(path.relative_to(HERE), len(data))


def add_bytes(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mtime = 0
    info.mode = 0o644
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    tar.addfile(info, __import__("io").BytesIO(data))


def pack_zstd(source: Path, target: Path) -> None:
    tool = HERE / "zstdpack"
    subprocess.run(
        [
            "cargo", "run", "--quiet", "--locked", "--manifest-path",
            str(tool / "Cargo.toml"), "--",
            str(source), str(target),
        ],
        check=True,
    )
    print(target.relative_to(HERE), target.stat().st_size)


def write_tar(path: Path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in members.items():
            add_bytes(tar, name, data)


def write_tar_gz(path: Path, members: dict[str, bytes]) -> None:
    inner = path.with_suffix("")
    write_tar(inner, members)
    import gzip

    write(path, gzip.compress(inner.read_bytes(), compresslevel=9, mtime=0))


def write_zip(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 0
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)


def main() -> None:
    out = HERE

    app_avx2 = build_elf(
        text=AVX2 + b"\xC3",
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        runpath="$ORIGIN/../lib",
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )
    app_baseline = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        runpath="$ORIGIN/../lib",
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )
    app_missing_dep = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libmissing.so.1"],
        runpath="$ORIGIN/../lib",
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )
    app_lib_token = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        rpath="$CAPS/lib",
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )
    app_lib64_token = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        runpath="$ORIGIN/$LIB",
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )
    app_platform_token = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        runpath="$ORIGIN/${PLATFORM}",
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )
    app_rpath_and_runpath = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        rpath="$ORIGIN/rpath",
        runpath="$ORIGIN/nowhere",
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )
    app_glibc_2_38 = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        runpath="$ORIGIN/../lib",
        imports=[("__isoc23_strtol", "GLIBC_2.38", "libc.so.6")],
    )
    app_static = build_elf(text=BASELINE, etype=ET_EXEC)
    helper_baseline = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libc.so.6"],
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )
    helper_avx2 = build_elf(
        text=AVX2 + b"\xC3",
        interp=GLIBC_LOADER,
        needed=["libc.so.6"],
        imports=[("memcpy", "GLIBC_2.28", "libc.so.6")],
    )

    write(out / "elf" / "app_avx2.elf", app_avx2)
    write(out / "elf" / "app_baseline.elf", app_baseline)
    write(out / "elf" / "app_missing_dep.elf", app_missing_dep)
    write(out / "elf" / "app_lib_token.elf", app_lib_token)
    write(out / "elf" / "app_lib64_token.elf", app_lib64_token)
    write(out / "elf" / "app_platform_token.elf", app_platform_token)
    write(out / "elf" / "app_rpath_and_runpath.elf", app_rpath_and_runpath)
    write(out / "elf" / "app_glibc_2_38.elf", app_glibc_2_38)
    write(out / "elf" / "app_static.elf", app_static)
    write(out / "elf" / "libhelper_baseline.elf", helper_baseline)
    write(out / "elf" / "libhelper_avx2.elf", helper_avx2)

    bundle_origin = {
        "app/bin/app.elf": app_baseline,
        "app/lib/libhelper.so.1": helper_baseline,
    }
    write_tar(out / "bundle_origin.tar", bundle_origin)
    write_tar(out / "bundle_violation.tar", {
        "app/bin/app.elf": app_avx2,
        "app/lib/libhelper.so.1": helper_avx2,
    })
    write_tar(out / "bundle_symbol_version.tar", {
        "app/bin/app.elf": app_glibc_2_38,
        "app/lib/libhelper.so.1": helper_baseline,
    })
    write_tar(out / "bundle_missing_dep.tar", {
        "app/bin/app.elf": app_missing_dep,
    })
    write_tar(out / "bundle_runpath_token.tar", {
        "app/bin/app.elf": app_lib_token,
        "app/lib/libhelper.so.1": helper_baseline,
    })
    write_tar(out / "bundle_minimal.tar", {
        "app/bin/app.elf": app_baseline,
        "app/lib/libhelper.so.1": helper_baseline,
    })
    write_tar(out / "bundle_static.tar", {"app/app_static.elf": app_static})
    write_tar(out / "bundle_noelf.tar", {
        "app/README.txt": b"synthetic archive with no ELF members\n",
        "app/docs/notes.md": b"# notes\n",
    })
    write_tar_gz(out / "bundle_minimal.tar.gz", bundle_origin)

    import gzip as _gzip

    write_zip(out / "bundle_origin.zip", bundle_origin)
    write_zip(out / "bundle_noelf.zip", {
        "app/README.txt": b"synthetic zip with no ELF members\n",
    })
    broken = bytearray((out / "bundle_minimal.tar").read_bytes())
    write(out / "bundle_broken.tar", bytes(broken[: TAR_HEADER + TAR_MEMBER + 256]))

    long_name = "app/bin/" + "n" * 100 + "/deep-module.elf"
    with tarfile.open(out / "bundle_pax.tar", "w", format=tarfile.PAX_FORMAT) as tar:
        add_bytes(tar, "app/bin/app.elf", app_baseline)
        add_bytes(tar, long_name, helper_baseline)
        add_bytes(tar, "app/lib/libhelper.so.1", helper_baseline)
    write_tar(out / "bundle_lib64.tar", {
        "app/bin/app.elf": app_lib64_token,
        "app/bin/lib64/libhelper.so.1": helper_baseline,
    })
    write_tar(out / "bundle_platform.tar", {
        "app/bin/app.elf": app_platform_token,
        "app/bin/x86_64/libhelper.so.1": helper_baseline,
    })
    write_tar(out / "bundle_rpath_and_runpath.tar", {
        "app/bin/app.elf": app_rpath_and_runpath,
        "app/bin/rpath/libhelper.so.1": helper_baseline,
    })

    write_tar(
        out / "bundle_non_elf_dependency.tar",
        {
            "app/bin/app.elf": app_baseline,
            "app/lib/libhelper.so.1": b"not an ELF object\n",
        },
    )

    with tarfile.open(out / "bundle_incomplete.tar", "w", format=tarfile.USTAR_FORMAT) as tar:
        add_bytes(tar, "app/bin/app.elf", app_baseline)
        add_bytes(tar, "app/README.txt", b"regular member\n")
        link = tarfile.TarInfo("app/lib/libhelper-link.so.1")
        link.type = tarfile.SYMTYPE
        link.linkname = "libhelper.so.1"
        link.mtime = 0
        link.mode = 0o777
        link.uid = link.gid = 0
        link.uname = link.gname = ""
        tar.addfile(link)

    zip64 = bytearray()
    zip64 += b"PK\x05\x06"
    zip64 += struct.pack("<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    write(out / "bundle_zip64.zip", bytes(zip64))

    pack_zstd(out / "bundle_minimal.tar", out / "bundle_minimal.tar.zst")


if __name__ == "__main__":
    main()
