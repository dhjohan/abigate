#!/usr/bin/env python3
"""Generate deterministic Phase 5 raw-ELF fixtures for dispatch/call-edge tests.

Synthetic, never executed. Covers: direct call rel32 edges (single + transitive),
CPUID dispatch idiom, IFUNC resolver symbol, and an indirect call.
"""

from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import elfgen

BASE = elfgen.BASE_ADDR
PROLOGUE = bytes([0x55, 0x48, 0x89, 0xE5])
RET = b"\xC3"
AVX2 = bytes([0xC4, 0xE2, 0x7D, 0x58, 0xC0])
CPUID = bytes([0x0F, 0xA2])
INDIRECT_CALL = bytes([0xFF, 0xD0])


def addr_of(index: int) -> int:
    return BASE + index * 16


def call_rel32(from_addr: int, to_addr: int) -> bytes:
    return b"\xE8" + struct.pack("<i", to_addr - (from_addr + 5))


def with_call(caller_index: int, callee_index: int) -> bytes:
    at = addr_of(caller_index) + 4
    return PROLOGUE + call_rel32(at, addr_of(callee_index)) + RET


FIXTURES = {
    "call_chain_startup.elf": elfgen.build_elf(
        [("helper_avx2", AVX2 + RET), ("_start", with_call(1, 0))],
        entry=addr_of(1),
    ),
    "call_chain_transitive.elf": elfgen.build_elf(
        [
            ("leaf_avx2", AVX2 + RET),
            ("mid", with_call(1, 0)),
            ("_start", with_call(2, 1)),
        ],
        entry=addr_of(2),
    ),
    "call_nonstartup.elf": elfgen.build_elf(
        [("helper_avx2", AVX2 + RET), ("_start", PROLOGUE + RET)],
        entry=addr_of(1),
    ),
    "cpuid_dispatch.elf": elfgen.build_elf(
        [("_start", PROLOGUE + CPUID + AVX2 + RET)],
        entry=addr_of(0),
    ),
    "ifunc_dispatch.elf": elfgen.build_elf(
        [
            ("resolver", PROLOGUE + RET),
            ("helper_avx2", AVX2 + RET),
            ("_start", PROLOGUE + RET),
        ],
        entry=addr_of(2),
        ifunc=["resolver"],
    ),
    "indirect_call.elf": elfgen.build_elf(
        [("_start", PROLOGUE + INDIRECT_CALL + RET)],
        entry=addr_of(0),
    ),
}


def main() -> None:
    out_dir = Path(__file__).parent
    for name, blob in FIXTURES.items():
        (out_dir / name).write_bytes(blob)
        print(f"wrote {name} ({len(blob)} bytes)")


if __name__ == "__main__":
    main()
