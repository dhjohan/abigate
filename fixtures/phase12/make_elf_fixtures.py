#!/usr/bin/env python3
"""Phase 12 dispatch-guard fixtures.

Synthetic x86-64 objects, never executed. Each object is a hand-assembled
direct-branch CPUID/XGETBV guard plus its uses, laid out by the shared
``fixtures/elfgen.py`` builders so function ranges come from real ``.eh_frame``
FDEs and a symbol table, exactly like the artifacts a shipped binary carries.

The fixtures exist to prove both directions of the Phase 12 contract:

* positive objects prove a guard that gates every requirement-bearing use, so
  the report carries ``SAFE_DISPATCHED`` for that site and passes a matching
  target;
* negative objects keep an unproven site, so the report keeps
  ``UNKNOWN_DISPATCH`` (and ``UNGUARDED_ISA`` where a use is genuinely
  unguarded) and never claims ``SAFE_DISPATCHED``.

Generation is pure byte math: the assembler below is a fixed two-pass label
resolver and ``build_elf`` pins section offsets, so the same script produces
byte-identical files on every host.
"""

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from elfgen import AVX512, AVX2, BASE_ADDR, build_elf  # noqa: E402

BASELINE_FUNCTION = bytes([0x55, 0x48, 0x89, 0xE5, 0xC3])  # push rbp; mov rbp,rsp; ret
PDEP = bytes.fromhex("C4E25BF5C1")                         # pdep rax, rcx, rdx (BMI2)
MULX = bytes.fromhex("C4E27BF7C1")                         # mulx rax, rcx, rdx (BMI2)
LZCNT = bytes.fromhex("F30FBDC1")                          # lzcnt eax, ecx (ABM)
AVX512F = bytes.fromhex("62F1FD486FC1")                    # vmovdqu64 zmm0, zmm1
F16C = bytes.fromhex("C4E27913C0")                         # vcvtph2ps xmm0, xmm0
CPU_AVX512_F = 1 << 16
XCR0_AVX512 = 0xE6
RET = bytes([0xC3])


def mov_eax(imm: int) -> bytes:
    return bytes([0xB8]) + struct.pack("<I", imm)


def xor_ecx_ecx() -> bytes:
    return bytes([0x31, 0xC9])


def cpuid() -> bytes:
    return bytes([0x0F, 0xA2])


def xgetbv() -> bytes:
    return bytes([0x0F, 0x01, 0xD0])


def and_reg_imm32(register: str, imm: int) -> bytes:
    encoding = {"eax": 0xE0, "ecx": 0xE1, "edx": 0xE2, "ebx": 0xE3}
    return bytes([0x81, encoding[register]]) + struct.pack("<I", imm)


def cmp_reg_imm32(register: str, imm: int) -> bytes:
    encoding = {"eax": 0xF8, "ecx": 0xF9, "edx": 0xFA, "ebx": 0xFB}
    return bytes([0x81, encoding[register]]) + struct.pack("<I", imm)


def and_reg_imm8(register: str, imm: int) -> bytes:
    encoding = {"eax": 0xE0, "ecx": 0xE1, "edx": 0xE2, "ebx": 0xE3}
    return bytes([0x83, encoding[register], imm])


def cmp_reg_imm8(register: str, imm: int) -> bytes:
    encoding = {"eax": 0xF8, "ecx": 0xF9, "edx": 0xFA, "ebx": 0xFB}
    return bytes([0x83, encoding[register], imm])


def mov_eax_riprel() -> bytes:
    return bytes([0x8B, 0x05]) + struct.pack("<i", 0)


def jmp_rax() -> bytes:
    return bytes([0xFF, 0xE0])


class Asm:
    """Two-pass label resolver for the instruction list used by these fixtures."""

    def __init__(self) -> None:
        self.items: list[tuple[str, object]] = []
        self.labels: dict[str, int] = {}

    def emit(self, name: str, instruction: bytes) -> None:
        self.items.append((name, instruction))
        return None

    def label(self, name: str) -> None:
        self.items.append(("label", name))

    def branch(self, name: str, opcode: bytes, target: str) -> None:
        self.items.append((name, (opcode, target)))
        return None

    def assemble(self) -> tuple[bytes, dict[str, int]]:
        addresses: dict[str, int] = {}
        cursor = 0
        for name, payload in self.items:
            if name == "label":
                addresses[payload] = cursor
                continue
            cursor += len(payload) if isinstance(payload, bytes) else 6
        out = bytearray()
        for name, payload in self.items:
            if name == "label":
                continue
            if isinstance(payload, bytes):
                out += payload
                continue
            opcode, target = payload
            displacement = addresses[target] - (len(out) + 6)
            out += opcode + struct.pack("<i", displacement)
        self.labels = addresses
        return bytes(out), addresses


def canonical_os_and_avx2_guard(body: bytes, leaf_register: str = "ebx") -> tuple[bytes, dict[str, int]]:
    """The canonical compiler shape: OS-capable AVX state, then the leaf-7 bit."""
    asm = Asm()
    asm.emit("mov eax, 1", mov_eax(1))
    asm.emit("cpuid leaf 1", cpuid())
    asm.emit("and ecx, osxsave|avx", and_reg_imm32("ecx", 0x1800_0000))
    asm.emit("cmp ecx, osxsave|avx", cmp_reg_imm32("ecx", 0x1800_0000))
    asm.branch("jne skip os", bytes([0x0F, 0x85]), "skip")
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("xgetbv", xgetbv())
    if leaf_register == "ebx":
        asm.emit("and eax, xcr0 ymm", and_reg_imm32("eax", 0x6))
        asm.emit("cmp eax, xcr0 ymm", cmp_reg_imm32("eax", 0x6))
    else:
        asm.emit("and eax, xcr0 zmm", and_reg_imm32("eax", 0xE6))
        asm.emit("cmp eax, xcr0 zmm", cmp_reg_imm32("eax", 0xE6))
    asm.branch("jne skip state", bytes([0x0F, 0x85]), "skip")
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, avx2", and_reg_imm32("ebx", 0x20))
    asm.emit("cmp ebx, avx2", cmp_reg_imm32("ebx", 0x20))
    asm.branch("jne skip leaf7", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def leaf7_only_guard(body: bytes) -> bytes:
    """A CPU-capability check with no OS-state predicate: it cannot prove AVX2."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, avx2", and_reg_imm32("ebx", 0x20))
    asm.emit("cmp ebx, avx2", cmp_reg_imm32("ebx", 0x20))
    asm.branch("jne skip", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def wrong_leaf_guard(body: bytes) -> bytes:
    """The same bit test, but on leaf 1, where that register carries no AVX2 bit."""
    asm = Asm()
    asm.emit("mov eax, 1", mov_eax(1))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 1", cpuid())
    asm.emit("and ebx, avx2 bit", and_reg_imm32("ebx", 0x20))
    asm.emit("cmp ebx, avx2 bit", cmp_reg_imm32("ebx", 0x20))
    asm.branch("jne skip", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def uncurated_bit_guard(body: bytes) -> bytes:
    """A bit with no curated feature mapping, so the predicate proves nothing."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, bit 4", and_reg_imm32("ebx", 0x10))
    asm.emit("cmp ebx, bit 4", cmp_reg_imm32("ebx", 0x10))
    asm.branch("jne skip", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def feature_mismatch_guard(body: bytes) -> bytes:
    """A proven AVX2 guard whose body needs AVX-512 the predicate never tested."""
    asm = Asm()
    asm.emit("mov eax, 1", mov_eax(1))
    asm.emit("cpuid leaf 1", cpuid())
    asm.emit("and ecx, osxsave|avx", and_reg_imm32("ecx", 0x1800_0000))
    asm.emit("cmp ecx, osxsave|avx", cmp_reg_imm32("ecx", 0x1800_0000))
    asm.branch("jne skip os", bytes([0x0F, 0x85]), "skip")
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("xgetbv", xgetbv())
    asm.emit("and eax, xcr0 ymm", and_reg_imm32("eax", 0x6))
    asm.emit("cmp eax, xcr0 ymm", cmp_reg_imm32("eax", 0x6))
    asm.branch("jne skip state", bytes([0x0F, 0x85]), "skip")
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, avx2", and_reg_imm32("ebx", 0x20))
    asm.emit("cmp ebx, avx2", cmp_reg_imm32("ebx", 0x20))
    asm.branch("jne skip leaf7", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def global_memory_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """Dispatch on a global CPU-model word, which abigate does not analyze."""
    asm = Asm()
    asm.emit("mov eax, global flag", mov_eax_riprel())
    asm.emit("test eax, bit 0", bytes([0xA8, 0x01]))
    asm.branch("jne skip", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def indirect_jump_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """A proven-capability guard whose region leaves through an indirect jump."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, avx2", and_reg_imm32("ebx", 0x20))
    asm.emit("cmp ebx, avx2", cmp_reg_imm32("ebx", 0x20))
    asm.branch("jne skip", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("jmp rax", jmp_rax())
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def bt_guard(body: bytes) -> bytes:
    """The `bt`/`jc` shape, guarded by the XCR0 predicate for the AVX state."""
    asm = Asm()
    asm.emit("mov eax, 1", mov_eax(1))
    asm.emit("cpuid leaf 1", cpuid())
    asm.emit("and ecx, osxsave|avx", and_reg_imm32("ecx", 0x1800_0000))
    asm.emit("cmp ecx, osxsave|avx", cmp_reg_imm32("ecx", 0x1800_0000))
    asm.branch("jne skip os", bytes([0x0F, 0x85]), "skip")
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("xgetbv", xgetbv())
    asm.emit("and eax, xcr0 ymm", and_reg_imm32("eax", 0x6))
    asm.emit("cmp eax, xcr0 ymm", cmp_reg_imm32("eax", 0x6))
    asm.branch("jne skip state", bytes([0x0F, 0x85]), "skip")
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.label("body")
    asm.emit("bt ebx, avx2", bytes([0x0F, 0xBA, 0xE3, 0x05]))
    asm.branch("jnc skip", bytes([0x0F, 0x83]), "skip")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def bmi2_guard(body: bytes) -> bytes:
    """A BMI2 guard: the CPU capability alone is sufficient, no OS-state check."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("bt ebx, bmi2", bytes([0x0F, 0xBA, 0xE3, 0x08]))
    asm.branch("jnc skip", bytes([0x0F, 0x83]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def shift_test_guard(body: bytes) -> bytes:
    """The `shr`/`test`/`jnz` shape over the BMI2 bit."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("shr ebx, 8", bytes([0xC1, 0xEB, 0x08]))
    asm.emit("test ebx, 1", bytes([0xF7, 0xC3, 0x01, 0x00, 0x00, 0x00]))
    asm.branch("jz skip", bytes([0x0F, 0x84]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def multi_use_guard(body: bytes, uses: int) -> tuple[bytes, dict[str, int]]:
    """The same guarded feature used several times inside the guarded region."""
    asm = Asm()
    asm.emit("mov eax, 1", mov_eax(1))
    asm.emit("cpuid leaf 1", cpuid())
    asm.emit("and ecx, osxsave|avx", and_reg_imm32("ecx", 0x1800_0000))
    asm.emit("cmp ecx, osxsave|avx", cmp_reg_imm32("ecx", 0x1800_0000))
    asm.branch("jne skip os", bytes([0x0F, 0x85]), "skip")
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("xgetbv", xgetbv())
    asm.emit("and eax, xcr0 ymm", and_reg_imm32("eax", 0x6))
    asm.emit("cmp eax, xcr0 ymm", cmp_reg_imm32("eax", 0x6))
    asm.branch("jne skip state", bytes([0x0F, 0x85]), "skip")
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, avx2", and_reg_imm32("ebx", 0x20))
    asm.emit("cmp ebx, avx2", cmp_reg_imm32("ebx", 0x20))
    asm.branch("jne skip leaf7", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for use in range(uses):
        asm.emit(f"body {use}", body[use % len(body)])
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()




def avx512_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """The canonical shape for an AVX-512 body: YMM and ZMM XCR0 state."""
    asm = Asm()
    asm.emit("mov eax, 1", mov_eax(1))
    asm.emit("cpuid leaf 1", cpuid())
    asm.emit("and ecx, osxsave|avx", and_reg_imm32("ecx", 0x1800_0000))
    asm.emit("cmp ecx, osxsave|avx", cmp_reg_imm32("ecx", 0x1800_0000))
    asm.branch("jne skip os", bytes([0x0F, 0x85]), "skip")
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("xgetbv", xgetbv())
    asm.emit("and eax, xcr0 family", and_reg_imm32("eax", XCR0_AVX512))
    asm.emit("cmp eax, xcr0 family", cmp_reg_imm32("eax", XCR0_AVX512))
    asm.branch("jne skip state", bytes([0x0F, 0x85]), "skip")
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, avx512f", and_reg_imm32("ebx", CPU_AVX512_F))
    asm.emit("cmp ebx, avx512f", cmp_reg_imm32("ebx", CPU_AVX512_F))
    asm.branch("jne skip leaf7", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def lzcnt_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """The `bt`/`jnc` shape over the extended-leaf ABM bit, which needs no OS state."""
    asm = Asm()
    asm.emit("mov eax, extended leaf", mov_eax(0x8000_0001))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid extended", cpuid())
    asm.emit("bt ecx, lzcnt", bytes([0x0F, 0xBA, 0xE1, 0x05]))
    asm.branch("jnc skip", bytes([0x0F, 0x83]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()



def compiler_shaped_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """The De Morgan shape a real compiler emits: invert, then `and`/`test`.

    gcc -O2 turns ``(ecx & mask) != mask`` into ``not ecx; and ecx, mask; jne``
    and tests the low byte of the inverted XCR0 with ``test al, imm``. A plain
    multi-bit ``and`` with ``jne`` is an "any bit set" test that proves nothing,
    so the inversion is what makes the multi-bit mask sound here.
    """
    asm = Asm()
    asm.emit("mov eax, 1", mov_eax(1))
    asm.emit("cpuid leaf 1", cpuid())
    asm.emit("not ecx", bytes([0xF7, 0xD1]))
    asm.emit("and ecx, osxsave|avx", and_reg_imm32("ecx", 0x1800_0000))
    asm.branch("jne skip os", bytes([0x0F, 0x85]), "skip")
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("xgetbv", xgetbv())
    asm.emit("not eax", bytes([0xF7, 0xD0]))
    asm.emit("test eax, xcr0 ymm", bytes([0xA9]) + struct.pack("<I", 6))
    asm.branch("jne skip state", bytes([0x0F, 0x85]), "skip")
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, avx2", and_reg_imm8("ebx", 0x20))
    asm.branch("je skip leaf7", bytes([0x0F, 0x84]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def wrong_polarity_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """The taken edge is the bit-clear path: `test`/`jz body` proves nothing."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("test ebx, bmi2", bytes([0xF7, 0xC3, 0x00, 0x01, 0x00, 0x00]))
    asm.branch("jz body", bytes([0x0F, 0x84]), "body")
    asm.emit("ret skip path", RET)
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    return asm.assemble()


def bt_wrong_branch_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """`bt` sets CF, so a ZF branch after it does not test the bit."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("bt ebx, bmi2", bytes([0x0F, 0xBA, 0xE3, 0x08]))
    asm.branch("jz body", bytes([0x0F, 0x84]), "body")
    asm.emit("ret skip path", RET)
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    return asm.assemble()


def clobbered_register_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """The CPUID result is overwritten from the stack before the bit test."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("mov ebx, [rsp]", bytes([0x8B, 0x1C, 0x24]))
    asm.emit("test ebx, bmi2", bytes([0xF7, 0xC3, 0x00, 0x01, 0x00, 0x00]))
    asm.branch("je skip", bytes([0x0F, 0x84]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def mid_block_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """A BMI2 guard whose body starts with a NOP, so `body + 1` is a boundary."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("bt ebx, bmi2", bytes([0x0F, 0xBA, 0xE3, 0x08]))
    asm.branch("jnc skip", bytes([0x0F, 0x83]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def mov_provenance_guard(body: bytes) -> bytes:
    """The leaf-7 EBX result moved to EAX, then tested there: still the same bits."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("mov eax, ebx", bytes([0x89, 0xD8]))
    asm.emit("bt eax, bmi2", bytes([0x0F, 0xBA, 0xE0, 0x08]))
    asm.branch("jnc skip", bytes([0x0F, 0x83]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def xgetbv_mov_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """The canonical chain, with the XGETBV low half moved to EBX before testing."""
    asm = Asm()
    asm.emit("mov eax, 1", mov_eax(1))
    asm.emit("cpuid leaf 1", cpuid())
    asm.emit("and ecx, osxsave|avx", and_reg_imm32("ecx", 0x1800_0000))
    asm.emit("cmp ecx, osxsave|avx", cmp_reg_imm32("ecx", 0x1800_0000))
    asm.branch("jne skip os", bytes([0x0F, 0x85]), "skip")
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("xgetbv", xgetbv())
    asm.emit("mov ebx, eax", bytes([0x89, 0xC3]))
    asm.emit("and ebx, xcr0 ymm", and_reg_imm32("ebx", 0x6))
    asm.emit("cmp ebx, xcr0 ymm", cmp_reg_imm32("ebx", 0x6))
    asm.branch("jne skip state", bytes([0x0F, 0x85]), "skip")
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, avx2", and_reg_imm32("ebx", 0x20))
    asm.emit("cmp ebx, avx2", cmp_reg_imm32("ebx", 0x20))
    asm.branch("jne skip leaf7", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def mov_provenance_wrong_guard(body: bytes) -> bytes:
    """Leaf-7 EDX moved into EBX: its bit 8 is not the BMI2 bit of EBX."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("mov ebx, edx", bytes([0x89, 0xD3]))
    asm.emit("test ebx, bmi2 bit", bytes([0xF7, 0xC3, 0x00, 0x01, 0x00, 0x00]))
    asm.branch("jne body", bytes([0x0F, 0x85]), "body")
    asm.emit("ret skip path", RET)
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    return asm.assemble()


def high_byte_clobber_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """A write to BH zeroes part of EBX, so the leaf-7 EBX result no longer holds."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("mov bh, 0", bytes([0xB7, 0x00]))
    asm.emit("test ebx, bmi2", bytes([0xF7, 0xC3, 0x00, 0x01, 0x00, 0x00]))
    asm.branch("jne body", bytes([0x0F, 0x85]), "body")
    asm.emit("ret skip path", RET)
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    return asm.assemble()


def inverted_multibit_cmp_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """`not`/`and`/`cmp` against two bits: inequality means any bit set, not both."""
    asm = Asm()
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("not ebx", bytes([0xF7, 0xD3]))
    asm.emit("and ebx, bmi1|bmi2", and_reg_imm32("ebx", 0x108))
    asm.emit("cmp ebx, bmi1|bmi2", cmp_reg_imm32("ebx", 0x108))
    asm.branch("jne body", bytes([0x0F, 0x85]), "body")
    asm.emit("ret skip path", RET)
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    return asm.assemble()


def xgetbv_high_half_guard(body: bytes) -> tuple[bytes, dict[str, int]]:
    """The canonical chain, but the XGETBV test reads EDX, the high XCR0 half."""
    asm = Asm()
    asm.emit("mov eax, 1", mov_eax(1))
    asm.emit("cpuid leaf 1", cpuid())
    asm.emit("and ecx, osxsave|avx", and_reg_imm32("ecx", 0x1800_0000))
    asm.emit("cmp ecx, osxsave|avx", cmp_reg_imm32("ecx", 0x1800_0000))
    asm.branch("jne skip os", bytes([0x0F, 0x85]), "skip")
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("xgetbv", xgetbv())
    asm.emit("and edx, xcr0 ymm bits", and_reg_imm32("edx", 0x6))
    asm.emit("cmp edx, xcr0 ymm bits", cmp_reg_imm32("edx", 0x6))
    asm.branch("jne skip state", bytes([0x0F, 0x85]), "skip")
    asm.emit("mov eax, 7", mov_eax(7))
    asm.emit("xor ecx, ecx", xor_ecx_ecx())
    asm.emit("cpuid leaf 7", cpuid())
    asm.emit("and ebx, avx2", and_reg_imm32("ebx", 0x20))
    asm.emit("cmp ebx, avx2", cmp_reg_imm32("ebx", 0x20))
    asm.branch("jne skip leaf7", bytes([0x0F, 0x85]), "skip")
    asm.label("body")
    for index, chunk in enumerate(body):
        asm.emit(f"body {index}", chunk)
    asm.emit("ret body", RET)
    asm.label("skip")
    asm.emit("ret skip", RET)
    return asm.assemble()


def code(guard: tuple[bytes, dict[str, int]]) -> bytes:
    """The assembled bytes of a guard, dropping its label table."""
    return guard[0]


def caller_of(target: int, at: int) -> bytes:
    """A direct call to `target` from a function placed at `at`."""
    return bytes([0xE8]) + struct.pack("<i", target - (at + 5)) + RET

OUT = Path(__file__).resolve().parent


def write(name: str, blob: bytes) -> None:
    (OUT / name).write_bytes(blob)
    print(f"{name}: {len(blob)} bytes")


def main() -> int:
    # Positive: the canonical compiler shape over a 256-bit integer body.
    write(
        "guard_cpuid_avx2.elf",
        build_elf([("dispatch_avx2", code(canonical_os_and_avx2_guard([AVX2])))], entry=0),
    )
    # Positive: the `bt`/`jnc` shape over the same body.
    write(
        "guard_bt_avx2.elf",
        build_elf([("dispatch_bt", code(bt_guard([AVX2])))], entry=0),
    )
    # Positive: AVX-512 body with the four XCR0 state bits required.
    write(
        "guard_avx512.elf",
        build_elf([("dispatch_avx512", code(avx512_guard([AVX512F])))], entry=0),
    )
    # Positive: the extended-leaf `bt` shape for a feature needing no OS state.
    write(
        "guard_extended_lzcnt.elf",
        build_elf([("dispatch_lzcnt", code(lzcnt_guard([LZCNT])))], entry=0),
    )
    # Positive: BMI2 alone, which needs no OS-state predicate.
    write(
        "guard_bmi2.elf",
        build_elf([("dispatch_bmi2", code(bmi2_guard([PDEP])))], entry=0),
    )
    # Positive: the `shr`/`test` shape over the BMI2 bit.
    write(
        "guard_shift_bmi2.elf",
        build_elf([("dispatch_shift", code(shift_test_guard([MULX])))], entry=0),
    )
    # Positive: three guarded uses of the same feature.
    write(
        "guard_multi_use_avx2.elf",
        build_elf(
            [("dispatch_multi", code(multi_use_guard([AVX2], 3)))], entry=0
        ),
    )
    # Positive: a guarded dispatcher beside an ordinary baseline function.
    write(
        "guard_with_baseline_neighbour.elf",
        build_elf(
            [
                ("dispatch_avx2", code(canonical_os_and_avx2_guard([AVX2]))),
                ("plain", BASELINE_FUNCTION),
            ],
            entry=0,
        ),
    )
    # Positive: the inverted `not`/`and`/`test` shapes a real compiler emits,
    # including the multi-bit mask that an inversion is what makes sound.
    write(
        "guard_compiler_shapes.elf",
        build_elf(
            [
                (
                    "dispatch_compiler_shapes",
                    code(compiler_shaped_guard([AVX2])),
                )
            ],
            entry=0,
        ),
    )
    # Negative: capability check without the OS-state predicate.
    write(
        "guard_missing_os_state.elf",
        build_elf([("dispatch_leaf7_only", code(leaf7_only_guard([AVX2])))], entry=0),
    )
    # Negative: the same bit test on a leaf where it carries no meaning.
    write(
        "guard_wrong_leaf.elf",
        build_elf([("dispatch_wrong_leaf", code(wrong_leaf_guard([AVX2])))], entry=0),
    )
    # Negative: a bit with no curated feature mapping.
    write(
        "guard_uncurated_bit.elf",
        build_elf([("dispatch_uncurated", code(uncurated_bit_guard([AVX2])))], entry=0),
    )
    # Negative: the guard proves AVX2 but the body needs AVX-512.
    write(
        "guard_feature_mismatch.elf",
        build_elf(
            [("dispatch_mismatch", code(feature_mismatch_guard([AVX512])))], entry=0
        ),
    )
    # Negative: dispatch on a global CPU-model word.
    write(
        "guard_global_memory.elf",
        build_elf([("dispatch_global", code(global_memory_guard([AVX2])))], entry=0),
    )
    # Negative: an indirect jump inside the guarded region.
    write(
        "guard_indirect_jump.elf",
        build_elf([("dispatch_indirect", code(indirect_jump_guard([AVX2])))], entry=0),
    )
    # Negative: an unguarded AVX2 use beside a guarded one proves nothing.
    write(
        "guard_unguarded_use.elf",
        build_elf(
            [
                ("dispatch_avx2", code(canonical_os_and_avx2_guard([AVX2]))),
                ("unguarded_avx2", AVX2 + RET),
            ],
            entry=0,
        ),
    )
    # Negative: the guarded body is also the target of a call from elsewhere.
    guard, labels = canonical_os_and_avx2_guard([AVX2])
    body_address = BASE_ADDR + labels["body"]
    caller_at = BASE_ADDR + ((len(guard) + 15) // 16) * 16
    write(
        "guard_alternate_entry.elf",
        build_elf(
            [
                ("dispatch_avx2", guard),
                ("caller", caller_of(body_address, caller_at)),
            ],
            entry=0,
        ),
    )
    # Negative: no .eh_frame and no symbol table, so no function recovery.
    write(
        "guard_unrecovered.elf",
        build_elf(
            [("dispatch_avx2", code(canonical_os_and_avx2_guard([AVX2])))],
            eh_frame=False,
            with_symtab=False,
            entry=0,
        ),
    )
    # Negative: the guard is startup-reachable through .init_array.
    write(
        "guard_startup.elf",
        build_elf(
            [("dispatch_avx2", code(canonical_os_and_avx2_guard([AVX2])))],
            init_array=[BASE_ADDR],
        ),
    )
    # Negative: the guarded body sits on the bit-clear (taken) edge.
    write(
        "guard_wrong_polarity.elf",
        build_elf([("dispatch_wrong_polarity", code(wrong_polarity_guard([PDEP])))], entry=0),
    )
    # Negative: `bt` paired with a ZF branch does not test the carry bit.
    write(
        "guard_bt_wrong_branch.elf",
        build_elf([("dispatch_bt_wrong", code(bt_wrong_branch_guard([PDEP])))], entry=0),
    )
    # Negative: the tested register was overwritten after CPUID.
    write(
        "guard_clobbered_register.elf",
        build_elf(
            [("dispatch_clobbered", code(clobbered_register_guard([PDEP])))], entry=0
        ),
    )
    # Negative: a call from elsewhere lands in the middle of the guarded block.
    guard, labels = mid_block_guard([bytes([0x90]), PDEP])
    body_address = BASE_ADDR + labels["body"] + 1
    caller_at = BASE_ADDR + ((len(guard) + 15) // 16) * 16
    write(
        "guard_mid_block_entry.elf",
        build_elf(
            [
                ("dispatch_mid_block", guard),
                ("caller", caller_of(body_address, caller_at)),
            ],
            entry=0,
        ),
    )
    # Positive: the leaf-7 EBX result moved to EAX and tested there.
    write(
        "guard_mov_provenance.elf",
        build_elf([("dispatch_mov", code(mov_provenance_guard([PDEP])))], entry=0),
    )
    # Positive: the XGETBV low half moved to EBX and tested there.
    write(
        "guard_xgetbv_mov.elf",
        build_elf([("dispatch_xgetbv_mov", code(xgetbv_mov_guard([AVX2])))], entry=0),
    )
    # Negative: leaf-7 EDX moved into EBX does not carry the BMI2 bit.
    write(
        "guard_mov_provenance_wrong.elf",
        build_elf(
            [("dispatch_mov_wrong", code(mov_provenance_wrong_guard([PDEP])))], entry=0
        ),
    )
    # Negative: a high-byte write clobbers the tested parent register.
    write(
        "guard_high_byte_clobber.elf",
        build_elf(
            [("dispatch_high_byte", code(high_byte_clobber_guard([PDEP])))], entry=0
        ),
    )
    # Negative: inverted multi-bit `and`/`cmp` inequality proves any bit, not both.
    write(
        "guard_inverted_multibit_cmp.elf",
        build_elf(
            [("dispatch_inv_multibit", code(inverted_multibit_cmp_guard([PDEP])))],
            entry=0,
        ),
    )
    # Negative: the XGETBV high half in EDX carries no low XCR0 state bits.
    write(
        "guard_xgetbv_high_half.elf",
        build_elf(
            [("dispatch_xgetbv_high", code(xgetbv_high_half_guard([AVX2])))], entry=0
        ),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())