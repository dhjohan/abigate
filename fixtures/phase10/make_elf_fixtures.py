#!/usr/bin/env python3
"""Deterministic Phase 10 CET_IBT analysis-model fixtures.

Synthetic x86-64 ELFs that pin the CET_IBT compatibility-model decision made in
``src/cpu.rs`` (see the ``NO_REQUIREMENT_FEATURES`` addendum in
``docs/phase-0/dependency-decisions.md``):

* ``endbr64``/``endbr32`` (iced-x86 ``Code::Endbr64``/``Code::Endbr32``,
  ``CpuidFeature::CET_IBT``) are NOP-encoded markers on a CPU without CET IBT,
  so they impose no CPU requirement and are report-invisible.
* The shadow-stack family (``CpuidFeature::CET_SS``) and other unmapped
  features still surface ``ANALYSIS_LIMIT``; ignoring CET_IBT must not leak into
  either.

They are synthetic, never executed, and built without a compiler or linker:
bytes are hand-picked machine code assembled by ``fixtures/elfgen.py``
(``build_text_elf``), shared with the Phase 3/4 generators.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from elfgen import BASELINE, RDTSCP, build_text_elf

# Instruction encodings verified against iced-x86 1.22 (see the phase10 README).
ENDBR64 = bytes([0xF3, 0x0F, 0x1E, 0xFA])  # Code::Endbr64   -> CpuidFeature::CET_IBT
ENDBR32 = bytes([0xF3, 0x0F, 0x1E, 0xFB])  # Code::Endbr32   -> CpuidFeature::CET_IBT
WRSSD = bytes([0x0F, 0x38, 0xF6, 0x00])    # Code::Wrssd_m32_r32 -> CpuidFeature::CET_SS
RET = bytes([0xC3])                        # ret

FIXTURES = {
    # Baseline code plus the two CET_IBT markers. CET_IBT carries no
    # requirement, so the artifact is plain x86-64-v1 and PASSes with no
    # findings, no unguarded-isa, no safe-dispatched and no CET note.
    "endbr_baseline.elf": build_text_elf(ENDBR64 + ENDBR32 + BASELINE),
    # WRSSD (shadow stack) is a real CET_SS requirement and stays unmapped:
    # INCOMPLETE with analysis-limit.
    "shadow_stack.elf": build_text_elf(BASELINE + WRSSD + RET),
    # endbr64 (ignored CET_IBT) beside rdtscp (a genuine unmapped feature): the
    # ignored marker must not suppress the rdtscp ANALYSIS_LIMIT, so this stays
    # INCOMPLETE with analysis-limit.
    "endbr_plus_rdtscp.elf": build_text_elf(ENDBR64 + RDTSCP + RET),
}


def main() -> None:
    out_dir = Path(__file__).parent
    for name, blob in FIXTURES.items():
        (out_dir / name).write_bytes(blob)
        print(f"wrote {name} ({len(blob)} bytes)")


if __name__ == "__main__":
    main()