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
- cet_ibt_text.elf: baseline plus endbr64/endbr32 (NOP without CET IBT, so no
   CPU requirement may be reported)
- endbr64_with_avx2.elf: endbr64 before vpbroadcastd (AVX2); the NOP marker
   must not mask the real AVX2 requirement
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from elfgen import AVX2, AVX512, BASELINE, ENDBR32, ENDBR64, JUNK, MOVAPS, RDTSCP, build_text_elf

FIXTURES = {
    "baseline_v1.elf": build_text_elf(BASELINE),
    "avx2_text.elf": build_text_elf(BASELINE + AVX2 + b"\xC3"),
    "avx512_text.elf": build_text_elf(BASELINE + AVX512 + b"\xC3"),
    "mixed_junk.elf": build_text_elf(BASELINE + JUNK + b"\xC3"),
    "rodata_avx2.elf": build_text_elf(BASELINE, rodata=AVX2),
    "rdtscp_text.elf": build_text_elf(BASELINE + RDTSCP + b"\xC3"),
    "sse_then_avx2.elf": build_text_elf(BASELINE + MOVAPS + AVX2 + b"\xC3"),
    "cet_ibt_text.elf": build_text_elf(BASELINE + ENDBR64 + ENDBR32 + b"\xC3"),
    "endbr64_with_avx2.elf": build_text_elf(BASELINE + ENDBR64 + AVX2 + b"\xC3"),
}


def main() -> None:
    out_dir = Path(__file__).parent
    for name, blob in FIXTURES.items():
        (out_dir / name).write_bytes(blob)
        print(f"wrote {name} ({len(blob)} bytes)")


if __name__ == "__main__":
    main()
