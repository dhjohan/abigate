# Phase 10 trust boundaries and the malformed-input gate

Every byte abigate reads from an artifact is attacker-controlled input to a
parser. The tool must never execute the artifact (frozen invariant), so the
security boundary is the parsing layer itself: a parser that panics, hangs,
allocates without bound, or silently misreads bytes fails the tool's contract
even when the verdict happens to look right. This document inventories those
boundaries and records how the malformed-input gate holds them.

## Failure classes and the invariants that catch them

| Failure class | Attack outcome | Gate invariant that catches it |
|---|---|---|
| Panic / abort / signal exit | Availability (crash) | exit code in {0, 1, 2}; no panic markers on stderr |
| Unbounded loop or slow path | Availability (hang) | per-case 20 s wall-clock timeout |
| Unbounded allocation | Memory exhaustion | deterministic byte caps in every reader (below), plus the 1 GiB input bound |
| Silent wrong verdict | Integrity (fails **open**) | verdict recomputed from findings; exit code equals the strict mapping; golden drift rule |

The last row is the reason the gate exists. A lint set can forbid `unwrap` and
indexing, and it does, but lints do not prove that a *composition* of bounded
parsers cannot misread an adversarial byte sequence and report a clean PASS.

## Boundary inventory

| Boundary | Entry points | Bounds enforced | Failure contract |
|---|---|---|---|
| Whole-file input | `input::read_bounded`, `input::classify` | 1 GiB raw/archive cap; `u64::MAX` guard; magic-byte format detection (never filenames) | `AppError::Input`, exit 2, empty stdout |
| ELF metadata | `elf::parse`, `elf::inspect` (object 0.41) | object-crate validation; section/segment data sliced through `.get()`; checked address arithmetic | `AppError::Input` naming the construct, exit 2 |
| Unwind tables | `ehframe::fde_ranges`, `fde_ranges_with_base` (gimli) | `MAX_FUNCTIONS`; explicit truncated flag; range ordering re-checked | `ANALYSIS_LIMIT` note (`eh_frame_error`), verdict `INCOMPLETE` |
| Instruction decode | `scan::scan_executable_regions` (iced-x86) | `MAX_DECODE_BYTES`, `MAX_INSTRUCTIONS`, `MAX_FUNCTIONS`, `MAX_CALL_EDGES`, `MAX_EVIDENCE_SAMPLES`; Phase 10 wall-clock deadline | `RESOURCE_LIMIT`/`ANALYSIS_LIMIT` (`truncated`, `functions_capped`, `call_edges_capped`, unmapped features preserved loudly) |
| Archive readers | `archive::extract` — tar, gzip (flate2), zstd (ruzstd), zip | `MAX_ARCHIVE_ENTRIES`, `MAX_ARCHIVE_ENTRY_BYTES`, `MAX_ARCHIVE_TOTAL_BYTES`, per-format budgets; checksum and declared-size verification | budget exhaustion is a reported `RESOURCE_LIMIT` with an incomplete archive, never an unbounded walk; truncation is a controlled exit-2 error |
| Container images | `image::resolve` — docker `manifest.json`, OCI `index.json`, layer walk | `MAX_IMAGE_LAYERS`, `MAX_IMAGE_TOTAL_BYTES`, `MAX_IMAGE_COUNT`, `MAX_IMAGE_FILES`, `MAX_IMAGE_NOTES`, `MAX_IMAGE_OVERLAY_WORK`; strict blob-digest syntax; escaping member paths recorded, never applied | missing/blob/overlay failures are `UNRESOLVED`/`ANALYSIS_LIMIT` and `INCOMPLETE`, never a silently empty image |
| Package metadata | `package.rs` — wheel `WHEEL`, PEP 825 `variant.json`, Node `package.json` | `MAX_PACKAGE_METADATA_BYTES`; schema-major gating | missing or uninterpretable declarations are reported, never skipped |
| Policy files | `policy.rs` — TOML 1.0 grammar subset + policy schema | 64 KiB policy bound; boundary-named diagnostics with line and column | `AppError::Config`, exit 2; a true TOML subset proven by the tomllib parity gate |
| Report renderers | `sarif.rs`, `html.rs` over report fields | full escaping of every interpolated value; deterministic ordering | hostile strings cannot break out of text or attributes (unit-tested) |

## The malformed-input gate

`scripts/mutate_fixtures.py` generates a seeded adversarial corpus from the
committed fixtures plus synthesized magic-header stubs. Its operators are pure
byte math, so the corpus is identical on every host: boundary truncations,
header-field bit flips, magic corruption, **size/count-field inflation** (ELF
`e_phoff`/`e_shoff`/`e_phnum`/`e_shnum`, tar `size`, zip EOCD counters, zstd
frame-header descriptors — the classic parser-abuse class, with tar checksums
recomputed so the parser reaches the size logic instead of stopping at the
checksum), path-dangerous member names, nested compression, mid-member
truncation, polyglots, and self-concatenation.

`scripts/check_malformed.py` runs the compiled CLI over every case with
`--target rhel8 --format json --no-policy` (the `--no-policy` pins the run
against a future repository-root `.abigate.toml` silently changing verdicts)
and enforces the four invariant classes above, including an independent
recomputation of the verdict from the findings rather than a restatement of the
tool's own mapping.

**The golden rule.** Per-case outcomes (exit, verdict, finding count) are
compared against the committed `scripts/malformed_golden.json`. A case that was
`INCOMPLETE` may not become `PASS` without the golden being updated in the same
PR — the update *is* the documented justification, visible in the diff. A
verdict change in either direction fails the gate until the golden moves, so a
parser hardening that turns a silent pass into an honest `INCOMPLETE` is a
deliberate, reviewable decision, and the reverse direction is impossible to
smuggle in.

`scripts/minimize_case.py` delta-debugs a violating case down to its smallest
reproducing bytes (`panic`, `hang`, or `wrong-exit` predicate) so the regression
fixture is small and the root cause is legible.

## Triage protocol for a gate violation

1. Reproduce: `python scripts/check_malformed.py` reports the case id, operator,
   expected, and actual.
2. Minimize: `python scripts/minimize_case.py --case <file> --predicate <class>`
   (add `--expected-exit` for `wrong-exit`).
3. Classify: panic / hang / allocation / wrong verdict / non-deterministic.
4. Fix the root cause in the owning module above — never a catch-all, never a
   suppression; the lints already forbid the cheap wrong fixes.
5. Commit the minimized bytes as `fixtures/phase10/regressions/<name>.bin` and
   assert the fixed behavior in `tests/phase10.rs` (a controlled exit-2 error or
   an `INCOMPLETE` with evidence, never a pass).
6. Update the golden with `--update-golden` in the same PR and explain the
   verdict change in the commit message.

## Property-based generators (`tests/property_parsing.rs`)

The malformed-input gate above replays a fixed corpus. The
`tests/property_parsing.rs` suite complements it with proptest generators
that build valid base artifacts and then apply bounded, structured
corruptions, so the space around each construct is explored by shrinking
rather than by enumeration:

- **ELF** — a minimal valid 64-bit little-endian header (ET_DYN x86-64) with
  mutations to `e_ident` class/data/version/OS-ABI, `e_type`, `e_machine`,
  entry/phoff/shoff offsets (including `u64::MAX`-scale values), section and
  segment counts/sizes, arbitrary byte XORs, truncation, and appended garbage.
  Fed through `analyze(.., InputFormat::RawElf, ..)`.
- **tar** — checksum-correct member headers with mutated size fields (octal
  and base-256, including overflowing values), broken `ustar` magic, broken
  or recomputed checksums, mutated typeflags, duplicate member records,
  truncation, and trailing-byte corruption. Fed through
  `archive::extract(.., InputFormat::Tar, ..)`.
- **zip** — local-file-header and central-directory records with corrupted
  EOCD disk numbers, entry counts, central size/offset (including the zip64
  `0xFFFF`/`0xFFFFFFFF` sentinels), corrupted signatures, corrupted size
  fields, truncated EOCD, and trailing garbage. Fed through
  `archive::extract(.., InputFormat::Zip, ..)`.
- **gzip / zstd** — genuinely valid streams produced at test time (flate2 and
  ruzstd encoders; no new dependency) with corrupted magic, header bytes,
  payload bytes, CRC/ISIZE trailers, truncation, trailing garbage, and
  concatenated members/frames. Fed through `archive::extract`.
- **polyglots / nested containers** — magic-prefixed random bytes, tar
  archives with ELF-shaped garbage members, valid ELF inside tar/zip,
  `ustar` planted at offset 257, repeated `PK\x03\x04` headers, and
  tar-then-zip concatenation. Routed through `input::classify` and then
  `analyze`, mirroring the CLI's dispatch.

Every case must yield an `Ok` result or a controlled `Err` (exit code 2); a
panic anywhere fails the test. Invariants additionally asserted: regular
archive members are never absolute or `..`-escaped, member counts and total
payload bytes stay within `MAX_ARCHIVE_ENTRIES` / `MAX_ARCHIVE_ENTRY_BYTES` /
`MAX_ARCHIVE_TOTAL_BYTES`, successful ELF analyses report exactly one object
whose size equals the input size, and `.eh_frame` ranges from well-formed
frames are recovered in order, bounded, and capped by `MAX_FUNCTIONS`.

**Determinism and replay.** Every property in the file runs under a fixed
`ProptestConfig` (`RngSeed::Fixed(0xAB16_A7E2_0261_2056)`) with file-based
failure persistence disabled and no environment-variable override, so each
run explores the identical case sequence; a failure reproduces exactly by
rerunning the test binary. Inputs are capped at 4 KiB (1 KiB for
ELF/gzip/zstd; tar and zip need more because a minimal tar already carries
512-byte header blocks plus two 512-byte end-of-archive blocks; payloads are
capped at 48 bytes and members at three). There is no verdict oracle here:
`analyze` does not expose the verdict mapping, so the properties assert
structural outcomes, not PASS/FAIL. Verdict consistency remains the job of
the CLI-level gate (`scripts/check_malformed.py`) and the golden file.

**Out of scope.** These tests are not a coverage claim and not a substitute
for the nightly coverage-guided libFuzzer campaigns
(`.github/workflows/nightly.yml`, job `fuzz`; see
`docs/phase-10/fuzz-log.md`). Shrinking is effective but finite; "no failure
found" means only what these generators sample. Nothing here weakens or
replaces the malformed-input gate, the golden file, or the triage protocol
above.

## Coverage-guided libFuzzer campaigns (`fuzz/`)

The workstream B infrastructure now exists. The `fuzz` job in
`.github/workflows/nightly.yml` runs five libFuzzer targets (`elf_parse`,
`analyze_classified`, `archive_extract`, `ehframe_fde`, `package_meta`) over
the public API in the `fuzz/` crate, nightly and on demand, 120 s per target
with `-max_len=4096`. On failure the job uploads crash artifacts
(`fuzz-crash-artifacts`) and the existing `report` job (`needs: [verify,
fuzz]`) opens or updates the single `nightly-regression` issue; there is no
separate issue mechanism. The targets hunt panics, timeouts, and OOM only.
They do **not** check verdict correctness: PASS/FAIL/INCOMPLETE consistency
remains the job of the malformed-input gate, the golden file, and the
property tests above. A libFuzzer campaign that finds nothing proves nothing
about verdicts, and a clean run is not evidence of safety; see
`docs/phase-10/fuzz-log.md` for the running campaign log and its honesty
statement. Campaign artifacts and triage follow the same minimize-and-fix
protocol as the gate above.

## Current status

The seeded default corpus (seed 20261205, 256 cases) runs green: no panics, no
hangs, no signal exits, no verdict inconsistencies, every exit code inside
{0, 1, 2}. Outcome mix at the time of writing: 136 strict `INCOMPLETE`, 80
controlled exit-2 errors, 33 `FAIL`, 7 `PASS`. The gate is wired into
`python scripts/check.py`; the coverage-guided libFuzzer campaigns (workstream
B) now run in the nightly `fuzz` job described above. They hunt panics,
timeouts, and OOM only — not verdict correctness, which stays with this gate
and the property tests.

The seed set is the set of git-tracked files under `fixtures/` (`git ls-files`),
not a filesystem walk: developer-only build byproducts (`__pycache__`, the
pure-Rust zstd packer's `target/` tree) exist on a working machine and not on a
fresh clone, and a walk-based seed set shifts every case id between hosts.