#!/usr/bin/env python3
"""Seeded adversarial corpus generator for the malformed-input harness.

Workstream A of ``docs/phase-10/plan.md``. abigate never executes an artifact,
but every trust boundary consumes attacker-controlled bytes: ``input::classify``,
``elf::parse`` (via the ``object`` crate), the tar/gzip/zstd/zip readers in
``src/archive.rs``, the JSON readers in ``src/package.rs`` and ``src/image.rs``,
and the TOML subset in ``src/policy.rs``. This script builds a deterministic
corpus that stresses those readers without ever running the artifact: committed
fixture bytes plus synthesized minimal magic-header stubs, each with exactly one
mutation operator applied, so any verdict regression found by
``scripts/check_malformed.py`` is attributable to one (source, operator) pair.

Generation is pure byte math. One ``random.Random(seed)`` draws every operator
choice in a fixed order, so the same seed tree, seed value and count produce
byte-identical cases on any host. The seed tree itself is the set of
git-``ls-files``-tracked files under ``fixtures/``, and each seed's bytes are
its committed blob (``git cat-file blob``), not its working-tree bytes: a
filesystem walk would see developer-only build byproducts (``__pycache__``,
the pure-Rust zstd packer's ``target/`` tree) that do not exist on a fresh
clone, and ``core.autocrlf`` rewrites line endings on checkout, so a text
fixture would be CRLF on one machine and LF on another. Host codecs never
enter the output: the gzip and zstd wrappers are hand-built stored/raw frames
and CRC-32 comes from ``zlib``'s table rather than from a host compressor.

Only ``--out`` is written: ``<out>/cases/<case_id>.bin`` per case and
``<out>/manifest.json`` recording case id, source, operator, size and sha256.
Nothing inside the repository is touched, and every generated file name is
legal on both Windows and Linux.

Usage:

    python scripts/mutate_fixtures.py --seed 20261205 --count 256 --out /tmp/corpus
"""

import argparse
import hashlib
import json
import random
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
PHASES = (
    "phase2",
    "phase3",
    "phase4",
    "phase5",
    "phase6",
    "phase7",
    "phase8",
    "phase9",
    "phase10",
    "phase12",
)
# Untracked build byproducts that a filesystem walk would otherwise see: the
# Python generators leave __pycache__, and the pure-Rust zstd packer leaves a
# whole target/ tree with .rlib artifacts. They exist on a developer machine
# and not on a fresh clone, so they must never reach the seed set.
EXCLUDED_PARTS = frozenset({"__pycache__", "target", ".git"})
DEFAULT_SEED = 20261205
DEFAULT_COUNT = 256
DEFAULT_MAX_BYTES = 4 * 1024 * 1024
OPERATORS = (
    "truncate",
    "bitflip",
    "magic",
    "inflate",
    "path",
    "gzipwrap",
    "zstdwrap",
    "polyglot",
    "duplicate",
)
HEADER_WINDOW = 1024
TRUNCATION_OFFSETS = (0, 1, 4, 16, 64, 512)
TAR_BLOCK = 512
TAR_MAGIC_SPAN = (257, 262)
TAR_NAME_SPAN = (0, 100)
TAR_PREFIX_SPAN = (345, 500)
TAR_SIZE_SPAN = (124, 136)
TAR_CHECKSUM_SPAN = (148, 156)
ELF_MAGIC = b"\x7fELF"
GZIP_MAGIC = b"\x1f\x8b"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
USTAR_MAGIC = b"ustar"
KNOWN_MAGICS = (
    ZSTD_MAGIC,
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x01\x02",
    ELF_MAGIC,
    GZIP_MAGIC,
    b"ustar\x0000",
    USTAR_MAGIC,
)
POLYGLOT_MAGICS = (
    ZSTD_MAGIC,
    b"PK\x03\x04",
    b"PK\x05\x06",
    ELF_MAGIC,
    GZIP_MAGIC,
    b"ustar\x0000",
)
ELF_HEADER_FIELDS = (
    (24, 8, "elf-entry"),
    (32, 8, "elf-phoff"),
    (40, 8, "elf-shoff"),
    (54, 2, "elf-phentsize"),
    (56, 2, "elf-phnum"),
    (58, 2, "elf-shentsize"),
    (60, 2, "elf-shnum"),
    (62, 2, "elf-shstrndx"),
)
ZIP_EOCD_FIELDS = (
    (8, 2, "zip-disk-entries"),
    (10, 2, "zip-entries"),
    (12, 4, "zip-central-size"),
    (16, 4, "zip-central-offset"),
    (20, 2, "zip-comment-length"),
)
ZSTD_HOSTILE_DESCRIPTOR = 0xE7
SATURATING_VALUES = {2: 0xFFFF, 4: 0xFFFFFFFF, 8: 0xFFFFFFFFFFFFFFFF}
HOSTILE_NAMES = ("odd & 'name' #1 %.so", "../escape.so", "a/b/../c.so")
ZSTD_BLOCK_BYTES = 1 << 17
DEFLATE_STORED_CHUNK = 0xFFFF


def elf64_stub() -> bytes:
    """A 64-byte ELF64 header with empty program and section tables."""
    ident = ELF_MAGIC + bytes([2, 1, 1, 0]) + bytes(8)
    return struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,
        62,
        1,
        0x400000,
        0,
        0,
        0,
        64,
        0,
        0,
        0,
        0,
        0,
    )


def tar_checksum_value(block: bytearray) -> bytes:
    block[TAR_CHECKSUM_SPAN[0] : TAR_CHECKSUM_SPAN[1]] = b" " * 8
    return b"%06o\x00 " % sum(block[:TAR_BLOCK])


def ustar_stub() -> bytes:
    """A single 512-byte ustar header block with a consistent checksum."""
    block = bytearray(TAR_BLOCK)
    block[TAR_NAME_SPAN[0] : TAR_NAME_SPAN[1]] = b"app/bin/app.elf".ljust(100, b"\x00")
    block[TAR_SIZE_SPAN[0] : TAR_SIZE_SPAN[1]] = b"00000000000\x00"
    block[100:108] = b"0000644\x00"
    block[108:116] = b"0000000\x00"
    block[116:124] = b"0000000\x00"
    block[136:148] = b"00000000000\x00"
    block[148:156] = b" " * 8
    block[156] = 0x30
    block[TAR_MAGIC_SPAN[0] : TAR_MAGIC_SPAN[1]] = USTAR_MAGIC
    block[TAR_MAGIC_SPAN[1] : 263] = b"\x00"
    block[263:265] = b"00"
    block[148:156] = tar_checksum_value(block)
    return bytes(block)


def deflate_stored(payload: bytes) -> bytes:
    if not payload:
        return b"\x03\x00"
    out = bytearray()
    offset = 0
    while offset < len(payload):
        chunk = payload[offset : offset + DEFLATE_STORED_CHUNK]
        offset += len(chunk)
        final = 1 if offset >= len(payload) else 0
        nlen = (~len(chunk)) & 0xFFFF
        out.append(final)
        out += struct.pack("<HH", len(chunk), nlen)
        out += chunk
    return bytes(out)


def gzip_container(payload: bytes) -> bytes:
    header = GZIP_MAGIC + b"\x08\x00" + bytes(4) + b"\x00\xff"
    trailer = struct.pack(
        "<II",
        zlib.crc32(payload) & 0xFFFFFFFF,
        len(payload) & 0xFFFFFFFF,
    )
    return header + deflate_stored(payload) + trailer


def zstd_raw_blocks(payload: bytes) -> bytes:
    if not payload:
        return (1).to_bytes(3, "little")
    out = bytearray()
    offset = 0
    while offset < len(payload):
        chunk = payload[offset : offset + ZSTD_BLOCK_BYTES]
        offset += len(chunk)
        final = 1 if offset >= len(payload) else 0
        out += (final | (len(chunk) << 3)).to_bytes(3, "little")
        out += chunk
    return bytes(out)


def zstd_container(payload: bytes) -> bytes:
    frame = bytearray(ZSTD_MAGIC)
    frame.append(0xA0)
    frame += struct.pack("<I", len(payload))
    frame += zstd_raw_blocks(payload)
    return bytes(frame)


def synthetic_seeds() -> list[tuple[str, bytes]]:
    seeds = [
        ("elf64-header", elf64_stub()),
        ("ustar-header", ustar_stub()),
        ("zip-eocd", b"PK\x05\x06" + bytes(18)),
        ("gzip-header", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"),
        ("zstd-frame-header", zstd_container(b"")),
        (
            "docker-manifest.json",
            b'[{"Config":"config.json","RepoTags":["app:latest"],'
            b'"Layers":["l1/layer.tar"]}]\n',
        ),
        (
            "oci-index.json",
            b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",'
            b'"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json",'
            b'"digest":"sha256:' + b"0" * 64 + b'","platform":'
            b'{"architecture":"amd64","os":"linux"}}]}\n',
        ),
        (
            "node-package.json",
            b'{"name":"pkg","version":"1.0.0","cpu":["x64"],"os":["linux"],'
            b'"libc":["glibc"]}\n',
        ),
        (
            "wheel-WHEEL",
            b"Wheel-Version: 1.0\nGenerator: abigate\nRoot-Is-Purelib: false\n"
            b"Tag: cp311-cp311-linux_x86_64\n",
        ),
        (
            "variant.json",
            b'{"schemaVersion":0,"variant":"x86_64_v3"}\n',
        ),
    ]
    return seeds


def is_ustar(data: bytes) -> bool:
    start, end = TAR_MAGIC_SPAN
    return len(data) >= 262 and data[start:end] == USTAR_MAGIC


def fix_tar_checksum(block: bytearray) -> None:
    block[TAR_CHECKSUM_SPAN[0] : TAR_CHECKSUM_SPAN[1]] = tar_checksum_value(block)


def write_field(buffer: bytearray, start: int, length: int, value: bytes) -> None:
    buffer[start : start + length] = value[:length].ljust(length, b"\x00")


def find_eocd(data: bytes) -> int | None:
    signature = b"PK\x05\x06"
    window = 22 + 0xFFFF
    start = max(0, len(data) - window)
    found = data.rfind(signature, start)
    if found < 0 or found + 22 > len(data):
        return None
    return found


def leading_magic(data: bytes) -> bytes | None:
    for magic in sorted(KNOWN_MAGICS, key=len, reverse=True):
        if data[: len(magic)] == magic:
            return magic
    return None


def earliest_magic(data: bytes) -> tuple[int, bytes] | None:
    best: tuple[int, bytes] | None = None
    for magic in KNOWN_MAGICS:
        offset = data.find(magic)
        if offset >= 0 and (best is None or offset < best[0]):
            best = (offset, magic)
    return best


def longest_printable_run(data: bytes) -> tuple[int, int] | None:
    best: tuple[int, int] | None = None
    start = 0
    while start < len(data):
        if 0x20 <= data[start] <= 0x7E:
            end = start
            while end < len(data) and 0x20 <= data[end] <= 0x7E:
                end += 1
            length = end - start
            if length >= 4 and (best is None or length > best[1]):
                best = (start, length)
            start = end
        else:
            start += 1
    return best


def generic_field_targets(data: bytes) -> list[tuple[int, int, str]]:
    """Aligned little-endian header fields that look like a size or a count.

    Only used for inputs without a recognized container header, so the
    structured ELF/tar/zip/zstd fields always win when they exist.
    """
    found: list[tuple[int, int, str]] = []
    limit = min(len(data), HEADER_WINDOW)
    for width in (4, 8, 2):
        for offset in range(0, limit - width + 1, width):
            value = int.from_bytes(data[offset : offset + width], "little")
            if 1 <= value <= (1 << 26) and (value % 512 == 0 or value % 8 == 0):
                found.append((offset, width, "le-%d" % (width * 8)))
    return found


def field_targets(data: bytes) -> list[tuple[int, int, str]]:
    targets: list[tuple[int, int, str]] = []
    if data[:4] == ELF_MAGIC and len(data) >= 64:
        targets.extend(ELF_HEADER_FIELDS)
    if is_ustar(data):
        targets.append(
            (
                TAR_SIZE_SPAN[0],
                TAR_SIZE_SPAN[1] - TAR_SIZE_SPAN[0],
                "tar-size",
            )
        )
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x01\x02"):
        eocd = find_eocd(data)
        if eocd is not None:
            targets.extend(
                (eocd + offset, width, label) for offset, width, label in ZIP_EOCD_FIELDS
            )
    if data[:4] == ZSTD_MAGIC and len(data) >= 5:
        targets.append((4, 1, "zstd-frame-header"))
    if targets:
        return targets
    return generic_field_targets(data)


def write_inflated_field(buffer: bytearray, offset: int, width: int, label: str) -> None:
    if label == "tar-size":
        write_field(buffer, offset, width, b"77777777777\x00")
        fix_tar_checksum(buffer)
        return
    if label == "zstd-frame-header":
        buffer[offset] = ZSTD_HOSTILE_DESCRIPTOR
        return
    saturated = SATURATING_VALUES.get(width)
    if saturated is None:
        return
    buffer[offset : offset + width] = saturated.to_bytes(width, "little")


def op_truncate(data: bytes, rng: random.Random) -> bytes:
    length = len(data)
    if length == 0:
        return b""
    offsets = {offset for offset in TRUNCATION_OFFSETS if offset < length}
    offsets.add(length - 1)
    return data[: rng.choice(sorted(offsets))]


def op_bitflip(data: bytes, rng: random.Random) -> bytes:
    out = bytearray(data)
    if not out:
        return bytes(out)
    flips = rng.choice((1, 1, 1, 2, 3, 4, 8))
    header = min(HEADER_WINDOW, len(out))
    for _ in range(flips):
        if header > 0 and rng.random() < 0.75:
            position = rng.randrange(header)
        else:
            position = rng.randrange(len(out))
        out[position] ^= 1 << rng.randrange(8)
    return bytes(out)


def op_magic(data: bytes, rng: random.Random) -> bytes:
    out = bytearray(data)
    if not out:
        return bytes(out)
    found = earliest_magic(data)
    if found is None:
        out[0] ^= 1 << rng.randrange(8)
        return bytes(out)
    offset, magic = found
    position = rng.randrange(len(magic))
    out[offset + position] ^= 1 << rng.randrange(8)
    return bytes(out)


def op_inflate(data: bytes, rng: random.Random) -> bytes:
    out = bytearray(data)
    targets = field_targets(data)
    if not targets:
        return op_bitflip(data, rng)
    offset, width, label = targets[rng.randrange(len(targets))]
    write_inflated_field(out, offset, width, label)
    return bytes(out)


def op_path(data: bytes, rng: random.Random) -> bytes:
    out = bytearray(data)
    if not out:
        return bytes(out)
    name = rng.choice(HOSTILE_NAMES).encode("utf-8")
    if is_ustar(out) and len(out) >= TAR_BLOCK:
        if rng.random() < 0.4:
            write_field(out, TAR_PREFIX_SPAN[0], TAR_PREFIX_SPAN[1], name)
        else:
            write_field(out, TAR_NAME_SPAN[0], TAR_NAME_SPAN[1], name)
        fix_tar_checksum(out)
        return bytes(out)
    run = longest_printable_run(bytes(out[:HEADER_WINDOW]))
    if run is None:
        out[0] ^= 1 << rng.randrange(8)
        return bytes(out)
    start, length = run
    write_field(out, start, length, name)
    return bytes(out)


def op_gzipwrap(data: bytes, rng: random.Random) -> bytes:
    return gzip_container(data)


def op_zstdwrap(data: bytes, rng: random.Random) -> bytes:
    return zstd_container(data)


def op_polyglot(data: bytes, rng: random.Random) -> bytes:
    leading = leading_magic(data)
    candidates = [magic for magic in POLYGLOT_MAGICS if magic != leading]
    if not candidates:
        return bytes(data)
    return rng.choice(candidates) + data


def op_duplicate(data: bytes, rng: random.Random) -> bytes:
    return data + data


OPERATOR_TABLE = {
    "truncate": op_truncate,
    "bitflip": op_bitflip,
    "magic": op_magic,
    "inflate": op_inflate,
    "path": op_path,
    "gzipwrap": op_gzipwrap,
    "zstdwrap": op_zstdwrap,
    "polyglot": op_polyglot,
    "duplicate": op_duplicate,
}


def tracked_fixture_files() -> list[Path] | None:
    """Repository-tracked files under ``fixtures/``, or None without git.

    A filesystem walk sees a different seed set on a developer machine (with
    ``__pycache__`` and ``fixtures/phase6/zstdpack/target/`` build artifacts)
    than on a fresh clone, which shifts every case id and invalidates the
    committed golden file. The tracked-file view is identical everywhere, so
    the corpus stays host-independent. Git is always available where the gate
    runs; the walk is a best-effort fallback with the build byproducts
    excluded.
    """
    try:
        completed = subprocess.run(
            ["git", "ls-files", "-z", "--", "fixtures/"],
            cwd=ROOT,
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    files = []
    for raw in completed.stdout.split(b"\0"):
        if not raw:
            continue
        path = ROOT / raw.decode("utf-8", "surrogateescape")
        parts = path.relative_to(ROOT).parts
        if len(parts) < 2 or parts[0] != "fixtures" or parts[1] not in PHASES:
            continue
        files.append(path)
    return files


def blob_bytes(path: Path) -> bytes | None:
    """The committed blob for a tracked file, or None when git cannot serve it.

    Seed bytes must be the *committed* bytes, not the working-tree bytes:
    ``core.autocrlf`` and editor settings rewrite line endings on checkout, so
    a text fixture is CRLF on one machine and LF on another. Reading the blob
    makes every case byte-identical on every host, which the golden verdict
    file depends on. Without git (or for a path git does not track) the
    working-tree bytes are the best available answer.
    """
    relative = path.relative_to(ROOT).as_posix()
    try:
        completed = subprocess.run(
            ["git", "cat-file", "blob", f"HEAD:{relative}"],
            cwd=ROOT,
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return completed.stdout


def seed_paths() -> list[Path]:
    tracked = tracked_fixture_files()
    if tracked is not None:
        return sorted(tracked, key=lambda path: path.relative_to(ROOT).as_posix())
    paths = []
    for phase in PHASES:
        directory = FIXTURES / phase
        if not directory.is_dir():
            continue
        for path in directory.rglob("*"):
            if EXCLUDED_PARTS.intersection(path.parts):
                continue
            paths.append(path)
    return sorted(paths, key=lambda path: path.relative_to(ROOT).as_posix())


def seed_corpus(max_bytes: int) -> tuple[list[tuple[str, bytes]], int]:
    seeds: list[tuple[str, bytes]] = []
    skipped = 0
    for path in seed_paths():
        if not path.is_file():
            continue
        source = path.relative_to(ROOT).as_posix()
        try:
            data = blob_bytes(path)
            if data is None:
                data = path.read_bytes()
            if len(data) > max_bytes:
                skipped += 1
                continue
        except OSError as error:
            print(f"mutate: unreadable seed {source}: {error}", file=sys.stderr)
            skipped += 1
            continue
        seeds.append((source, data))
    for name, data in synthetic_seeds():
        if len(data) <= max_bytes:
            seeds.append((f"synthetic:{name}", data))
        else:
            skipped += 1
    return seeds, skipped


def plan_pairs(seed_count: int, count: int, rng: random.Random) -> list[tuple[int, str]]:
    pairs = [(index, op) for index in range(seed_count) for op in OPERATORS]
    rng.shuffle(pairs)
    if count <= len(pairs):
        return pairs[:count]
    return [pairs[index % len(pairs)] for index in range(count)]


def cap_bytes(data: bytes, max_bytes: int) -> bytes:
    if len(data) > max_bytes:
        return data[:max_bytes]
    return data


def generate(seed: int, count: int, out: Path, max_bytes: int) -> int:
    seeds, skipped = seed_corpus(max_bytes)
    if not seeds:
        print("mutate: no seed corpus found under fixtures/", file=sys.stderr)
        return 2
    rng = random.Random(seed)
    plan = plan_pairs(len(seeds), count, rng)
    cases_dir = out / "cases"
    try:
        cases_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        print(f"mutate: cannot create {cases_dir}: {error}", file=sys.stderr)
        return 2
    entries = []
    for index, (source_index, op) in enumerate(plan):
        source, data = seeds[source_index]
        mutated = cap_bytes(OPERATOR_TABLE[op](data, rng), max_bytes)
        case_id = f"{seed}-{index}-{op}"
        case_path = cases_dir / f"{case_id}.bin"
        try:
            case_path.write_bytes(mutated)
        except OSError as error:
            print(f"mutate: cannot write {case_path}: {error}", file=sys.stderr)
            return 2
        entries.append(
            {
                "case_id": case_id,
                "source": source,
                "op": op,
                "size": len(mutated),
                "sha256": hashlib.sha256(mutated).hexdigest(),
            }
        )
    manifest = {
        "seed": seed,
        "count": len(entries),
        "max_bytes": max_bytes,
        "cases": entries,
    }
    manifest_path = out / "manifest.json"
    try:
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )
    except OSError as error:
        print(f"mutate: cannot write {manifest_path}: {error}", file=sys.stderr)
        return 2
    print(
        f"mutate: seeded from {len(seeds)} input(s) "
        f"({skipped} skipped above the {max_bytes}-byte cap)"
    )
    print(f"mutate: wrote {len(entries)} cases to {out} (seed={seed})")
    return 0


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"not an integer: {value}") from error
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def case_count(value: str) -> int:
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"not an integer: {value}") from error
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mutate_fixtures.py",
        description="Generate a seeded adversarial corpus for the malformed-input gate.",
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--count", type=case_count, default=DEFAULT_COUNT)
    parser.add_argument(
        "--max-bytes", type=positive_int, default=DEFAULT_MAX_BYTES
    )
    parser.add_argument(
        "--out",
        required=True,
        help="output directory; the corpus is written here and never into the repository",
    )
    args = parser.parse_args(argv)
    return generate(args.seed, args.count, Path(args.out), args.max_bytes)


if __name__ == "__main__":
    sys.exit(main())