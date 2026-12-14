#!/usr/bin/env python3
"""Refresh the committed symbol-inventory snapshots from pinned upstream releases.

This script is the documented provenance path for ``data/targets/sources/*.json``.
It downloads each pinned release tarball, verifies its recorded SHA-256, extracts
the x86_64 symbol inventories, and writes deterministic snapshots. It is never
run by ``scripts/check.py``: the reproducibility gate only regenerates
``dataset.json`` from the committed snapshots, so the normal gate stays offline
and host-independent. Run it only when a snapshot is deliberately refreshed,
then commit the snapshot together with the dataset it produces.

Usage:
    python data/targets/fetch_sources.py [--cache DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCES = ROOT / "sources"

GLIBC_BASE = "https://ftp.gnu.org/gnu/libc"
GLIBC_RELEASES = {
    "2.26": "e54e0a934cd2bc94429be79da5e9385898d2306b9eaf3c92d5a77af96190f6bd",
    "2.28": "b1900051afad76f7a4f73e71413df4826dce085ef8ddb785a945b66d7d513082",
    "2.31": "9246fe44f68feeec8c666bb87973d590ce0137cca145df014c72ec95be9ffd17",
    "2.34": "44d26a1fe20b8853a48f470ead01e4279e869ac149b195dda4e44a195d981ab2",
    "2.35": "5123732f6b67ccd319305efd399971d58592122bcc2a6518a1bd2510dd0cf52e",
    "2.36": "1c959fea240906226062cb4b1e7ebce71a9f0e3c0836c09e7e3423d434fcfe75",
    "2.39": "f77bd47cf8170c57365ae7bf86696c118adb3b120d3259c64c502d3dc1e2d926",
}

GLIBC_LIBRARIES = {
    "libc.so.6": "libc",
    "libm.so.6": "libm",
    "libpthread.so.0": "libpthread",
    "libdl.so.2": "libdl",
    "librt.so.1": "librt",
}

GCC_BASE = "https://ftp.gnu.org/gnu/gcc/gcc-13.2.0"
GCC_RELEASE = "gcc-13.2.0"
GCC_SHA256 = "e275e76442a6067341a27f04c5c6b83d8613144004c0413528863dc6b5c743da"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, destination: Path, expected: str) -> None:
    if destination.exists():
        actual = sha256(destination)
        if actual == expected:
            print(f"cached  {destination.name} {actual}")
            return
        destination.unlink()
    print(f"fetch   {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "abigate-source-fetch"})
    with urllib.request.urlopen(request, timeout=180) as response:
        data = response.read()
    destination.write_bytes(data)
    actual = sha256(destination)
    if actual != expected:
        destination.unlink()
        raise SystemExit(f"sha256 mismatch for {url}: expected {expected}, got {actual}")
    print(f"verified {destination.name} {actual}")


def abilist_member(tarball: tarfile.TarFile, release: str, library: str) -> str | None:
    prefix = f"glibc-{release}/sysdeps/unix/sysv/linux/x86_64/64/"
    candidate = f"{prefix}{library}.abilist"
    return candidate if candidate in tarball.getnames() else None


def glibc_snapshot(release: str, url: str, digest: str, tarball_path: Path) -> dict:
    libraries = {}
    with tarfile.open(tarball_path, "r:xz") as tarball:
        for soname, library in GLIBC_LIBRARIES.items():
            member = abilist_member(tarball, release, library)
            if member is None:
                print(f"note    glibc {release} has no {library}.abilist for x86_64/64")
                continue
            handle = tarball.extractfile(member)
            if handle is None:
                raise SystemExit(f"cannot read {member}")
            symbols = set()
            for line in handle.read().decode("utf-8").splitlines():
                fields = line.split()
                if len(fields) < 2:
                    continue
                version, symbol = fields[0], fields[1]
                symbols.add(f"{symbol}@{version}")
            libraries[soname] = {
                "namespace": "GLIBC",
                "symbols": sorted(symbols),
            }
    return {
        "id": f"glibc-{release}",
        "source_url": url,
        "tarball_sha256": digest,
        "method": "glibc x86_64 .abilist union (sysdeps/unix/sysv/linux/x86_64/64)",
        "libraries": libraries,
    }


def write_snapshot(snapshot: dict) -> Path:
    SOURCES.mkdir(parents=True, exist_ok=True)
    path = SOURCES / f"{snapshot['id']}.json"
    payload = json.dumps(snapshot, indent=2, sort_keys=True) + "\n"
    path.write_bytes(payload.encode("utf-8"))
    count = sum(len(library["symbols"]) for library in snapshot["libraries"].values())
    print(
        f"wrote   {path.relative_to(ROOT.parents[1])} "
        f"({len(snapshot['libraries'])} libraries, {count} symbols)"
    )
    return path


def libgcc_snapshot(tarball_path: Path) -> dict:
    symbols = set()
    with tarfile.open(tarball_path, "r:xz") as tarball:
        for member in (
            "libgcc/libgcc-std.ver.in",
            "libgcc/config/libgcc-glibc.ver",
        ):
            handle = tarball.extractfile(f"{GCC_RELEASE}/{member}")
            if handle is None:
                raise SystemExit(f"cannot read {member}")
            node = None
            for raw in handle.read().decode("utf-8").splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                if line.endswith("{"):
                    node = line[:-1].strip()
                    continue
                if line == "}":
                    node = None
                    continue
                if node and node.startswith("GCC_") and line.startswith("_Unwind"):
                    symbols.add(f"{line}@{node}")
    return {
        "id": "libgcc-gcc-13",
        "source_url": f"{GCC_BASE}/{GCC_RELEASE}.tar.xz",
        "tarball_sha256": GCC_SHA256,
        "method": "libgcc version script _Unwind entries (libgcc/libgcc-std.ver.in)",
        "libraries": {
            "libgcc_s.so.1": {
                "namespace": "GCC",
                "symbols": sorted(symbols),
            }
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cache",
        type=Path,
        default=Path(tempfile.gettempdir()) / "abigate-target-sources",
        help="download cache directory (default: the system temporary directory)",
    )
    args = parser.parse_args()
    args.cache.mkdir(parents=True, exist_ok=True)
    releases = sorted(
        GLIBC_RELEASES.items(), key=lambda item: tuple(int(part) for part in item[0].split("."))
    )
    for release, digest in releases:
        url = f"{GLIBC_BASE}/glibc-{release}.tar.xz"
        tarball_path = args.cache / f"glibc-{release}.tar.xz"
        download(url, tarball_path, digest)
        write_snapshot(glibc_snapshot(release, url, digest, tarball_path))
    gcc_url = f"{GCC_BASE}/{GCC_RELEASE}.tar.xz"
    gcc_path = args.cache / f"{GCC_RELEASE}.tar.xz"
    download(gcc_url, gcc_path, GCC_SHA256)
    write_snapshot(libgcc_snapshot(gcc_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
