#!/usr/bin/env python3
"""Build per-platform abigate wheels from release binaries (stdlib only).

The release pipeline produces musl-static binaries; this script packages one
copy per architecture into two wheel files each — ``manylinux_2_17`` and
``musllinux_1_2`` tag families. The same musl-static binary is fully portable
across glibc and musl userlands, so both tags carry byte-identical payloads;
pip on Alpine refuses a manylinux tag, which is why both families are
published.

Usage:
    make_wheels.py --bin x86_64:path/to/abigate --out dist/

The wheel version is read from the package ``__init__`` and asserted to equal
the root ``Cargo.toml`` version: one release, one version string everywhere.
"""

import argparse
import base64
import hashlib
import io
import os
import re
import sys
import zipfile
from pathlib import Path

PKG = Path(__file__).resolve().parent / "abigate"
MANIFEST = Path(__file__).resolve().parents[1] / "Cargo.toml"
README = Path(__file__).resolve().parents[1] / "README.md"
TAG_FAMILIES = ("manylinux_2_17", "musllinux_1_2")


def pep440(version: str) -> str:
    """Normalize a semver prerelease to the PEP 440 spelling.

    Wheel filenames split on '-', so a raw ``0.1.0-alpha.2`` produces an
    invalid filename and PyPI rejects the upload with HTTP 400. PEP 440
    spells the same release ``0.1.0a2``.
    """
    match = re.match(r"^(\d+\.\d+\.\d+)-(alpha|beta|rc)\.(\d+)$", version)
    if not match:
        return version
    base, label, number = match.groups()
    prefix = {"alpha": "a", "beta": "b", "rc": "rc"}[label]
    return f"{base}{prefix}{number}"


def cargo_version() -> str:
    text = MANIFEST.read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit(f"no package version in {MANIFEST}")
    return match.group(1)


def package_version() -> str:
    text = (PKG / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit(f"no __version__ in {PKG / '__init__.py'}")
    return match.group(1)


def record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    return f"{name},sha256={digest.decode('ascii')},{len(data)}\n"


def build_wheel(raw_version: str, arch: str, tag: str, binary: Path, out_dir: Path) -> Path:
    version = pep440(raw_version)
    dist_tag = f"{tag}_{arch}"
    filename = f"abigate-{version}-py3-none-{dist_tag}.whl"
    wheel_path = out_dir / filename

    entries: list[tuple[str, bytes]] = []
    for source in sorted(PKG.rglob("*")):
        if source.is_dir():
            continue
        arcname = f"abigate/{source.relative_to(PKG).as_posix()}"
        entries.append((arcname, source.read_bytes()))
    binary_name = "abigate/_bin/abigate"
    entries = [e for e in entries if e[0] != binary_name]
    entries.append((binary_name, binary.read_bytes()))

    readme = README.read_text(encoding="utf-8")
    if not readme.strip():
        raise SystemExit(f"repository README is empty: {README} - PyPI would render a blank description")

    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: abigate\n"
        f"Version: {version}\n"
        "Summary: Static pre-release compatibility gate for Linux artifacts\n"
        "Requires-Python: >=3.8\n"
        "License: MIT OR Apache-2.0\n"
        "Description-Content-Type: text/markdown; charset=UTF-8\n"
        "\n"
        f"{readme}"
    )
    wheel_meta = (
        "Wheel-Version: 1.0\n"
        "Generator: make_wheels\n"
        "Root-Is-Purelib: false\n"
        f"Tag: {dist_tag}\n"
    )
    entry_points = "[console_scripts]\nabigate = abigate.cli:main\n"
    dist_info = f"abigate-{version}.dist-info"
    entries.append((f"{dist_info}/METADATA", metadata.encode("utf-8")))
    entries.append((f"{dist_info}/WHEEL", wheel_meta.encode("utf-8")))
    entries.append((f"{dist_info}/entry_points.txt", entry_points.encode("utf-8")))

    record = "".join(record_line(name, data) for name, data in entries)
    record += f"{dist_info}/RECORD,,\n"
    entries.append((f"{dist_info}/RECORD", record.encode("utf-8")))

    with zipfile.ZipFile(wheel_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            executable = name.endswith("/_bin/abigate")
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = (0o755 if executable else 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
    return wheel_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", action="append", required=True, metavar="ARCH:PATH")
    parser.add_argument("--out", default="dist")
    args = parser.parse_args()

    version = package_version()
    manifest_version = cargo_version()
    if version != manifest_version:
        raise SystemExit(
            f"version mismatch: python package {version} != Cargo.toml {manifest_version}"
        )

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    for spec in args.bin:
        arch, _, path = spec.partition(":")
        binary = Path(path)
        if not binary.is_file():
            raise SystemExit(f"missing binary for {arch}: {path}")
        for tag in TAG_FAMILIES:
            wheel = build_wheel(version, arch, tag, binary, out_dir)
            print(f"built {wheel.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())