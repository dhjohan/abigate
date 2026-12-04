#!/usr/bin/env python3
"""Generate deterministic Phase 7 package fixtures: wheels and Node packages.

Synthetic, never executed. ELF members reuse the Phase 6 builder so dynamic
linkage, versioned imports, and CPU-visible code match the Phase 6 fixtures.
Wheels are zip archives carrying a dist-info layout; Node packages are
compressed tarballs with a root package.json.

Regeneration is host-independent: zip members pin ``create_system = 0`` and a
1980 timestamp, tar members pin mtime 0 with zero ids and empty owner names,
and gzip members use ``mtime = 0``. The deflate payload comes from the host
zlib and is stable for a given zlib build; a zlib upgrade that changes
compressed bytes must be committed together with the regenerated fixtures.

Regenerate with:

    python fixtures/phase7/make_package_fixtures.py

The committed .whl and .tar.gz files are what the integration tests consume.
"""

import json
import struct
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parent
sys.path.insert(0, str(FIXTURES))
sys.path.insert(0, str(FIXTURES / "phase6"))

from make_archive_fixtures import (  # noqa: E402
    GLIBC_LOADER,
    build_elf,
)

AVX2 = bytes([0xC4, 0xE2, 0x7D, 0x58, 0xC0]) + b"\xC3"
BASELINE = bytes([0x55, 0x48, 0x89, 0xE5, 0xC3])


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print(path.relative_to(HERE), len(data))

DIST = "wheelpkg-1.2.3.dist-info"


def wheel_member(name: str, data: bytes) -> tuple[str, bytes]:
    return (name, data)


def build_wheel(
    path: Path,
    members: list[tuple[str, bytes]],
    *,
    variant_label: str | None = None,
    include_variant_json: bool = False,
    variant_schema: str | None = "https://variants-schema.wheelnext.dev/peps/825/v0.1.1.json",
    variant_levels: list[str] | None = None,
    variant_key: str | None = None,
    extra_variant_labels: list[str] | None = None,
    extra_properties: dict[str, dict[str, list[str]]] | None = None,
    platform_tag: str = "manylinux_2_17_x86_64",
    dist_info: str = DIST,
) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 0
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
        metadata = (
            "Metadata-Version: 2.1\nName: wheelpkg\nVersion: 1.2.3\n"
        ).encode()
        wheel_file = (
            "Wheel-Version: 1.0\nGenerator: abigate-fixtures\nRoot-Is-Purelib: false\n"
            f"Tag: cp311-cp311-{platform_tag}\n"
        ).encode()
        info = zipfile.ZipInfo(f"{dist_info}/METADATA", date_time=(1980, 1, 1, 0, 0, 0))
        info.create_system = 0
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        archive.writestr(info, metadata)
        info = zipfile.ZipInfo(f"{dist_info}/WHEEL", date_time=(1980, 1, 1, 0, 0, 0))
        info.create_system = 0
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        archive.writestr(info, wheel_file)
        if include_variant_json:
            selected_label = variant_key or variant_label or "x86_64_v3"
            variants = {
                selected_label: {"x86_64": {"level": variant_levels or ["v3"]}}
            }
            for label in extra_variant_labels or []:
                variants[label] = {"x86_64": {"level": ["v2"]}}
            if extra_properties:
                variants[selected_label].update(extra_properties)
            variant = {
                "default-priorities": {"namespace": ["x86_64"]},
                "variants": variants,
            }
            if variant_schema is not None:
                variant = {"$schema": variant_schema, **variant}
            info = zipfile.ZipInfo(f"{dist_info}/variant.json", date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 0
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, json.dumps(variant, indent=2).encode())


def write_tar_gz(path: Path, members: dict[str, bytes]) -> None:
    inner = path.with_suffix("")
    with tarfile.open(inner, "w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            import io

            tar.addfile(info, io.BytesIO(data))
    import gzip

    write(path, gzip.compress(inner.read_bytes(), compresslevel=9, mtime=0))
    inner.unlink()


def retarget_machine(elf: bytes, machine: int) -> bytes:
    return elf[:18] + struct.pack("<H", machine) + elf[20:]


AARCH64_MACHINE = 183


def main() -> None:
    out = HERE

    app_baseline = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        runpath="$ORIGIN/../wheelpkg.libs",
        imports=[("memcpy", "GLIBC_2.14", "libc.so.6")],
    )
    app_glibc_2_38 = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        runpath="$ORIGIN/../wheelpkg.libs",
        imports=[("__isoc23_strtol", "GLIBC_2.38", "libc.so.6")],
    )
    app_avx2 = build_elf(
        text=AVX2,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        runpath="$ORIGIN/../wheelpkg.libs",
        imports=[("memcpy", "GLIBC_2.14", "libc.so.6")],
    )
    app_static = build_elf(text=BASELINE, etype=2)
    helper_baseline = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libc.so.6"],
        imports=[("memcpy", "GLIBC_2.14", "libc.so.6")],
    )
    helper_glibc_2_38 = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libc.so.6"],
        imports=[("__isoc23_strtol", "GLIBC_2.38", "libc.so.6")],
    )
    musl_app = build_elf(
        text=BASELINE,
        interp="/lib/ld-musl-x86_64.so.1",
        needed=[],
        imports=[],
    )

    write(out / "elf" / "app_baseline.elf", app_baseline)
    write(out / "elf" / "app_glibc_2_38.elf", app_glibc_2_38)
    write(out / "elf" / "app_avx2.elf", app_avx2)
    write(out / "elf" / "app_static.elf", app_static)
    write(out / "elf" / "helper_baseline.elf", helper_baseline)
    write(out / "elf" / "helper_glibc_2_38.elf", helper_glibc_2_38)
    write(out / "elf" / "musl_app.elf", musl_app)

    build_wheel(
        out / "wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_baseline),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
    )

    build_wheel(
        out / "wheelpkg_lie-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_glibc_2_38),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_glibc_2_38),
        ],
    )

    build_wheel(
        out / "wheelpkg-1.2.3-cp311-cp311-manylinux_2_28_x86_64.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_baseline),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
    )

    build_wheel(
        out / "wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_avx2),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
        variant_label="x86_64_v3",
        include_variant_json=True,
    )

    build_wheel(
        out / "wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v2.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_avx2),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
        variant_label="x86_64_v2",
        variant_levels=["v2"],
        include_variant_json=True,
    )

    build_wheel(
        out / "wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v4.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_baseline),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
        include_variant_json=False,
    )

    build_wheel(
        out / "wheelpkg-1.2.3-1-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_baseline),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
        variant_label="x86_64_v3",
        variant_schema="https://variants-schema.wheelnext.dev/peps/825/v1.0.0.json",
        include_variant_json=True,
    )

    build_wheel(
        out / "wheelpkg_labelmismatch-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_baseline),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
        variant_label="x86_64_v3",
        variant_key="x86_64_v2",
        variant_levels=["v2"],
        include_variant_json=True,
    )

    build_wheel(
        out / "wheelpkg_noschema-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_baseline),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
        variant_label="x86_64_v3",
        variant_schema=None,
        include_variant_json=True,
    )

    build_wheel(
        out / "wheelpkg_multilevel-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_multi.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_baseline),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
        variant_label="x86_64_multi",
        variant_levels=["v3", "v2"],
        include_variant_json=True,
    )

    build_wheel(
        out / "wheelpkg_unknownlevel-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_baseline),
            wheel_member("wheelpkg.libs/libhelper.so.1", helper_baseline),
        ],
        variant_label="x86_64_v3",
        variant_levels=["v5"],
        include_variant_json=True,
    )

    build_wheel(
        out / "wheelpkg_arch-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", retarget_machine(app_baseline, AARCH64_MACHINE)),
        ],
    )

    build_wheel(
        out / "wheelpkg-1.2.3-cp311-cp311-musllinux_1_2_x86_64.whl",
        [
            wheel_member("wheelpkg/__init__.py", b"# synthetic wheel\n"),
            wheel_member("wheelpkg/_native.so", app_baseline),
        ],
        platform_tag="musllinux_1_2_x86_64",
    )

    node_addon = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libhelper.so.1"],
        runpath="$ORIGIN/lib",
        imports=[("memcpy", "GLIBC_2.14", "libc.so.6")],
    )
    node_package_json = json.dumps(
        {
            "name": "abigate-addon",
            "version": "1.0.0",
            "cpu": ["x64"],
            "os": ["linux"],
            "libc": ["glibc"],
        },
        indent=2,
    ).encode()
    write_tar_gz(out / "node_native.tar.gz", {
        "package.json": node_package_json,
        "prebuilds/linux-x64/addon.node": node_addon,
        "prebuilds/linux-x64/lib/libhelper.so.1": helper_baseline,
        "index.js": b"module.exports = require('./prebuilds/linux-x64/addon.node');\n",
    })

    node_mismatch = json.dumps(
        {
            "name": "abigate-addon",
            "version": "1.0.0",
            "cpu": ["arm64"],
            "os": ["linux"],
            "libc": ["musl"],
        },
        indent=2,
    ).encode()
    write_tar_gz(out / "node_declaration_mismatch.tar.gz", {
        "package.json": node_mismatch,
        "prebuilds/linux-x64/addon.node": node_addon,
        "prebuilds/linux-x64/lib/libhelper.so.1": helper_baseline,
    })

    node_musl_app = build_elf(
        text=BASELINE,
        interp="/lib/ld-musl-x86_64.so.1",
        needed=[],
        imports=[],
    )
    write_tar_gz(out / "node_musl_ok.tar.gz", {
        "package.json": json.dumps(
            {"name": "abigate-addon", "cpu": ["x64"], "os": ["linux"], "libc": ["musl"]},
            indent=2,
        ).encode(),
        "prebuilds/linux-x64/addon.node": node_musl_app,
    })

    write_tar_gz(out / "node_npm_layout.tar.gz", {
        "package/package.json": node_mismatch,
        "package/prebuilds/linux-x64/addon.node": node_addon,
        "package/prebuilds/linux-x64/lib/libhelper.so.1": helper_baseline,
    })

    write_tar_gz(out / "node_oversized_metadata.tar.gz", {
        "package.json": b"{" + b"x" * ((1 << 20) + 1) + b"}",
        "prebuilds/linux-x64/addon.node": node_addon,
    })

    build_wheel(
        out / "wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v2_invalid.whl",
        [wheel_member("wheelpkg/_native.so", app_baseline)],
        variant_label="x86_64_v2_invalid",
        include_variant_json=True,
        variant_levels=["v2"],
        variant_key="x86_64_v2",
        extra_variant_labels=["x86_64_v3"],
    )

    build_wheel(
        out / "wheelpkg-1.2.3-cp311-cp311-manylinux_2_17_x86_64-x86_64_v3_unsupported.whl",
        [wheel_member("wheelpkg/_native.so", app_baseline)],
        variant_label="x86_64_v3_unsupported",
        include_variant_json=True,
        variant_levels=["v3"],
        variant_key="x86_64_v3_unsupported",
        extra_properties={"nvidia": {"cuda_version_lower_bound": ["12.8"]}},
    )


if __name__ == "__main__":
    main()