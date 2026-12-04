#!/usr/bin/env python3
"""Generate deterministic Phase 8 container-image fixtures: docker-save
archives and OCI image layouts.

Synthetic, never executed, no docker pulls. ELF members reuse the Phase 6
builder so dynamic linkage, versioned imports, and CPU-visible code match
the Phase 6 fixtures. The fixtures cover whiteout entries (.wh. files),
opaque directories (.wh..wh..opq), layer overrides, multi-image manifests,
a manifest referencing a missing layer, a corrupt manifest, OCI
multi-platform indexes, an index pointing at a missing blob, and images
with or without a future-glibc import. Every tar is built in memory with
fixed metadata (mtime 0, uid/gid 0, uname/gname "") so identical runs
produce identical bytes; OCI digests are sha256 over the exact serialized
bytes written to blobs/sha256/.

Regenerate with:

    python fixtures/phase8/make_image_fixtures.py

The committed .tar files are what the integration tests consume.
"""

import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parent
sys.path.insert(0, str(FIXTURES))
sys.path.insert(0, str(FIXTURES / "phase6"))

from make_archive_fixtures import (  # noqa: E402
    GLIBC_LOADER,
    build_elf,
)

ET_DYN = 3
BASELINE = bytes([0x55, 0x48, 0x89, 0xE5, 0xC3])  # push rbp; mov rbp,rsp; ret
FUTURE_IMPORT = ("memcpy", "GLIBC_2.38", "libc.so.6")
BASE_IMPORT = ("memcpy", "GLIBC_2.14", "libc.so.6")
OCI_LAYOUT_HEADER = b'{"imageLayoutVersion": "1.0.0"}\n'
OCI_MANIFEST_MEDIA = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG_MEDIA = "application/vnd.oci.image.config.v1+json"
OCI_LAYER_MEDIA = "application/vnd.oci.image.layer.v1.tar"
AMD64 = {"architecture": "amd64", "os": "linux"}
ARM64 = {"architecture": "arm64", "os": "linux"}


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
    tar.addfile(info, io.BytesIO(data))


def tar_bytes(members: dict[str, bytes]) -> bytes:
    """Serialize members (in insertion order) as an uncompressed tar."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in members.items():
            add_bytes(tar, name, data)
    return buffer.getvalue()


def json_bytes(obj: object) -> bytes:
    return (json.dumps(obj, indent=2) + "\n").encode()


def compact_json(obj: object) -> bytes:
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_docker(path: Path, manifest: list[dict], members: dict[str, bytes]) -> None:
    write(path, tar_bytes({"manifest.json": json_bytes(manifest), **members}))


def oci_manifest_bytes(config: bytes, layer: bytes) -> bytes:
    return compact_json({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA,
        "config": {
            "mediaType": OCI_CONFIG_MEDIA,
            "digest": "sha256:" + sha256_hex(config),
            "size": len(config),
        },
        "layers": [{
            "mediaType": OCI_LAYER_MEDIA,
            "digest": "sha256:" + sha256_hex(layer),
            "size": len(layer),
        }],
    })


def write_oci(path: Path, images: list[tuple[str, dict[str, str], bytes]]) -> None:
    """Write an OCI image-layout tar, one manifest per (ref, platform, layer)."""
    blobs: dict[str, bytes] = {}
    descriptors: list[dict] = []
    for ref, platform, layer in images:
        config = compact_json(dict(platform))
        manifest = oci_manifest_bytes(config, layer)
        for data in (layer, config, manifest):
            blobs[f"blobs/sha256/{sha256_hex(data)}"] = data
        descriptors.append({
            "mediaType": OCI_MANIFEST_MEDIA,
            "digest": "sha256:" + sha256_hex(manifest),
            "size": len(manifest),
            "platform": dict(platform),
            "annotations": {"org.opencontainers.image.ref.name": ref},
        })
    index = json_bytes({"schemaVersion": 2, "manifests": descriptors})
    write(path, tar_bytes({"oci-layout": OCI_LAYOUT_HEADER, "index.json": index, **blobs}))


def write_oci_missing_blob(path: Path, layer: bytes) -> None:
    """Index points its only manifest at an all-zero digest; the blob is absent."""
    config = compact_json(dict(AMD64))
    manifest = oci_manifest_bytes(config, layer)
    descriptors = [{
        "mediaType": OCI_MANIFEST_MEDIA,
        "digest": "sha256:" + "0" * 64,
        "size": len(manifest),
        "platform": dict(AMD64),
        "annotations": {"org.opencontainers.image.ref.name": "demo:1.0"},
    }]
    index = json_bytes({"schemaVersion": 2, "manifests": descriptors})
    write(path, tar_bytes({"oci-layout": OCI_LAYOUT_HEADER, "index.json": index}))


def oci_manifest_multi_bytes(config: bytes, layers: list[bytes]) -> bytes:
    return compact_json({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA,
        "config": {
            "mediaType": OCI_CONFIG_MEDIA,
            "digest": "sha256:" + sha256_hex(config),
            "size": len(config),
        },
        "layers": [{
            "mediaType": OCI_LAYER_MEDIA,
            "digest": "sha256:" + sha256_hex(layer),
            "size": len(layer),
        } for layer in layers],
    })


def write_oci_layers(
    path: Path,
    image: tuple[str, dict[str, str], list[bytes]],
) -> None:
    """Write an OCI image-layout tar whose manifest carries several layers."""
    ref, platform, layers = image
    config = compact_json(dict(platform))
    manifest = oci_manifest_multi_bytes(config, layers)
    blobs: dict[str, bytes] = {}
    for data in (*layers, config, manifest):
        blobs[f"blobs/sha256/{sha256_hex(data)}"] = data
    descriptors = [{
        "mediaType": OCI_MANIFEST_MEDIA,
        "digest": "sha256:" + sha256_hex(manifest),
        "size": len(manifest),
        "platform": dict(platform),
        "annotations": {"org.opencontainers.image.ref.name": ref},
    }]
    index = json_bytes({"schemaVersion": 2, "manifests": descriptors})
    write(path, tar_bytes({"oci-layout": OCI_LAYOUT_HEADER, "index.json": index, **blobs}))


def gz_bytes(data: bytes) -> bytes:
    import gzip
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as stream:
        stream.write(data)
    return buffer.getvalue()


def main() -> None:
    out = HERE

    lib_plain = build_elf(text=BASELINE, etype=ET_DYN)
    lib_future = build_elf(
        text=BASELINE,
        etype=ET_DYN,
        needed=["libc.so.6"],
        imports=[FUTURE_IMPORT],
    )
    lib_baseline = build_elf(
        text=BASELINE,
        etype=ET_DYN,
        needed=["libc.so.6"],
        imports=[BASE_IMPORT],
    )
    app_baseline = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libc.so.6"],
        imports=[BASE_IMPORT],
    )
    app_future = build_elf(
        text=BASELINE,
        interp=GLIBC_LOADER,
        needed=["libc.so.6"],
        imports=[FUTURE_IMPORT],
    )
    empty = b""

    # 1. Legacy docker save with a whiteout in the top layer.
    write_docker(out / "docker_whiteout.tar", [{
        "Config": "cfg.json",
        "RepoTags": ["demo:1.0"],
        "Layers": ["l1/layer.tar", "l2/layer.tar", "l3/layer.tar"],
    }], {
        "cfg.json": json_bytes({}),
        "l1/layer.tar": tar_bytes({
            "usr/lib/libstage.so.1": lib_plain,
            "usr/lib/libkeep.so.1": lib_plain,
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
        }),
        "l2/layer.tar": tar_bytes({
            "usr/lib/libupper.so.1": lib_plain,
            "usr/share/doc/README": b"synthetic layer documentation\n",
        }),
        "l3/layer.tar": tar_bytes({
            "usr/lib/.wh.libstage.so.1": empty,
            "app/server": app_future,
        }),
    })

    # 2. Opaque directory: l2 whites out all of usr/lib from l1.
    write_docker(out / "docker_opaque.tar", [{
        "Config": "cfg.json",
        "RepoTags": ["opaque:1"],
        "Layers": ["l1/layer.tar", "l2/layer.tar"],
    }], {
        "cfg.json": json_bytes({}),
        "l1/layer.tar": tar_bytes({
            "usr/lib/libone.so.1": lib_future,
            "usr/lib/libtwo.so.1": lib_baseline,
            "app/tool": app_baseline,
        }),
        "l2/layer.tar": tar_bytes({
            "usr/lib/.wh..wh..opq": empty,
            "usr/lib/libthree.so.1": lib_baseline,
        }),
    })

    # 3. Top layer replaces an earlier app/server wholesale.
    write_docker(out / "docker_override.tar", [{
        "Config": "cfg.json",
        "RepoTags": ["override:1"],
        "Layers": ["l1/layer.tar", "l2/layer.tar"],
    }], {
        "cfg.json": json_bytes({}),
        "l1/layer.tar": tar_bytes({"app/server": app_baseline}),
        "l2/layer.tar": tar_bytes({"app/server": app_future}),
    })

    # 4. Single layer carrying the future-glibc import directly.
    write_docker(out / "docker_violation.tar", [{
        "Config": "cfg.json",
        "RepoTags": ["violation:1"],
        "Layers": ["l1/layer.tar"],
    }], {
        "cfg.json": json_bytes({}),
        "l1/layer.tar": tar_bytes({"app/tool": app_future}),
    })

    # 5. Two images in one docker save archive.
    write_docker(out / "docker_multi_image.tar", [
        {"Config": "cfg1.json", "RepoTags": ["web:1.0"], "Layers": ["w1/layer.tar"]},
        {"Config": "cfg2.json", "RepoTags": ["db:2.0"], "Layers": ["d1/layer.tar"]},
    ], {
        "cfg1.json": json_bytes({}),
        "cfg2.json": json_bytes({}),
        "w1/layer.tar": tar_bytes({"app/web": app_future}),
        "d1/layer.tar": tar_bytes({"app/db": app_baseline}),
    })

    # 6. Manifest lists a layer that is not in the archive.
    write_docker(out / "docker_missing_layer.tar", [{
        "Config": "cfg.json",
        "RepoTags": ["missing:1"],
        "Layers": ["l1/layer.tar", "absent/layer.tar"],
    }], {
        "cfg.json": json_bytes({}),
        "l1/layer.tar": tar_bytes({"app/tool": app_baseline}),
    })

    # 7. manifest.json is not JSON at all.
    write(out / "docker_manifest_not_json.tar", tar_bytes({
        "manifest.json": b"not json at all\n",
    }))

    violation_layer = tar_bytes({"app/server": app_future})
    clean_layer = tar_bytes({"app/server": app_baseline})
    note_layer = tar_bytes({"usr/lib/note.txt": b"arm64 synthetic layer\n"})

    # 8. OCI layout whose amd64 layer carries the future-glibc import.
    write_oci(out / "oci_layout.tar", [("demo:1.0", AMD64, violation_layer)])

    # 9. OCI layout with a clean amd64 layer.
    write_oci(out / "oci_clean.tar", [("clean:1.0", AMD64, clean_layer)])

    # 10. OCI index with an arm64 image first and the amd64 image second.
    write_oci(out / "oci_multiplatform.tar", [
        ("multi:1.0-arm64", ARM64, note_layer),
        ("multi:1.0", AMD64, violation_layer),
    ])

    # 11. OCI index with only the arm64 image.
    write_oci(out / "oci_no_amd64.tar", [("multi:1.0-arm64", ARM64, note_layer)])

    # 12. OCI index whose manifest blob digest is all zeros and absent.
    write_oci_missing_blob(out / "oci_missing_blob.tar", violation_layer)

    # 13. A .wh.<name> marker that names a directory removes the whole subtree.
    write_docker(out / "docker_dir_whiteout.tar", [{
        "Config": "cfg.json",
        "RepoTags": ["dirwhiteout:1"],
        "Layers": ["l1/layer.tar", "l2/layer.tar"],
    }], {
        "cfg.json": json_bytes({}),
        "l1/layer.tar": tar_bytes({
            "usr/lib/widget/libcore.so.1": lib_future,
            "usr/lib/widget/libaux.so.1": lib_baseline,
            "usr/lib/libkeep.so.1": lib_baseline,
            "app/tool": app_baseline,
        }),
        "l2/layer.tar": tar_bytes({"usr/lib/.wh.widget": empty}),
    })

    # 14. One layer tar is gzip-compressed inside the docker save archive.
    write_docker(out / "docker_gz_layer.tar", [{
        "Config": "cfg.json",
        "RepoTags": ["gzlayer:1"],
        "Layers": ["l1/layer.tar", "l2/layer.tar"],
    }], {
        "cfg.json": json_bytes({}),
        "l1/layer.tar": tar_bytes({"usr/lib/libbaseline.so.1": lib_baseline}),
        "l2/layer.tar": gz_bytes(tar_bytes({"app/tool": app_future})),
    })

    # 15. A layer tar member that escapes the archive root is not applied.
    write_docker(out / "docker_unsafe_path.tar", [{
        "Config": "cfg.json",
        "RepoTags": ["unsafe:1"],
        "Layers": ["l1/layer.tar"],
    }], {
        "cfg.json": json_bytes({}),
        "l1/layer.tar": tar_bytes({
            "../escape.so.1": b"escaping payload\n",
            "usr/lib/libkeep.so.1": lib_baseline,
            "app/tool": app_baseline,
        }),
    })

    # 16. A docker manifest that is an empty array.
    write(out / "docker_empty_manifest.tar", tar_bytes({"manifest.json": b"[]\n"}))

    # 17. A multi-layer OCI image: layer 2 whites out a layer-1 library and
    # layer 3 overrides the app with the future-glibc import.
    write_oci_layers(out / "oci_layers.tar", ("layers:1.0", AMD64, [
        tar_bytes({
            "usr/lib/libgone.so.1": lib_future,
            "usr/lib/libstay.so.1": lib_baseline,
            "app/server": app_baseline,
        }),
        tar_bytes({
            "usr/lib/.wh.libgone.so.1": empty,
            "usr/lib/libnew.so.1": lib_baseline,
        }),
        tar_bytes({"app/server": app_future}),
    ]))

    # 18. A gzip layer that inflates past the 256 MiB per-archive budget;
    # the compressed member itself stays a few hundred KB.
    bomb_path = out / "docker_gz_bomb_layer.tar"
    write_docker(bomb_path, [{
        "Config": "cfg.json",
        "RepoTags": ["bomb:1"],
        "Layers": ["l1/layer.tar", "l2/layer.tar"],
    }], {
        "cfg.json": json_bytes({}),
        "l1/layer.tar": tar_bytes({"app/tool": app_baseline}),
        "l2/layer.tar": gz_bytes(b"\x00" * (256 * 1024 * 1024 + 1024)),
    })
    bomb_size = bomb_path.stat().st_size
    assert bomb_size < 1024 * 1024, bomb_size
    print("gz bomb archive size (well under 1 MB):", bomb_size)

    # 19. Two images where the first image's DT_NEEDED is satisfied only by a
    # library that lives in the second image: a per-image dependency index
    # must leave libhelper.so.1 unresolved.
    write_docker(out / "docker_multi_image_dep.tar", [
        {"Config": "cfg1.json", "RepoTags": ["web:1.0"], "Layers": ["w1/layer.tar"]},
        {"Config": "cfg2.json", "RepoTags": ["db:2.0"], "Layers": ["d1/layer.tar"]},
    ], {
        "cfg1.json": json_bytes({}),
        "cfg2.json": json_bytes({}),
        "w1/layer.tar": tar_bytes({"app/web": build_elf(
            text=BASELINE,
            interp=GLIBC_LOADER,
            needed=["libhelper.so.1"],
            runpath="$ORIGIN",
            imports=[BASE_IMPORT],
        )}),
        "d1/layer.tar": tar_bytes({"app/libhelper.so.1": lib_baseline}),
    })

    # 20. An OCI layout whose index points at a nested (child) image index
    # with an empty manifest list.
    nested = compact_json({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [],
    })
    nested_index = json_bytes({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "digest": "sha256:" + sha256_hex(nested),
            "size": len(nested),
            "platform": dict(AMD64),
            "annotations": {"org.opencontainers.image.ref.name": "nested:1.0"},
        }],
    })
    write(out / "oci_nested_index.tar", tar_bytes({
        "oci-layout": OCI_LAYOUT_HEADER,
        "index.json": nested_index,
        f"blobs/sha256/{sha256_hex(nested)}": nested,
    }))


if __name__ == "__main__":
    main()
