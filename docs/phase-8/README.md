# Phase 8 — Docker and OCI container images

Phase 8 adds container-image support on top of Phase 7 package support: a
`docker save` archive or an OCI image-layout archive is resolved into its
final visible filesystem (layers applied base-to-top with overlay whiteout
semantics), and only the ELF objects that survive are analyzed. Archive input
handling, bounded extraction, magic-byte ELF discovery, `$ORIGIN` resolution,
and per-object provenance are unchanged from Phases 6 and 7.

Nothing is extracted to disk, no layer is executed, and no image is built or
pulled; the archive is a file like any other input.

## Image detection

Detection is by **content structure**, never by file extension, so unrelated
archives that happen to contain similarly named members are not hijacked:

- **Docker**: the tar has a root `manifest.json` that parses as a JSON array
  with at least one entry declaring a `Layers` array of string paths. Reported
  `format` is `docker-image`.
- **OCI**: the tar has both `oci-layout` and `index.json`, and the index parses
  as an object with a `manifests` array. Reported `format` is `oci-image`.

A `manifest.json` that is not a JSON array of image entries (a Chrome
extension manifest, a source tarball, invalid JSON) is **not** an image; it is
analyzed as the plain tar it is. OCI and docker markers both present → the
docker `manifest.json` wins, and a coverage note records the OCI layout's
presence.

Both the legacy docker layout (`<layer-id>/layer.tar`, `<config-id>.json`,
`repositories`) and the containerd-era layout (layer and config paths pointing
directly at `blobs/sha256/<digest>`) are accepted, because layer members are
resolved by the literal member path recorded in `manifest.json`. Docker 25+
legacy graphdriver stores emit an OCI layout *plus* the docker `manifest.json`
shim; the docker manifest wins, which matches how `docker load` itself decides
between the two readers.

## Layer resolution

Layers are applied in manifest order, base first:

| Marker or entry | Effect on the accumulated final filesystem |
|---|---|
| `.wh.<name>` | Removes `<name>` (and everything below it, if it was a directory) from all lower layers |
| `.wh..wh..opq` | Marks its directory opaque: all lower-layer members under that directory are removed |
| regular entry | Inserted, overriding any lower-layer file at the same path |

Rules that matter for correctness:

- Whiteout markers are never materialized into the final filesystem and are
  never analyzed.
- Whiteouts and opaque markers hide **strictly lower layers only**: a
  `.wh.<name>` in layer N cannot remove a file that layer N itself adds, and an
  opaque marker removes lower-layer children regardless of where it appears in
  the layer's tar (the OCI layer spec applies the marker before the layer's own
  entries).
- `.wh..wh.<other>` bookkeeping members (AUFS hardlink bookkeeping) are ignored,
  not counted as whiteouts.
- Overrides keep the **topmost** layer as provenance
  (`l2/layer.tar [2/2]`, or `sha256:<digest> [2/3]` for OCI).
- Absolute and escaping member paths are rejected by the same normalization
  used for archives, and recorded as notes; a leading `/` is stripped as
  relative to the layer root, matching `docker load`.
- Layer tar members may themselves be gzip- or zstd-compressed; compression is
  detected by magic bytes, not by media type. This matters because the three
  `docker save` layouts differ: legacy graphdriver stores write uncompressed
  `layer.tar`, while the containerd image store writes the content-store
  blobs, which are normally gzip-compressed.
- Blob content integrity is **not** verified (no digest recomputation); blobs
  are matched by the digest string recorded in the index/manifest. The digest
  itself must be exactly `sha256:` plus 64 lowercase hexadecimal characters.

Multi-image and multi-platform behavior is an explicit choice, not a silent
"first wins":

- A docker `manifest.json` with N image entries analyzes **all N** final
  filesystems; each object's provenance is prefixed with its image reference
  (`web:1.0 :: w1/layer.tar [1/1]`), and a coverage note records the count.
- An OCI index analyzes manifests whose platform is `linux/amd64`. Other
  platforms get a coverage note ("manifest for linux/arm64 was not analyzed").
  No `linux/amd64` manifest → `ANALYSIS_LIMIT`, INCOMPLETE.

## Budgets

| Bound | Value | On exceed |
|---|---|---|
| `MAX_IMAGE_LAYERS` | 1,024 layers per image | `ANALYSIS_LIMIT`, remaining layers not applied, resolved layers still analyzed |
| `MAX_IMAGE_TOTAL_BYTES` | 512 MiB accumulated final filesystem per image | `ANALYSIS_LIMIT`, later layers not applied |
| `MAX_IMAGE_OVERLAY_WORK` | 16,000,000 deterministic overlay-resolution operations per image | `ANALYSIS_LIMIT`, later layers not applied |
| outer archive caps | Phase 6 `MAX_ARCHIVE_ENTRIES` / `MAX_ARCHIVE_ENTRY_BYTES` / `MAX_ARCHIVE_TOTAL_BYTES` | Phase 6 notes; the outer reader bounds everything |

Every layer tar is parsed under the Phase 6 per-layer budget, so nested
decompression work is bounded by the outer archive total plus one layer's
worth of decompression at a time. Image limits never produce a `PASS` on
unresolved content: exceeding a bound is an `ANALYSIS_LIMIT` finding.

## Error and uncertainty mapping

| Condition | Outcome |
|---|---|
| `manifest.json` / `index.json` present but unparseable as its expected shape | Not detected as an image (analyzed as a plain archive) |
| Layer path in `manifest.json` not present in the archive | `ANALYSIS_LIMIT`, INCOMPLETE, layer named in the evidence |
| Layer entry that is not a string (docker) or has a missing/unsupported digest (OCI) | `ANALYSIS_LIMIT`, INCOMPLETE, entry index named — never silently dropped from the layer list |
| Layer tar unreadable, or its read hit a budget (including a compressed layer that inflates past the cap) | `ANALYSIS_LIMIT`, INCOMPLETE; the layer's notes are forwarded to coverage |
| Manifest blob digest not present, or not valid JSON | `ANALYSIS_LIMIT`, INCOMPLETE, digest named |
| No `linux/amd64` manifest in an OCI index | `ANALYSIS_LIMIT`, INCOMPLETE |
| Nested image index (multi-arch inside a manifest) | `ANALYSIS_LIMIT`, INCOMPLETE |
| Bare `.wh.` marker (no basename; invalid per the OCI layer spec) | `ANALYSIS_LIMIT`, INCOMPLETE, not applied |
| Image with no surviving ELF object | Per-image `ANALYSIS_LIMIT` warning, INCOMPLETE; sibling images with ELF cannot mask it |
| Layer payload that decompresses to a bare ELF object | Controlled input error naming the layer |
| Symlink, hardlink, device/fifo, or other non-regular layer entry | `ANALYSIS_LIMIT`, INCOMPLETE, entry named |
| Upper regular file replacing a lower-layer directory | `ANALYSIS_LIMIT`, INCOMPLETE; lower descendants are not analyzed |
| Outer image archive reader omitted content | `RESOURCE_LIMIT`, INCOMPLETE |

Dependency resolution (`$ORIGIN`/`DT_RUNPATH` against bundled members) is scoped
**per image**: an object's `DT_NEEDED` is resolved only against files in the
same image's final filesystem, so a library shipped by a sibling image in a
multi-image archive never resolves another image's dependency.

## Provenance

Findings inside images carry the additional evidence the analysis contract
requires:

- `Finding.layer` — e.g. `sha256:e36c97d5… [1/1]`, `l3/layer.tar [3/3]`, or
  `web:1.0 :: w1/layer.tar [1/1]` in multi-image archives; omitted for
  non-image inputs.
- `AnalysisCoverage.image_layers`, `image_files`, `image_whiteouts` — resolved
  layer count, surviving file count, and whiteout markers applied.
- Human output renders ` layer=…` next to `object=…`.

## Fixtures and tests

- `fixtures/phase8/make_image_fixtures.py` generates synthetic archives (never
  executed, no docker pulls). Determinism is asserted by regenerating and
  comparing bytes.
  - `docker_whiteout.tar`: three layers; the middle layer adds a library and
    docs, the top layer whites out one library and ships the violating
    `app/server`,
  - `docker_opaque.tar`: an opaque-directory marker removes a whole
    lower-layer `usr/lib`, including a future-version library, which is why it
    PASSes,
  - `docker_dir_whiteout.tar`: a `.wh.<name>` marker naming a directory removes
    the whole subtree below it,
  - `docker_gz_layer.tar`: one layer tar is gzip-compressed inside the save
    archive,
  - `docker_unsafe_path.tar`: a layer member with an escaping path is not
    applied,
  - `docker_override.tar`: the same path in two layers, violating content in
    the top layer,
  - `docker_violation.tar`: single-layer violation with single-layer
    provenance,
  - `docker_multi_image.tar`: two images (`web:1.0`, `db:2.0`), one violating
    and one clean,
  - `docker_missing_layer.tar`: manifest references a layer that is absent,
  - `docker_empty_manifest.tar`: a valid image whose manifest lists no images,
  - `docker_manifest_not_json.tar`: `manifest.json` that is not a docker
    manifest (must not be treated as an image),
  - `oci_layout.tar` / `oci_clean.tar`: single-manifest OCI layouts with a real
    digest chain (index → manifest → config + layer),
  - `oci_layers.tar`: a multi-layer OCI image (whiteout in layer 2, override in
    layer 3) with digest provenance `[3/3]`,
  - `oci_multiplatform.tar`: arm64 + amd64 index, only amd64 analyzed,
  - `oci_no_amd64.tar`: arm64-only index,
  - `oci_missing_blob.tar`: index references an absent manifest blob,
  - `oci_nested_index.tar`: a manifest blob that is itself an image index,
  - `docker_gz_bomb_layer.tar`: a gzip layer that inflates past the per-layer
    read budget while staying small on disk,
  - `docker_multi_image_dep.tar`: two images where a `DT_NEEDED` library exists
    only in the sibling image (per-image dependency isolation).
- `tests/phase8.rs`: 22 compiled-CLI integration tests covering detection,
  whiteout removal, opaque directories, directory whiteouts, override
  provenance, multi-image analysis and per-image dependency isolation,
  missing layer/blob, platform selection, nested indexes, over-budget
  compressed layers, non-image manifests, empty manifests, compressed layers,
  escaping member paths, determinism, and human-output provenance.
- `src/image.rs` unit tests additionally pin the overlay rules for directory
  whiteouts, the layer-count cap, and unsafe member paths.
- `src/image.rs` unit tests pin the overlay rules (whiteout file, opaque
  directory, override, escape rejection), digest-path derivation, docker
  manifest shapes, and both OCI negative paths.

## Exit gate

```sh
python scripts/check.py
```

Representative CLI checks:

```sh
abigate check fixtures/phase8/docker_whiteout.tar --target rhel8,x86-64-v2
# FAIL, exit 1: app/server from layer 3 needs memcpy@GLIBC_2.38;
# layer=l3/layer.tar [3/3]; the whited-out libstage is absent from the report

abigate check fixtures/phase8/docker_opaque.tar --target rhel8,x86-64-v2
# PASS, exit 0: the opaque directory removed the future-version library

abigate check fixtures/phase8/oci_layout.tar --target rhel8,x86-64-v2
# FAIL, exit 1: format=oci-image, layer=sha256:… [1/1]
```

## Verified result

Verified locally on 2026-12-03 with the Phase 8 review fixes; refreshed on
2026-12-04 after the high-severity no-silent-unknown fixes (#56) merged:

- `python scripts/check.py` exits 0: 109 library tests, 13 generic CLI,
  19 Phase 2, 9 Phase 3, 19 Phase 4, 7 Phase 5, 18 Phase 6, 20 Phase 7,
  22 Phase 8, 3 property tests, plus the dependency spike.
- Runtime smoke: `cargo run -- check fixtures/phase2/static_no_interp.elf
  --target rhel8` → `PASS`, exit 0.
- No new production dependencies; the Linux-target dependency audit is clean.