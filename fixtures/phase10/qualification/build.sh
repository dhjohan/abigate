#!/usr/bin/env bash
# Build the Phase 10 real-toolchain qualification corpus.
#
# This is the *build half* of Workstream D. It compiles the committed sources
# under sources/ with the pinned toolchain set and writes the artifacts plus a
# provenance record into QUALIFICATION_OUT. It deliberately writes NOTHING into
# the repository: scripts/check.py fails the reproducibility gate on any
# untracked file under fixtures/, and built binaries are build outputs.
#
# Everything here is deterministic-enough for a release gate: package names are
# pinned in the install step, -ffile-prefix-map removes source-path noise,
# --build-id=none removes linker UUIDs, and the exact toolchain first lines and
# per-fixture flag strings are recorded in provenance.json.
#
# The ISA-exact fixtures are built FREESTANDING (-nostdlib -static): the runner
# image's crt and distro libc carry CET/IBT (endbr64 -> unmapped cet_ibt ->
# ANALYSIS_LIMIT) and ISA declarations above baseline, and a statically linked
# modern glibc is itself a v2+ artifact. A freestanding binary contains only the
# fixture translation unit, so the ISA it requires is exactly what the flags
# asked for. The fixtures that must link a real shared library (glibc ABI facts,
# libstdc++ ceilings, the Rust target-cpu binary, the musl loader
# classification) stay dynamic and their expectations are structural about ISA
# with the runner property documented per entry. See
# docs/phase-10/qualification.md.

set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCES="$HERE/sources"
OUT="${QUALIFICATION_OUT:-${TMPDIR:-/tmp}/abigate-qualification}"
FUNCTION_COUNT="${QUALIFICATION_FUNCTIONS:-500}"
RUST_TARGET_CPU="${QUALIFICATION_RUST_TARGET_CPU:-x86-64-v3}"

# -fcf-protection=none keeps CET/IBT (endbr64) out of the fixtures: abigate does
# not map the CET CPUID features, and a distro library linked statically carries
# them anyway. Disabling it in *our* objects keeps the ISA expectations about
# the ISA levels under test rather than about a hardening flag. See
# docs/phase-10/qualification.md.
FREESTANDING_CFLAGS=(
  -O2 -g0 -fno-builtin -fno-stack-protector -fcf-protection=none -fno-ident
  "-ffile-prefix-map=$SOURCES=."
  -nostdlib -static -no-pie
)
COMMON_CFLAGS=(
  -O2 -g0 -fno-stack-protector -fcf-protection=none -fno-ident
  "-ffile-prefix-map=$SOURCES=."
)
LINK_FLAGS=(-Wl,--build-id=none -Wl,-z,noibt)
PINNED_PACKAGES=(gcc g++ musl-tools)

RECORDS=()
FAILURES=()

log() { printf '[qualification] %s\n' "$*"; }
die() { printf '[qualification] error: %s\n' "$*" >&2; exit 1; }

require_linux() {
  case "$(uname -s)" in
    Linux) ;;
    *) die "build.sh needs Linux (got $(uname -s)); the build half of qualification runs on the Linux CI job or in WSL" ;;
  esac
}

install_toolchains() {
  local missing=()
  local tool
  # binutils (strip/ld) ships with gcc, but it is checked explicitly so the
  # error message names the missing tool instead of failing mid-build.
  for tool in gcc g++ musl-gcc rustc cargo strip; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      missing+=("$tool")
    fi
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    log "toolchains already present: $(gcc -dumpmachine) / $(rustc --version 2>/dev/null || echo 'no rustc')"
    return 0
  fi
  if ! command -v apt-get >/dev/null 2>&1; then
    die "missing tool(s): ${missing[*]}; apt-get is unavailable, install them manually and re-run"
  fi
  local sudo=""
  if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
      sudo="sudo"
    else
      die "missing tool(s): ${missing[*]} and no sudo to install ${PINNED_PACKAGES[*]}"
    fi
  fi
  log "installing pinned toolchain packages: ${PINNED_PACKAGES[*]}"
  $sudo apt-get update
  $sudo apt-get install -y --no-install-recommends "${PINNED_PACKAGES[@]}"
  for tool in "${missing[@]}"; do
    command -v "$tool" >/dev/null 2>&1 || die "tool $tool is still missing after apt install"
  done
}

record() {
  RECORDS+=("$1|$2|$3")
}

# Freestanding build: the artifact contains only this translation unit.
build_freestanding() {
  local artifact="$1" source="$2" extra="$3"
  local flags="${FREESTANDING_CFLAGS[*]} $extra ${LINK_FLAGS[*]}"
  # shellcheck disable=SC2086
  gcc "${FREESTANDING_CFLAGS[@]}" $extra -o "$OUT/$artifact" "$SOURCES/$source" "${LINK_FLAGS[@]}"
  record "$artifact" "$source" "gcc $flags"
}

strip_built() {
  local artifact="$1"
  strip --strip-all "$OUT/$artifact"
}

build_generated() {
  local artifact="$1" generator="$2" extra="$3"
  local generated="$OUT/${artifact%.elf}.c"
  python3 "$SOURCES/$generator" "$generated" "$FUNCTION_COUNT" >/dev/null
  local flags="${FREESTANDING_CFLAGS[*]} $extra ${LINK_FLAGS[*]}"
  # shellcheck disable=SC2086
  gcc "${FREESTANDING_CFLAGS[@]}" $extra -o "$OUT/$artifact" "$generated" "${LINK_FLAGS[@]}"
  record "$artifact" "$generator" "gcc $flags (generated $generated with $FUNCTION_COUNT functions)"
}

build_cxx() {
  local artifact="$1" source="$2" extra="$3"
  local flags="${COMMON_CFLAGS[*]} $extra ${LINK_FLAGS[*]}"
  # shellcheck disable=SC2086
  g++ "${COMMON_CFLAGS[@]}" $extra -o "$OUT/$artifact" "$SOURCES/$source" "${LINK_FLAGS[@]}"
  record "$artifact" "$source" "g++ $flags"
}

# Dynamic glibc build: the only fixture that links a real shared libc, kept
# because the glibc ABI and loader facts need one.
build_dynamic() {
  local artifact="$1" source="$2" extra="$3"
  local flags="${COMMON_CFLAGS[*]} $extra ${LINK_FLAGS[*]}"
  # shellcheck disable=SC2086
  gcc "${COMMON_CFLAGS[@]}" $extra -o "$OUT/$artifact" "$SOURCES/$source" "${LINK_FLAGS[@]}"
  record "$artifact" "$source" "gcc $flags"
}

build_rust() {
  local artifact="$1" source="$2"
  local project="$OUT/rust_v3_project"
  rm -rf "$project"
  mkdir -p "$project/src"
  cp "$SOURCES/$source" "$project/src/main.rs"
  cat > "$project/Cargo.toml" <<'TOML'
[package]
name = "qualification_rust_v3"
version = "0.1.0"
edition = "2021"
publish = false

[profile.release]
opt-level = 2
panic = "unwind"
TOML
  local rustflags="-C target-cpu=$RUST_TARGET_CPU -C debuginfo=0 -C link-arg=-Wl,--build-id=none -C link-arg=-Wl,-z,noibt"
  RUSTFLAGS="$rustflags" cargo build --release --offline --manifest-path "$project/Cargo.toml"
  cp "$project/target/release/qualification_rust_v3" "$OUT/$artifact"
  record "$artifact" "$source" "RUSTFLAGS=$rustflags; cargo build --release --offline"
}

build_fixtures() {
  local march
  # The baseline artifact: only this translation unit, -march=x86-64 pinned
  # explicitly because the runner's toolchain default is above baseline.
  build_freestanding plain_c_o2.elf plain_c.c "-march=x86-64"
  for march in v2 v3 v4; do
    if [ "$march" = "v4" ]; then
      # GCC prefers 256-bit vectors at x86-64-v4 unless told otherwise, so the
      # width is pinned in addition to the explicit AVX-512 intrinsics that
      # make this artifact a real v4 consumer.
      build_freestanding "march_${march}.elf" march.c "-march=x86-64-${march} -mprefer-vector-width=512 -DQUALIFICATION_${march^^}"
    else
      build_freestanding "march_${march}.elf" march.c "-march=x86-64-${march} -DQUALIFICATION_${march^^}"
    fi
  done
  build_freestanding guarded_dispatch.elf guarded.c ""
build_freestanding guarded_dispatch_nonstartup.elf dispatch_guard_avx2.c ""
  build_freestanding startup_avx2.elf startup_avx2.c ""
  build_dynamic dynamic_default.elf linkage.c ""
  build_freestanding stripped.elf stripped.c ""
  strip_built stripped.elf
  build_dynamic ifunc_resolver.elf ifunc.c ""
  build_generated many_functions.elf many_functions_gen.py ""
  build_cxx cxx_string.elf cxx_string.cpp ""
  build_rust rust_v3.elf rust_v3.rs
  build_musl
}

build_musl() {
  command -v musl-gcc >/dev/null 2>&1 || die "musl-gcc is required for the musl fixture"
  local flags="${COMMON_CFLAGS[*]} ${LINK_FLAGS[*]}"
  # shellcheck disable=SC2086
  musl-gcc "${COMMON_CFLAGS[@]}" -o "$OUT/musl_dynamic.elf" "$SOURCES/musl_static.c" "${LINK_FLAGS[@]}"
  record musl_dynamic.elf musl_static.c "musl-gcc $flags"
}

write_provenance() {
  python3 - "$OUT" "$SOURCES" "$FUNCTION_COUNT" "$RUST_TARGET_CPU" "${RECORDS[@]}" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

out = Path(sys.argv[1])
sources = Path(sys.argv[2])
function_count = int(sys.argv[3])
rust_target_cpu = sys.argv[4]
records = [record.split("|", 2) for record in sys.argv[5:]]

TOOLS = ("gcc", "g++", "rustc", "cargo", "musl-gcc", "cc", "python3", "ld")


def first_line(command):
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, check=True, timeout=60
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    return lines[0] if lines else None


def sha256(path):
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


fixtures = []
for artifact, source, flags in sorted(records):
    built = out / artifact
    if not built.is_file():
        raise SystemExit(f"provenance: built artifact is missing: {built}")
    source_path = (
        sources / source
        if (sources / source).is_file()
        else out / source
    )
    fixtures.append(
        {
            "artifact": artifact,
            "source": str(source_path),
            "source_sha256": sha256(source_path) if source_path.is_file() else None,
            "sha256": sha256(built),
            "bytes": built.stat().st_size,
            "flags": flags,
        }
    )

payload = {
    "schema": "abigate.qualification-provenance/0.1.0",
    "generated_by": "fixtures/phase10/qualification/build.sh",
    "toolchain": {
        tool: first_line([tool, "--version"]) for tool in TOOLS
    },
    "host": {
        "kernel": first_line(["uname", "-sr"]),
        "libc": first_line(["ldd", "--version"]),
    },
    "parameters": {
        "function_count": function_count,
        "rust_target_cpu": rust_target_cpu,
        "freestanding_cflags": [
            "-O2",
            "-g0",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fcf-protection=none",
            "-fno-ident",
            "-ffile-prefix-map=<sources>=.",
            "-nostdlib",
            "-static",
            "-no-pie",
        ],
        "common_cflags": [
            "-O2",
            "-g0",
            "-fno-stack-protector",
            "-fcf-protection=none",
            "-fno-ident",
            "-ffile-prefix-map=<sources>=.",
        ],
        "link_flags": ["-Wl,--build-id=none", "-Wl,-z,noibt"],
        "pinned_packages": ["gcc", "g++", "musl-tools"],
    },
    "fixtures": fixtures,
}

target = out / "provenance.json"
target.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"wrote {target}")
PY
}

summarize() {
  local artifact
  for artifact in plain_c_o2.elf march_v2.elf march_v3.elf march_v4.elf \
      guarded_dispatch.elf startup_avx2.elf dynamic_default.elf \
      stripped.elf ifunc_resolver.elf many_functions.elf cxx_string.elf \
      rust_v3.elf musl_dynamic.elf; do
    if [ -f "$OUT/$artifact" ]; then
      log "fixture $artifact $(wc -c < "$OUT/$artifact") bytes sha256=$(sha256sum "$OUT/$artifact" | cut -c1-16)"
    else
      FAILURES+=("$artifact was not built")
    fi
  done
}

main() {
  require_linux
  command -v python3 >/dev/null 2>&1 || die "python3 is required for provenance and for scripts/verify_qualification.py"
  mkdir -p "$OUT"
  install_toolchains
  build_fixtures
  summarize
  write_provenance
  if [ "${#FAILURES[@]}" -ne 0 ]; then
    die "${FAILURES[*]}"
  fi
  log "built ${#RECORDS[@]} fixtures in $OUT"
  log "next: python3 scripts/verify_qualification.py --fixtures $HERE --built $OUT --binary target/debug/abigate"
}

main "$@"