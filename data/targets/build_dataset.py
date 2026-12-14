#!/usr/bin/env python3
"""Generate the embedded abigate target dataset deterministically.

The generated JSON is checked in as data/targets/dataset.json and embedded with
include_str!. Update this script and the dataset together; every profile must
keep provenance, and every profile must be either verified against a recorded
authoritative source or explicitly provisional. A profile whose ABI ceilings
cannot be cited is provisional by construction, so the evaluator forces
INCOMPLETE for it instead of silently trusting the numbers. The provenance gate
(scripts/verify_dataset_provenance.py) enforces this rule; unverifiable values
are never dropped and never silently promoted.
"""

from pathlib import Path
import json

SCHEMA = "abigate.targets/0.2.0"
DATASET_VERSION = "2026-12-13.1"
GENERATED_AT = "2026-12-13"

SOURCES = Path(__file__).with_name("sources")

X86_64_V1 = ["cmov", "cx8", "fxsr", "mmx", "sse", "sse2"]
X86_64_V2 = X86_64_V1 + ["cx16", "lahf_lm", "popcnt", "sse3", "sse4_1", "sse4_2", "ssse3"]
X86_64_V3 = X86_64_V2 + ["avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "lzcnt", "movbe", "osxsave", "xsave"]
X86_64_V4 = X86_64_V3 + ["avx512bw", "avx512cd", "avx512dq", "avx512f", "avx512vl"]

GLIBC_RUNTIME_LIBRARIES = [
    "libc.so.6",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libgcc_s.so.1",
]
LIBGCC_VERSIONS = ["3.0", "3.3", "4.2.0"]

# Explicit provided-version sets. Older historical patch releases are included
# because binaries can reference them directly (for example GLIBC_2.2.5).
GLIBC_VERSIONS = [
    "2.0", "2.1", "2.1.1", "2.1.2", "2.1.3",
    "2.2", "2.2.1", "2.2.2", "2.2.3", "2.2.4", "2.2.5", "2.2.6",
    "2.3", "2.3.2", "2.3.3", "2.3.4",
] + [f"2.{minor}" for minor in range(4, 44)]
GLIBCXX_VERSIONS = ["3.4"] + [f"3.4.{patch}" for patch in range(1, 35)]
CXXABI_VERSIONS = ["1.3"] + [f"1.3.{patch}" for patch in range(1, 16)]


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(component) for component in version.split("."))


def versions_up_to(series: list[str], ceiling: str) -> list[str]:
    ceiling_key = version_key(ceiling)
    return [version for version in series if version_key(version) <= ceiling_key]


def provenance(
    source: str,
    source_url: str,
    method: str,
    notes: str,
    verified: bool = True,
) -> dict:
    return {
        "source": source,
        "source_url": source_url,
        "method": method,
        "verified": verified,
        "captured_at": GENERATED_AT,
        "notes": notes,
    }


def cpu_profile(level: str, features: list[str], alias: str) -> dict:
    return {
        "id": f"cpu:{level}",
        "aliases": [alias],
        "kind": "cpu",
        "architecture": "x86_64",
        "cpu": {"id": level, "features": features},
        "abi": {"kind": "none", "provided_symbol_versions": {}, "maximum_versions": {}},
        "provenance": provenance(
            "x86-64 psABI microarchitecture level definition",
            "https://gitlab.com/x86-psABIs/x86-64-ELF",
            "vendor ABI specification",
            "Feature bits are the curated abigate model for display and comparison; not a substitute for full CPUID semantics.",
        ),
    }


def glibc_profile(
    profile_id: str,
    aliases: list[str],
    cpu_level: str,
    glibc: str,
    glibcxx: str,
    cxxabi: str,
    source: str,
    source_url: str,
    notes: str,
    verified: bool = True,
) -> dict:
    cpu_features = {
        "x86-64-v1": X86_64_V1,
        "x86-64-v2": X86_64_V2,
        "x86-64-v3": X86_64_V3,
        "x86-64-v4": X86_64_V4,
    }[cpu_level]
    return {
        "id": profile_id,
        "aliases": aliases,
        "kind": "os",
        "architecture": "x86_64",
        "cpu": {"id": cpu_level, "features": cpu_features},
        "abi": {
            "kind": "glibc",
            "provided_symbol_versions": {
                "libc.so.6": {"GLIBC": versions_up_to(GLIBC_VERSIONS, glibc)},
                "libm.so.6": {"GLIBC": versions_up_to(GLIBC_VERSIONS, glibc)},
                "libpthread.so.0": {"GLIBC": versions_up_to(GLIBC_VERSIONS, glibc)},
                "libdl.so.2": {"GLIBC": versions_up_to(GLIBC_VERSIONS, glibc)},
                "librt.so.1": {"GLIBC": versions_up_to(GLIBC_VERSIONS, glibc)},
                "libstdc++.so.6": {
                    "GLIBCXX": versions_up_to(GLIBCXX_VERSIONS, glibcxx),
                    "CXXABI": versions_up_to(CXXABI_VERSIONS, cxxabi),
                },
                "libgcc_s.so.1": {"GCC": LIBGCC_VERSIONS},
            },
            "maximum_versions": {"GLIBC": glibc, "GLIBCXX": glibcxx, "CXXABI": cxxabi},
        },
        "provenance": provenance(
            source,
            source_url,
            "distro release notes",
            notes,
            verified=verified,
        ),
    }


def musl_profile(profile_id: str, aliases: list[str], cpu_level: str, source: str, source_url: str, notes: str) -> dict:
    cpu_features = {
        "x86-64-v1": X86_64_V1,
        "x86-64-v2": X86_64_V2,
    }[cpu_level]
    return {
        "id": profile_id,
        "aliases": aliases,
        "kind": "os",
        "architecture": "x86_64",
        "cpu": {"id": cpu_level, "features": cpu_features},
        "abi": {"kind": "musl", "provided_symbol_versions": {}, "maximum_versions": {}},
        "provenance": provenance(
            source,
            source_url,
            "musl ABI model",
            notes,
        ),
    }


def load_inventories() -> list[dict]:
    if not SOURCES.is_dir():
        return []
    return [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(SOURCES.glob("*.json"))
    ]


def build() -> dict:
    profiles = [
        cpu_profile("x86-64-v1", X86_64_V1, "x86-64-v1"),
        cpu_profile("x86-64-v2", X86_64_V2, "x86-64-v2"),
        cpu_profile("x86-64-v3", X86_64_V3, "x86-64-v3"),
        cpu_profile("x86-64-v4", X86_64_V4, "x86-64-v4"),
        glibc_profile(
            "debian11-x86_64", ["debian11"], "x86-64-v1", "2.31", "3.4.28", "1.3.13",
            "Debian 11 bullseye base package set",
            "https://www.debian.org/releases/bullseye/",
            "glibc/libstdc++ maximums from the Debian 11 release baseline.",
        ),
        glibc_profile(
            "debian12-x86_64", ["debian12"], "x86-64-v1", "2.36", "3.4.30", "1.3.13",
            "Debian 12 bookworm base package set",
            "https://www.debian.org/releases/bookworm/",
            "glibc/libstdc++ maximums from the Debian 12 release baseline.",
        ),
        glibc_profile(
            "debian13-x86_64", ["debian13"], "x86-64-v1", "2.41", "3.4.33", "1.3.15",
            "Debian 13 trixie base package set",
            "https://www.debian.org/releases/trixie/",
            "glibc/libstdc++ maximums recorded from the Debian 13 release; the release notes do not state the ceilings, so the values stay provisional until the qualification job cross-checks them against a real trixie package set.",
            verified=False,
        ),
        glibc_profile(
            "ubuntu20.04-x86_64", ["ubuntu20.04", "ubuntu-20.04"], "x86-64-v1", "2.31", "3.4.28", "1.3.12",
            "Ubuntu 20.04 LTS base package set",
            "https://wiki.ubuntu.com/Releases",
            "glibc/libstdc++ maximums from the Ubuntu 20.04 LTS release baseline.",
        ),
        glibc_profile(
            "ubuntu22.04-x86_64", ["ubuntu22.04", "ubuntu-22.04"], "x86-64-v1", "2.35", "3.4.30", "1.3.13",
            "Ubuntu 22.04 LTS base package set",
            "https://wiki.ubuntu.com/Releases",
            "glibc/libstdc++ maximums from the Ubuntu 22.04 LTS release baseline.",
        ),
        glibc_profile(
            "ubuntu24.04-x86_64", ["ubuntu24.04", "ubuntu-24.04"], "x86-64-v1", "2.39", "3.4.32", "1.3.14",
            "Ubuntu 24.04 LTS base package set",
            "https://wiki.ubuntu.com/Releases",
            "Distro baseline is v1; pass --cpu x86-64-v3 for machines with AVX2.",
        ),
        glibc_profile(
            "ubuntu24.10-x86_64", ["ubuntu24.10"], "x86-64-v1", "2.40", "3.4.32", "1.3.14",
            "Ubuntu 24.10 base package set",
            "https://wiki.ubuntu.com/Releases",
            "Interim release; ceilings stay provisional until cross-checked against the released package set.",
            verified=False,
        ),
        glibc_profile(
            "ubuntu25.04-x86_64", ["ubuntu25.04"], "x86-64-v1", "2.41", "3.4.33", "1.3.15",
            "Ubuntu 25.04 base package set",
            "https://wiki.ubuntu.com/Releases",
            "Interim release; ceilings stay provisional until cross-checked against the released package set.",
            verified=False,
        ),
        glibc_profile(
            "ubuntu25.10-x86_64", ["ubuntu25.10"], "x86-64-v1", "2.42", "3.4.33", "1.3.15",
            "Ubuntu 25.10 base package set",
            "https://wiki.ubuntu.com/Releases",
            "Interim release; ceilings stay provisional until cross-checked against the released package set.",
            verified=False,
        ),
        glibc_profile(
            "ubuntu26.04-x86_64", ["ubuntu26.04", "ubuntu-26.04"], "x86-64-v1", "2.43", "3.4.34", "1.3.15",
            "Ubuntu 26.04 LTS base package set",
            "https://wiki.ubuntu.com/Releases",
            "LTS release baseline recorded ahead of the final package set; verify during dataset review before relying on it.",
            verified=False,
        ),
        glibc_profile(
            "rhel8-x86_64", ["rhel8", "centos-stream8"], "x86-64-v1", "2.28", "3.4.25", "1.3.9",
            "RHEL 8 base package set",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/8.0_release_notes/index",
            "RHEL 8 compatible distributions share the glibc 2.28 ABI ceiling.",
        ),
        glibc_profile(
            "alma8-x86_64", ["alma8"], "x86-64-v1", "2.28", "3.4.25", "1.3.9",
            "AlmaLinux 8 base package set",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/8.0_release_notes/index",
            "Binary compatible with the RHEL 8 glibc ABI ceiling.",
        ),
        glibc_profile(
            "rhel9-x86_64", ["rhel9", "centos-stream9"], "x86-64-v2", "2.34", "3.4.30", "1.3.13",
            "RHEL 9 base package set",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.0_release_notes/index",
            "RHEL 9 x86-64 baseline is x86-64-v2.",
        ),
        glibc_profile(
            "alma9-x86_64", ["alma9"], "x86-64-v2", "2.34", "3.4.30", "1.3.13",
            "AlmaLinux 9 base package set",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.0_release_notes/index",
            "RHEL 9 x86-64 baseline is x86-64-v2.",
        ),
        glibc_profile(
            "rhel10-x86_64", ["rhel10"], "x86-64-v3", "2.39", "3.4.33", "1.3.15",
            "RHEL 10 base package set",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/10.0_release_notes/index",
            "RHEL 10 x86-64 baseline recorded as x86-64-v3; the ceilings stay provisional until the qualification job cross-checks them against a real RHEL 10 package set.",
            verified=False,
        ),
        glibc_profile(
            "alma10-x86_64", ["alma10"], "x86-64-v3", "2.39", "3.4.33", "1.3.15",
            "AlmaLinux 10 base package set",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/10.0_release_notes/index",
            "Recorded as RHEL 10-compatible; the ceilings stay provisional until the qualification job cross-checks them against a real AlmaLinux 10 package set.",
            verified=False,
        ),
        glibc_profile(
            "amazonlinux2-x86_64", ["al2", "amazonlinux2"], "x86-64-v1", "2.26", "3.4.25", "1.3.9",
            "Amazon Linux 2 base package set",
            "https://aws.amazon.com/amazon-linux-2/release-notes/",
            "AL2 glibc ABI ceiling.",
        ),
        glibc_profile(
            "amazonlinux2023-x86_64", ["al2023", "amazonlinux2023"], "x86-64-v1", "2.34", "3.4.30", "1.3.13",
            "Amazon Linux 2023 base package set",
            "https://aws.amazon.com/amazon-linux/2023/release-notes/",
            "AL2023 glibc ABI ceiling; the CPU baseline recorded as v1 is a modeling choice, so the profile stays provisional until the qualification job cross-checks it.",
            verified=False,
        ),
        musl_profile(
            "alpine-x86_64", ["alpine"], "x86-64-v1",
            "Alpine Linux stable x86_64 package set",
            "https://musl.libc.org/",
            "musl has no glibc symbol-version ABI; musl targets are evaluated by linkage/interpreter, not GLIBC_* versions.",
        ),
    ]
    inventories = load_inventories()
    available = {inventory["id"] for inventory in inventories}
    for profile in profiles:
        if not profile["provenance"]["verified"]:
            profile["provisional"] = True
        if profile["abi"]["kind"] != "glibc":
            continue
        profile["abi"]["provided_libraries"] = list(GLIBC_RUNTIME_LIBRARIES)
        cited = []
        ceiling = profile["abi"]["maximum_versions"]["GLIBC"]
        if f"glibc-{ceiling}" in available:
            cited.append(f"glibc-{ceiling}")
        if "libgcc-gcc-13" in available:
            cited.append("libgcc-gcc-13")
        profile["abi"]["inventories"] = cited
    return {
        "schema_version": SCHEMA,
        "dataset_version": DATASET_VERSION,
        "generated_at": GENERATED_AT,
        "symbol_inventories": inventories,
        "profiles": profiles,
    }


def main() -> None:
    out = Path(__file__).with_name("dataset.json")
    payload = json.dumps(build(), indent=2, sort_keys=True) + "\n"
    out.write_bytes(payload.encode("utf-8"))
    print(out)


if __name__ == "__main__":
    main()