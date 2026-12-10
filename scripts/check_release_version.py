"""Release-version gate: every published package and consumer instruction agrees.

The stale-registry defect this prevents was real: a release tagged without a
single cross-package check left crates.io one release behind GitHub/PyPI, while
PyPI's immutable wheel description embedded a README that still documented the
previous release and a nonexistent Action reference. Registries cannot correct
metadata in place, so the failure mode only disappears at the next release.

``Cargo.toml`` is the source of truth. Every release-bearing artifact that can
otherwise drift is checked against it: the three abigate workspace lockfiles,
the Python launcher, the npm root and platform packages, the Action's
consumer-facing version examples, and the README that both the crate and the
PyPI wheel embed at build time. The README check is
exact-match rather than a loose "version-like string" scan: a checkout whose
install examples or Action pin lag the manifest fails here instead of becoming
a registry page that is silently stale.

The script intentionally has no exception paths or partial-update mode. A
release is either consistent across all channels or it does not build.
"""

import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "dhjohan/abigate"

LOCKFILES = (
    "Cargo.lock",
    "fuzz/Cargo.lock",
    "spikes/perf-bench/Cargo.lock",
)


def read_text(path: Path) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def read_json(path: Path) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def readme_failures(readme: str, version: str) -> list[str]:
    failures = []
    requirements = {
        "crates.io install instruction": (
            f"cargo install abigate --version {version} --locked"
        ),
        "PyPI install instruction": f"uvx abigate@{version} --version",
        "npm install instruction": f"npx abigate@{version} --version",
        "GitHub Action reference": f"uses: {REPOSITORY}@v{version}",
        "container image instruction": f"ghcr.io/{REPOSITORY}:{version}",
    }
    for label, needle in requirements.items():
        count = readme.count(needle)
        if count != 1:
            failures.append(
                f"README.md: {label} must appear exactly once for {version}; "
                f"found {count}: {needle!r}"
            )

    action_input = f"uses: {REPOSITORY}@v{version}\n  with:\n    version: {version}"
    if readme.count(action_input) != 1:
        failures.append(
            "README.md: the Action example must pin the matching release tag "
            f"and required version input: {action_input!r}"
        )
    return failures


def action_failures(root: Path, version: str) -> list[str]:
    """The version examples users see when they misuse the Action must track it.

    ``action.yml`` describes the required ``version`` input with an example and
    ``action.sh`` prints the same example in its missing-input error. Neither is
    machine-consumed metadata, so a release bump can silently leave them one
    version behind - exactly the stale-instruction class this gate exists for.
    """
    failures = []
    for relative in ("action.yml", "action.sh"):
        text = read_text(root / relative)
        needle = f"e.g. {version}"
        count = text.count(needle)
        if count != 1:
            failures.append(
                f"{relative}: the version example {needle!r} must appear "
                f"exactly once; found {count}"
            )
    return failures


def lockfile_failures(path: Path, version: str) -> list[str]:
    try:
        with open(path, "rb") as handle:
            packages = tomllib.load(handle).get("package", [])
    except (OSError, tomllib.TOMLDecodeError) as error:
        return [f"{path.relative_to(ROOT).as_posix()}: cannot parse lockfile: {error}"]

    abigate = [entry for entry in packages if entry.get("name") == "abigate"]
    if len(abigate) != 1:
        return [
            f"{path.relative_to(ROOT).as_posix()}: expected exactly one abigate "
            f"lockfile entry, found {len(abigate)}"
        ]
    locked = abigate[0].get("version")
    if locked != version:
        return [
            f"{path.relative_to(ROOT).as_posix()}: abigate is {locked}, "
            f"expected {version}"
        ]
    return []


def collect_failures(root: Path) -> list[str]:
    failures = []
    try:
        with open(root / "Cargo.toml", "rb") as handle:
            manifest = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        return [f"Cargo.toml: cannot parse manifest: {error}"]

    version = manifest.get("package", {}).get("version")
    if not version:
        return ["Cargo.toml: package.version is missing"]
    print(f"release version source: Cargo.toml {version}")

    for relative in LOCKFILES:
        failures.extend(lockfile_failures(root / relative, version))

    python_init = read_text(root / "python" / "abigate" / "__init__.py")
    python_version = re.search(
        r'^__version__ = "([^"]+)"$', python_init, re.MULTILINE
    )
    if python_version is None:
        failures.append("python/abigate/__init__.py: __version__ is missing")
    elif python_version.group(1) != version:
        failures.append(
            f"python/abigate/__init__.py: __version__ is "
            f"{python_version.group(1)}, expected {version}"
        )

    npm_root = read_json(root / "npm" / "package.json")
    if npm_root.get("name") != "abigate":
        failures.append(f"npm/package.json: name is {npm_root.get('name')!r}")
    if npm_root.get("version") != version:
        failures.append(
            f"npm/package.json: version is {npm_root.get('version')!r}, "
            f"expected {version!r}"
        )

    optional = npm_root.get("optionalDependencies", {})
    for dependency, platform in (
        ("@abigate/linux-x64", "linux-x64"),
        ("@abigate/linux-aarch64", "linux-aarch64"),
    ):
        if optional.get(dependency) != version:
            failures.append(
                f"npm/package.json: optionalDependencies.{dependency} is "
                f"{optional.get(dependency)!r}, expected {version!r}"
            )
        platform_path = root / "npm" / "platform" / platform / "package.json"
        platform_manifest = read_json(platform_path)
        if platform_manifest.get("name") != dependency:
            failures.append(
                f"{platform_path.relative_to(root).as_posix()}: name is "
                f"{platform_manifest.get('name')!r}, expected {dependency!r}"
            )
        if platform_manifest.get("version") != version:
            failures.append(
                f"{platform_path.relative_to(root).as_posix()}: version is "
                f"{platform_manifest.get('version')!r}, expected {version!r}"
            )

    readme = read_text(root / "README.md")
    failures.extend(readme_failures(readme, version))
    failures.extend(action_failures(root, version))

    if not failures:
        print(
            "release version gate: crate, three lockfiles, Python, npm, "
            "Action examples, and README agree"
        )
    return failures


def main() -> int:
    failures = collect_failures(ROOT)
    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        print(
            "release metadata is inconsistent; update every release-bearing "
            "file in the same change",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())