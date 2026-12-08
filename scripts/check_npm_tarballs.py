"""Release packaging gate: the packed npm tarballs contain exactly what they must.

The defect this prevents was real: ``abigate@0.1.0-alpha.6`` was published on
npm from a hand-written archive that contained only ``package/package.json``
and ``package/bin/abigate.js``. npm had no README to render, so the registry
page for the root package shows no description, and registry metadata is
immutable - that page never got repaired and the defect only disappears in a
later version.

``npm pack`` always includes a package-root ``README.md`` when one exists,
which makes ``npm/README.md`` the build input the release pipeline refreshes
from the repository ``README.md`` before packing. This gate makes that staging
mandatory and checks the whole packing contract of the three tarballs the
``build-npm`` job produces, member by member:

- every member lives at or under ``package/`` (no absolute path, no ``..``) and
  is a regular file or a directory, never a link, device or FIFO;
- the root tarball is exactly ``package.json``, ``README.md`` and
  ``bin/abigate.js``, its README is non-empty and equals the repository
  ``README.md`` byte for byte once CRLF is normalized, and its manifest pins
  both platform ``optionalDependencies`` at the packed version;
- each platform tarball is exactly ``package.json``, ``README.md`` and
  ``bin/abigate``, and that binary carries an executable bit - a package
  packed on Windows, or from an archive written by hand, loses it.

The version and the three expected tarball names come from
``npm/package.json``, so a rehearsal cannot validate a stale or foreign set of
artifacts, and the comparison is against the repository README rather than a
"version-like string" scan: a checkout whose staged README lags fails here
instead of becoming a registry page that renders nothing.

The script intentionally has no exception paths or partial-update mode. The
packed packages either prove all of it or the release does not build.
"""

import json
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

ROOT_MEMBERS = frozenset({
    "package/package.json",
    "package/README.md",
    "package/bin/abigate.js",
})
PLATFORM_MEMBERS = frozenset({
    "package/package.json",
    "package/README.md",
    "package/bin/abigate",
})
PLATFORM_DEPENDENCIES = (
    "@abigate/linux-x64",
    "@abigate/linux-aarch64",
)


def read_json(path: Path) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def read_bytes(path: Path) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def normalize(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def member_failures(member: tarfile.TarInfo) -> list[str]:
    failures = []
    name = member.name
    if name.startswith(("/", "\\")) or (len(name) > 1 and name[1] == ":"):
        failures.append(f"absolute member name: {name}")
    if any(part == ".." for part in name.replace("\\", "/").split("/")):
        failures.append(f"member name escapes the package root: {name}")
    if not (member.isdir() or member.isreg()):
        failures.append(
            f"member is neither a regular file nor a directory: {name} "
            f"({member.type!r})"
        )
    if name != "package" and not name.startswith("package/"):
        failures.append(f"member is outside the package/ prefix: {name}")
    return failures


def readme_failures(
    label: str,
    archive: tarfile.TarFile,
    readme: tarfile.TarInfo | None,
    root: bool,
    repository_readme: bytes,
) -> list[str]:
    if readme is None or not readme.isreg():
        return []
    data = archive.extractfile(readme).read()
    if root:
        if not data:
            return [f"{label}: package/README.md is empty"]
        if normalize(data) != normalize(repository_readme):
            return [
                f"{label}: package/README.md is not the repository README.md"
            ]
    return []


def manifest_failures(
    label: str,
    archive: tarfile.TarFile,
    manifest: tarfile.TarInfo | None,
    root: bool,
    name: str,
    version: str,
) -> list[str]:
    if manifest is None or not manifest.isreg():
        return []
    try:
        packed = json.loads(archive.extractfile(manifest).read())
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        return [f"{label}: package/package.json is not valid JSON: {error}"]

    failures = []
    if packed.get("name") != name:
        failures.append(
            f"{label}: package/package.json name is {packed.get('name')!r}, "
            f"expected {name!r}"
        )
    if packed.get("version") != version:
        failures.append(
            f"{label}: package/package.json version is "
            f"{packed.get('version')!r}, expected {version!r}"
        )
    if root:
        optional = packed.get("optionalDependencies", {})
        for dependency in PLATFORM_DEPENDENCIES:
            pinned = optional.get(dependency)
            if pinned != version:
                failures.append(
                    f"{label}: package/package.json optionalDependencies."
                    f"{dependency} is {pinned!r}, expected {version!r}"
                )
    return failures


def binary_failures(
    label: str, binary: tarfile.TarInfo | None
) -> list[str]:
    if binary is None or not binary.isreg():
        return []
    if binary.mode & 0o111 == 0:
        return [
            f"{label}: package/bin/abigate is not executable "
            f"(mode {binary.mode:04o})"
        ]
    return []


def tarball_failures(
    path: Path,
    expected: frozenset[str],
    root: bool,
    name: str,
    version: str,
    repository_readme: bytes,
) -> list[str]:
    label = path.name
    try:
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
            failures = []
            for member in members:
                failures.extend(
                    f"{label}: {failure}"
                    for failure in member_failures(member)
                )
            names = {member.name for member in members}
            for missing in sorted(expected - names):
                failures.append(f"{label}: required member missing: {missing}")
            for extra in sorted(names - expected):
                failures.append(f"{label}: unexpected member: {extra}")
            entries = {member.name: member for member in members}
            failures.extend(
                readme_failures(
                    label,
                    archive,
                    entries.get("package/README.md"),
                    root,
                    repository_readme,
                )
            )
            failures.extend(
                manifest_failures(
                    label,
                    archive,
                    entries.get("package/package.json"),
                    root,
                    name,
                    version,
                )
            )
            if not root:
                failures.extend(
                    binary_failures(
                        label, entries.get("package/bin/abigate")
                    )
                )
    except (tarfile.TarError, OSError) as error:
        return [f"{label}: cannot read packed tarball: {error}"]
    return failures


def collect_failures(dist: Path) -> list[str]:
    failures = []
    try:
        manifest = read_json(ROOT / "npm" / "package.json")
    except (OSError, json.JSONDecodeError) as error:
        return [f"npm/package.json: cannot read manifest: {error}"]

    version = manifest.get("version")
    if not version:
        return ["npm/package.json: version is missing"]
    print(f"npm package version: {version}")

    tarballs = {
        dist / f"abigate-{version}.tgz": ("abigate", ROOT_MEMBERS, True),
        dist / f"abigate-linux-x64-{version}.tgz": (
            "@abigate/linux-x64",
            PLATFORM_MEMBERS,
            False,
        ),
        dist / f"abigate-linux-aarch64-{version}.tgz": (
            "@abigate/linux-aarch64",
            PLATFORM_MEMBERS,
            False,
        ),
    }

    for path in tarballs:
        if not path.is_file():
            failures.append(f"missing packed tarball: {path}")

    try:
        repository_readme = read_bytes(ROOT / "README.md")
    except OSError as error:
        failures.append(f"README.md: cannot read repository README: {error}")
        repository_readme = b""

    for path, (name, expected, root) in tarballs.items():
        if path.is_file():
            failures.extend(
                tarball_failures(
                    path, expected, root, name, version, repository_readme
                )
            )

    for path in sorted(dist.glob("abigate*.tgz")):
        if path not in tarballs:
            failures.append(f"unexpected packed tarball: {path}")

    if not failures:
        print(
            f"npm tarball gate: {len(tarballs)} tarballs; the root package "
            "ships the repository README byte for byte, each platform package "
            f"ships an executable bin/abigate, and every manifest agrees on "
            f"{version}"
        )
    return failures


def main() -> int:
    dist = Path(sys.argv[1] if len(sys.argv) > 1 else "dist")
    failures = collect_failures(dist)
    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        print(
            "packed npm tarballs drifted from the contract in "
            "scripts/check_npm_tarballs.py; stage the repository README, "
            "stage the platform binaries, and repack",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())