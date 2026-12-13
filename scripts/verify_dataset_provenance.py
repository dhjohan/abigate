"""Dataset provenance gate: every target profile is verified or explicitly provisional.

The embedded dataset drives every verdict abigate produces, so a value that
cannot be cited is an unmarked unknown. This gate enforces the rule the
generator implements (``data/targets/build_dataset.py``): every profile carries
a provenance block naming its source, source URL, method, and verification
state, and every profile that is not verified is marked provisional so the
evaluator forces INCOMPLETE for it instead of silently trusting the numbers.

It runs after the reproducibility gate in ``scripts/check.py``, so it validates
the regenerated canonical dataset rather than a stale working copy.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "targets" / "dataset.json"

REQUIRED_PROVENANCE = ("source", "source_url", "method", "verified", "captured_at")

GLIBC_RUNTIME_LIBRARIES = {
    "libc.so.6",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libgcc_s.so.1",
}


def is_sha256(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def check_inventories(dataset):
    inventories = dataset.get("symbol_inventories", [])
    if not isinstance(inventories, list):
        return None, "symbol_inventories must be an array"
    by_id = {}
    symbols_total = 0
    for inventory in inventories:
        if not isinstance(inventory, dict):
            return None, "inventory entries must be objects"
        inventory_id = inventory.get("id")
        if not isinstance(inventory_id, str) or not inventory_id:
            return None, "every inventory needs a non-empty id"
        if inventory_id in by_id:
            return None, f"duplicate inventory id {inventory_id}"
        for key in ("source_url", "method"):
            if not isinstance(inventory.get(key), str) or not inventory[key]:
                return None, f"inventory {inventory_id} is missing {key}"
        if not is_sha256(inventory.get("tarball_sha256")):
            return None, f"inventory {inventory_id} must record a lowercase hex sha256"
        libraries = inventory.get("libraries")
        if not isinstance(libraries, dict) or not libraries:
            return None, f"inventory {inventory_id} lists no libraries"
        for soname, library in libraries.items():
            if not soname or "/" in soname:
                return None, f"inventory {inventory_id} has an invalid SONAME {soname!r}"
            if not isinstance(library, dict):
                return None, f"inventory {inventory_id} library {soname} must be an object"
            if not isinstance(library.get("namespace"), str) or not library["namespace"]:
                return None, f"inventory {inventory_id} has an empty namespace for {soname}"
            symbols = library.get("symbols")
            if not isinstance(symbols, list) or not symbols:
                return None, f"inventory {inventory_id} lists no symbols for {soname}"
            if len(set(symbols)) != len(symbols):
                return None, f"inventory {inventory_id} repeats a symbol for {soname}"
            symbols_total += len(symbols)
        by_id[inventory_id] = inventory
    return (by_id, symbols_total), None


def check_profile_runtime(profile, inventories):
    profile_id = profile["id"]
    abi = profile.get("abi")
    if not isinstance(abi, dict):
        return f"profile {profile_id} has no abi object"
    libraries = abi.get("provided_libraries", [])
    inventories_cited = abi.get("inventories", [])
    for field in ("provided_libraries", "inventories"):
        values = abi.get(field, [])
        if not isinstance(values, list) or len(set(values)) != len(values):
            return f"profile {profile_id} {field} must be a duplicate-free array"
    if abi.get("kind") != "glibc":
        if libraries or inventories_cited:
            return f"profile {profile_id} is not glibc but declares runtime libraries or inventories"
        return None
    for library in libraries:
        if library not in GLIBC_RUNTIME_LIBRARIES:
            return f"profile {profile_id} provides {library}, outside the modeled glibc runtime set"
    provided_versions = abi.get("provided_symbol_versions", {})
    for inventory_id in inventories_cited:
        inventory = inventories.get(inventory_id)
        if inventory is None:
            return f"profile {profile_id} cites unknown inventory {inventory_id}"
        for soname, library in inventory["libraries"].items():
            if soname not in libraries:
                return (
                    f"profile {profile_id} cites {inventory_id} for {soname} "
                    "but does not declare it as provided"
                )
            versions = (
                provided_versions.get(soname, {}).get(library["namespace"], [])
            )
            for token in library["symbols"]:
                _, _, raw_version = token.rpartition("@")
                prefix = f"{library['namespace']}_"
                if not raw_version.startswith(prefix):
                    return f"inventory {inventory_id} token {token} lacks the {prefix} prefix"
                if raw_version[len(prefix):] not in versions:
                    return (
                        f"inventory {inventory_id} claims {token} for {soname}, "
                        f"which profile {profile_id} does not provide"
                    )
    return None


def fail(message):
    print(f"dataset provenance gate: {message}", file=sys.stderr)
    return 1


def main():
    try:
        raw = DATASET.read_bytes()
    except OSError as error:
        return fail(f"cannot read {DATASET}: {error}")
    try:
        dataset = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        return fail(f"{DATASET} is not valid UTF-8 JSON: {error}")

    if not isinstance(dataset, dict):
        return fail("dataset top level must be an object")
    version = dataset.get("dataset_version")
    if not isinstance(version, str) or not version:
        return fail("dataset_version must be a non-empty string")
    profiles = dataset.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        return fail("dataset must carry a non-empty profiles array")

    inventory_result, inventory_error = check_inventories(dataset)
    if inventory_result is None:
        return fail(inventory_error)
    inventories, symbols_total = inventory_result
    for profile in profiles:
        if isinstance(profile, dict) and profile.get("id"):
            error = check_profile_runtime(profile, inventories)
            if error:
                return fail(error)

    verified = 0
    provisional = 0
    rows = []
    for profile in profiles:
        if not isinstance(profile, dict):
            return fail(f"profile entries must be objects, got {type(profile).__name__}")
        profile_id = profile.get("id")
        if not isinstance(profile_id, str) or not profile_id:
            return fail(f"every profile needs a string id, got {profile_id!r}")
        provenance = profile.get("provenance")
        if not isinstance(provenance, dict):
            return fail(f"profile {profile_id} is missing its provenance block")
        for key in REQUIRED_PROVENANCE:
            if key not in provenance:
                return fail(f"profile {profile_id} provenance is missing {key!r}")
        for key in ("source", "source_url", "method", "captured_at"):
            value = provenance[key]
            if not isinstance(value, str) or not value:
                return fail(f"profile {profile_id} provenance {key} must be a non-empty string")
        if not isinstance(provenance["verified"], bool):
            return fail(f"profile {profile_id} provenance verified must be a boolean")

        is_provisional = profile.get("provisional", False) is True
        if provenance["verified"]:
            if is_provisional:
                return fail(
                    f"profile {profile_id} is both verified and provisional; "
                    "a verified profile must not stay provisional"
                )
            verified += 1
        else:
            if not is_provisional:
                return fail(
                    f"profile {profile_id} is unverified but not marked provisional; "
                    "an uncited ABI ceiling must not be silently trusted"
                )
            provisional += 1
        rows.append((profile_id, "verified" if provenance["verified"] else "provisional"))

    for profile_id, state in sorted(rows):
        print(f"dataset provenance: {profile_id} {state}")
    print(
        f"dataset provenance gate: {len(profiles)} profiles, "
        f"{verified} verified, {provisional} provisional"
    )
    print(
        f"dataset runtime model: {len(inventories)} symbol inventories, "
        f"{symbols_total} cited symbol tokens"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())