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
    return 0


if __name__ == "__main__":
    sys.exit(main())