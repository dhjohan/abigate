"""TOML parity gate: the policy parser must agree with Python's tomllib.

abigate parses ``.abigate.toml`` with a hand-rolled TOML 1.0 grammar subset
(``src/policy.rs``). This script proves the subset is a *true* subset rather
than a divergent dialect:

* every accepted policy fixture must produce the same structure under the
  Rust parser and under ``tomllib`` plus the policy schema mapping below;
* every rejected policy fixture must be rejected by the Rust parser (exit 2).

Requires Python 3.11+ for ``tomllib``; the gate fails loudly when it is
missing rather than silently skipping the differential.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover - depends on the interpreter
    print(
        "policy parity gate needs Python 3.11+ for tomllib; "
        "this interpreter is " + sys.version.split()[0],
        file=sys.stderr,
    )
    sys.exit(1)

ROOT = Path(__file__).resolve().parents[1]
CARGO = shutil.which("cargo") or "cargo"
POLICY_FIXTURES = ROOT / "fixtures" / "phase9"

ACCEPTED_KEYS = (
    "targets",
    "allow_incomplete",
    "require_static",
    "format",
    "waiver",
    "acknowledged_incomplete",
)
WAIVER_KEYS = (
    "id",
    "rule",
    "reason",
    "artifact",
    "object",
    "symbol",
    "feature",
    "targets",
)
ACKNOWLEDGMENT_KEYS = ("id", "rule", "reason", "artifact", "object", "function")


def dump_command(path):
    candidate = ROOT / "target" / "debug" / ("abigate.exe" if os.name == "nt" else "abigate")
    if candidate.exists():
        return [str(candidate), "__policy-dump", str(path)]
    return [CARGO, "run", "--quiet", "--offline", "--", "__policy-dump", str(path)]


def rust_dump(path):
    result = subprocess.run(
        dump_command(path),
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    return result.returncode, result.stdout, result.stderr


def fail(message):
    print(f"policy parity gate: {message}", file=sys.stderr)
    return 1


def accepted_policy_files():
    return sorted(
        path
        for path in POLICY_FIXTURES.rglob("*.toml")
        if "invalid" not in path.parts
    )


def invalid_policy_files():
    directory = POLICY_FIXTURES / "invalid"
    if not directory.is_dir():
        return []
    return sorted(path for path in directory.rglob("*") if path.suffix == ".toml")


def tomllib_structure(data):
    """Mirror the Rust schema mapping over a tomllib-parsed document."""
    unknown = sorted(set(data) - set(ACCEPTED_KEYS))
    if unknown:
        raise ValueError("unknown policy keys: " + ", ".join(unknown))

    structure = {
        "defaults": {
            "targets": [],
            "allow_incomplete": False,
            "require_static": False,
            "format": None,
        },
        "waivers": [],
        "acknowledgments": [],
    }

    def string_array(value, where):
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"{where} must be an array of strings")
        return value

    if "targets" in data:
        structure["defaults"]["targets"] = string_array(data["targets"], "targets")
    if "allow_incomplete" in data:
        structure["defaults"]["allow_incomplete"] = bool(data["allow_incomplete"])
    if "require_static" in data:
        structure["defaults"]["require_static"] = bool(data["require_static"])
    if "format" in data:
        structure["defaults"]["format"] = str(data["format"])
    for entry in data.get("waiver", []):
        unknown_keys = sorted(set(entry) - set(WAIVER_KEYS))
        if unknown_keys:
            raise ValueError("unknown waiver keys: " + ", ".join(unknown_keys))
        mapped = {key: None for key in WAIVER_KEYS}
        mapped.update(entry)
        structure["waivers"].append(mapped)
    for entry in data.get("acknowledged_incomplete", []):
        unknown_keys = sorted(set(entry) - set(ACKNOWLEDGMENT_KEYS))
        if unknown_keys:
            raise ValueError("unknown acknowledgment keys: " + ", ".join(unknown_keys))
        # The Rust dump drops `rule` after validating it identifies
        # UNKNOWN_DISPATCH, so the mirrored output has the same five keys.
        mapped = {
            "id": None,
            "reason": None,
            "artifact": None,
            "object": None,
            "function": None,
        }
        mapped.update(entry)
        mapped.pop("rule", None)
        structure["acknowledgments"].append(mapped)
    return structure


def compare_accepted(path):
    code, stdout, stderr = rust_dump(path)
    if code != 0:
        return fail(f"accepted policy {path} was rejected by the Rust parser: {stderr.strip()}")
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except tomllib.TOMLDecodeError as error:
        return fail(f"tomllib rejects {path} but the Rust parser accepted it: {error}")
    try:
        expected = tomllib_structure(data)
    except ValueError as error:
        return fail(f"tomllib structure mapping failed for {path}: {error}")
    actual = json.loads(stdout)
    actual_defaults = actual.pop("defaults")
    expected_defaults = expected.pop("defaults")
    actual.pop("path", None)
    actual.pop("sha256", None)
    if actual != expected or actual_defaults != expected_defaults:
        return fail(
            f"policy {path} parses differently under tomllib:\n"
            f"  rust:    {json.dumps(actual, sort_keys=True)}\n"
            f"  tomllib: {json.dumps(expected, sort_keys=True)}"
        )
    print(f"policy parity: {path.relative_to(ROOT)} matches tomllib")
    return 0


def verify_rejected(path):
    code, _stdout, stderr = rust_dump(path)
    if code != 2:
        return fail(f"invalid policy {path} was not rejected (exit {code}): {stderr.strip()}")
    try:
        with open(path, "rb") as handle:
            tomllib.load(handle)
    except tomllib.TOMLDecodeError:
        print(f"policy parity: {path.relative_to(ROOT)} rejected by both parsers (grammar)")
        return 0
    print(
        f"policy parity: {path.relative_to(ROOT)} rejected as a policy-schema error, "
        "valid TOML for tomllib"
    )
    return 0


def main():
    status = 0
    accepted = accepted_policy_files()
    if not accepted:
        status = fail("no accepted policy fixtures found under fixtures/phase9")
    for path in accepted:
        status = compare_accepted(path) or status
    for path in invalid_policy_files():
        status = verify_rejected(path) or status
    if status == 0:
        print(
            f"policy parity gate: {len(accepted)} accepted and "
            f"{len(invalid_policy_files())} rejected policies verified"
        )
    return status


if __name__ == "__main__":
    sys.exit(main())