"""GitHub Action pinning gate: third-party actions are referenced by commit SHA.

A tag or branch reference (`@v4`, `@stable`, `@master`) is mutable: the
workflow that ran yesterday is not the workflow that runs today, which is the
supply-chain exposure this repository cannot accept for a release gate. This
gate parses the workflow files, requires every third-party `uses:` reference
to be an `owner/repo@<40-hex-sha>` form with a version comment, and requires
the SHA to be on the committed allowlist below, so every pin is a reviewed,
visible decision.

Rotation procedure: resolve the new commit for the wanted tag or branch (for
example `git ls-remote https://github.com/actions/checkout refs/tags/v4`),
update the workflow reference and this allowlist together in one commit, and
record why in the commit message. See `docs/ci.md`.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = (
    ROOT / ".github" / "workflows" / "ci.yml",
    ROOT / ".github" / "workflows" / "nightly.yml",
    ROOT / ".github" / "workflows" / "release.yml",
    ROOT / ".github" / "workflows" / "release-rehearsal.yml",
    ROOT / ".github" / "workflows" / "verify-release.yml",
    ROOT / ".github" / "workflows" / "case-studies.yml",
)

ALLOWED_PINS = {
    "actions/checkout@11d5960a326750d5838078e36cf38b85af677262": "v4.4.0",
    "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02": "v4",
    "actions/github-script@f28e40c7f34bde8b3046d885e986cb6290c5673b": "v7",
    "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8": "v4.2.2",
    "dtolnay/rust-toolchain@39008827e6b4319a349e9a42dfc90579dd25f1ca": "stable",
    "dtolnay/rust-toolchain@df2a88e9fe4098bad09cb42c3dec7187f15861fc": "master",

}

SHA = re.compile(r"^[0-9a-f]{40}$")
USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)(?:\s+(#.*))?$")


def fail(message):
    print(f"action pin gate: {message}", file=sys.stderr)
    return 1


def main():
    pins = 0
    for workflow in WORKFLOWS:
        try:
            text = workflow.read_text(encoding="utf-8")
        except OSError as error:
            return fail(f"cannot read {workflow}: {error}")
        for number, line in enumerate(text.splitlines(), 1):
            match = USES_LINE.match(line)
            if not match:
                continue
            reference, comment = match.group(1), match.group(2)
            if reference.startswith("./"):
                fail(f"{workflow.name}:{number}: local action {reference} is not pinned")
                return 1
            if "@" not in reference:
                return fail(
                    f"{workflow.name}:{number}: {reference!r} has no version reference"
                )
            slug, _, version = reference.partition("@")
            if not SHA.match(version):
                return fail(
                    f"{workflow.name}:{number}: {slug} is referenced as {version!r}; "
                    "pin third-party actions to a 40-hex commit SHA"
                )
            if not comment or not comment.strip("# "):
                return fail(
                    f"{workflow.name}:{number}: {slug}@{version} carries no version "
                    "comment; record the semantic version the SHA resolves to"
                )
            expected_version = ALLOWED_PINS.get(reference)
            if expected_version is None:
                return fail(
                    f"{workflow.name}:{number}: {reference} is not on the committed "
                    "allowlist; add it to scripts/check_action_pins.py with the reason"
                )
            if expected_version not in comment:
                return fail(
                    f"{workflow.name}:{number}: {reference} is commented {comment!r} "
                    f"but the allowlist records {expected_version!r}"
                )
            pins += 1

    if pins == 0:
        return fail("no action references found; the workflow set changed shape")

    print(f"action pin gate: {pins} action references pinned to allowlisted commit SHAs")
    return 0


if __name__ == "__main__":
    sys.exit(main())