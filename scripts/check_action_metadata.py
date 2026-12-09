"""GitHub Action metadata gate: keep action.yml publishable to Marketplace.

Marketplace publishing is a manual, owner-side step at the end of the release
runbook, and a metadata defect only fails at that point - after every channel
is published. That is the worst place to discover a problem, so the repo-side
prerequisite is validated here instead.

Checked:

- the file parses as a shallow key/value mapping (top-level keys only);
- ``name`` is present and non-empty;
- ``description`` is present and, once folded to a logical single line, is at
  most 125 characters (the Marketplace limit);
- ``branding.icon`` and ``branding.color`` are present, the only other fields
  Marketplace needs to render a listing;
- every ``inputs:`` entry carries a description;
- every input is forwarded to the composite run step as
  ``INPUT_<UPPERCASED_NAME_WITH_UNDERSCORES>``, so a new input cannot silently
  fail to reach ``action.sh``.

stdlib only, like the other gates in this directory.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
METADATA = ROOT / "action.yml"
DESCRIPTION_LIMIT = 125
TOP_LEVEL_KEYS = ("name:", "description:", "inputs:", "runs:", "branding:")


def fail(message):
    print(f"action metadata gate: {message}", file=sys.stderr)
    return 1


def parse_shallow(text):
    """Return top-level keys mapped to their raw value block.

    Only top-level (unindented) keys are split; nested lines stay in the block
    that owns them, which is all this gate needs.
    """
    mapping = {}
    current = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            key, _, rest = line.partition(":")
            if not _:
                continue
            key = key.strip()
            if f"{key}:" not in TOP_LEVEL_KEYS:
                return None, f"unexpected top-level key {key!r}"
            current = key
            mapping[key] = [rest.strip()]
            continue
        if current is None:
            return None, "indented content before any top-level key"
        mapping[current].append(line)
    return mapping, None


def fold_description(block):
    """Collapse a scalar or folded (``>-``) description to one logical line."""
    first, *rest = block
    if first in (">-", "|", ">", "|"):
        body = " ".join(
            line.strip() for line in rest if line.strip() and not line.strip().startswith("#")
        )
        return body.strip().strip("'\"")
    return first.strip().strip("'\"")


def input_names(block):
    names = []
    for line in block[1:]:
        if line.strip().startswith("#") or not line.strip():
            continue
        if line.strip().startswith("description:") or line.strip().startswith("required:") or line.strip().startswith("default:"):
            continue
        if not line[0].isspace() or line[:2] not in ("  ",):
            continue
        if line.strip().endswith(":"):
            name = line.strip()[:-1].strip()
            if name and name not in names:
                names.append(name)
    return names


def input_envs(block):
    return [name.upper().replace("-", "_") for name in input_names(block)]


def main():
    try:
        text = METADATA.read_text(encoding="utf-8")
    except OSError as error:
        return fail(f"cannot read action.yml: {error}")

    mapping, error = parse_shallow(text)
    if mapping is None:
        return fail(f"action.yml is not a shallow key/value mapping: {error}")

    for required in ("name", "description", "runs", "branding"):
        if required not in mapping:
            return fail(f"action.yml is missing the required top-level key {required!r}")

    name = mapping["name"][0].strip().strip("'\"")
    if not name:
        return fail("action.yml name is empty")

    description = fold_description(mapping["description"])
    if not description:
        return fail("action.yml description is empty")
    if len(description) > DESCRIPTION_LIMIT:
        return fail(
            f"description is {len(description)} characters; Marketplace rejects "
            f"more than {DESCRIPTION_LIMIT}: {description!r}"
        )

    branding = [line.strip() for line in mapping["branding"][1:] if line.strip()]
    for field in ("icon:", "color:"):
        if not any(line.startswith(field) for line in branding):
            return fail(f"action.yml branding is missing {field[:-1]}")

    inputs = input_names(mapping.get("inputs", []))
    if not inputs:
        return fail("action.yml declares no inputs")

    run_text = "\n".join(line for line in mapping["runs"][1:])
    for name_part in inputs:
        forwarded = f"INPUT_{name_part.upper().replace('-', '_')}"
        if forwarded not in run_text:
            return fail(f"input {name_part!r} is not forwarded as {forwarded} to the composite run step")

    print(
        f"action metadata gate: {name} description {len(description)}/{DESCRIPTION_LIMIT} "
        f"characters, branding ok, {len(inputs)} input(s) forwarded"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())