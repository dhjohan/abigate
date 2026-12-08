#!/usr/bin/env python3
"""Real-toolchain qualification gate: compare abigate verdicts with facts.

This is the *comparison half* of the Phase 10 Workstream D qualification matrix.
``fixtures/phase10/qualification/build.sh`` builds the corpus with a real
compiler (the build half needs Linux and runs on the CI job); this script runs
the compiled abigate over every built artifact and diffs the result against the
hand-authored ``expectations.json``.

Every expectation in that file was derived from a toolchain or dataset fact (a
``-march`` flag, a linked libc/libstdc++, a GNU property, a dataset ceiling),
never from abigate output. A mismatch indicts the product or the dataset, which
is what makes this a gate instead of a rubber stamp:

* the process exit code must equal the verdict's strict exit code
  (``PASS`` 0, ``FAIL`` 1, ``INCOMPLETE`` 2, per ``docs/phase-0/output-contract.md``);
* the report verdict must equal the expected verdict, or be one of
  ``verdict_any_of`` when the fact is drift-tolerant;
* required rule ids must be present and forbidden rule ids absent — every entry
  that exercises an *unprovable* dispatch idiom forbids ``abigate.safe-dispatched``,
  because abigate must never claim a dispatch guard it cannot prove. Entries that
  exercise the Phase 12 bounded proof instead assert the opposite invariant:
  ``guarded_dispatch_nonstartup_v2`` accepts only ``PASS`` or ``FAIL`` and
  ``guarded_dispatch_nonstartup_v3`` accepts only ``PASS``, where a ``PASS`` is
  reachable only when a proof was actually made, while both forbid the startup
  classification and any unguarded AVX2 use. An entry that claims a proof therefore
  has to have earned it;
* optional structural checks: a finding field (for example a
  ``requirement.namespace`` of ``GLIBCXX`` instead of a pinned version that would
  drift with the runner image) and ``coverage.functions_recovered``.

Exit codes: 0 when every check passed, 1 when any check failed, 2 when the
corpus is not built (or the inputs are unusable) so the gate fails closed
instead of silently skipping. No network access; deterministic output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

EXPECTATION_SCHEMA = "abigate.qualification/0.1.0"
PROVENANCE_SCHEMA = "abigate.qualification-provenance/0.1.0"
EXIT_FOR_VERDICT = {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}
NOT_BUILT_MESSAGE = (
    "fixtures are not built; qualification runs on the Linux CI job or WSL, "
    "not on a Windows checkout"
)
REQUIRED_TOOLS = ("gcc", "g++", "rustc", "musl-gcc")
VIOLATION_RULE_IDS_FALLBACK = (
    "abigate.declared-isa-unsupported",
    "abigate.unguarded-isa",
    "abigate.startup-isa-unsupported",
    "abigate.missing-symbol-version",
    "abigate.linkage-policy-violation",
    "abigate.glibc-private-symbol",
    "abigate.package-tag-mismatch",
)
RULE_ID_KEYS = ("require_findings", "forbid_findings")


class Gate:
    """Deterministic check accounting with one line per check."""

    def __init__(self) -> None:
        self.checks = 0
        self.failures = 0

    def record(self, name: str, label: str, ok: bool, detail: str = "") -> bool:
        self.checks += 1
        if ok:
            suffix = f" ({detail})" if detail else ""
            print(f"qualification: {name}: {label} ok{suffix}")
            return True
        self.failures += 1
        print(f"qualification: {name}: {label} FAIL {detail}")
        return False

    def fail(self, name: str, label: str, detail: str) -> bool:
        return self.record(name, label, False, detail)

    @property
    def status(self) -> int:
        return 1 if self.failures else 0


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def dotted(source: Any, path: str) -> Any:
    """Resolve a dotted field path (``requirement.namespace``) or return None."""
    current = source
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def violation_rule_ids(document: dict) -> tuple[str, ...]:
    declared = document.get("violation_rule_ids")
    if isinstance(declared, list) and all(isinstance(item, str) for item in declared):
        return tuple(declared)
    return VIOLATION_RULE_IDS_FALLBACK


def load_json(path: Path, label: str, gate: Gate) -> dict | None:
    if not path.is_file():
        gate.fail("gate", f"{label} present", str(path))
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        gate.fail("gate", f"{label} parses", f"{path}: {error}")
        return None
    if not isinstance(payload, dict):
        gate.fail("gate", f"{label} is an object", f"{path}: {type(payload).__name__}")
        return None
    return payload


def run_abigate(binary: Path, artifact: Path, targets: list[str], flags: list[str]):
    command = [
        str(binary),
        "check",
        str(artifact),
        "--target",
        ",".join(targets),
        "--format",
        "json",
        *flags,
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=180, check=False
        )
    except subprocess.TimeoutExpired:
        return None, "", f"abigate timed out after 180 s: {' '.join(command)}"
    except OSError as error:
        return None, "", f"could not run abigate ({error}): {' '.join(command)}"
    return completed.returncode, completed.stdout, completed.stderr


def expected_exit_codes(expect: dict) -> list[int]:
    if "exit_code" in expect:
        return [int(expect["exit_code"])]
    allowed = expect.get("verdict_any_of") or [expect.get("verdict")]
    codes = []
    for verdict in allowed:
        if verdict not in EXIT_FOR_VERDICT:
            continue
        code = EXIT_FOR_VERDICT[verdict]
        if code not in codes:
            codes.append(code)
    return codes


def check_provenance(built_dir: Path, document: dict, gate: Gate) -> dict[str, dict]:
    path = built_dir / "provenance.json"
    name = "provenance"
    if not path.is_file():
        gate.fail(name, "provenance.json present", NOT_BUILT_MESSAGE)
        return {}
    provenance = load_json(path, "provenance", gate)
    if provenance is None:
        return {}
    gate.record(
        name,
        "provenance schema",
        provenance.get("schema") == PROVENANCE_SCHEMA,
        f"schema={provenance.get('schema')!r}",
    )
    toolchain = provenance.get("toolchain")
    if not isinstance(toolchain, dict):
        gate.fail(name, "provenance toolchain", f"expected an object, got {type(toolchain).__name__}")
        toolchain = {}
    for tool in REQUIRED_TOOLS:
        version = toolchain.get(tool)
        gate.record(
            name,
            f"toolchain {tool} recorded",
            isinstance(version, str) and version.strip() != "",
            f"{version!r}",
        )
    fixtures = provenance.get("fixtures")
    if not isinstance(fixtures, list):
        gate.fail(name, "provenance fixtures list", f"expected a list, got {type(fixtures).__name__}")
        return {}
    records: dict[str, dict] = {}
    for entry in fixtures:
        if isinstance(entry, dict) and isinstance(entry.get("artifact"), str):
            records[entry["artifact"]] = entry
    for expectation in document.get("expectations", []):
        artifact = expectation.get("artifact")
        if not isinstance(artifact, str):
            continue
        record = records.get(artifact)
        if record is None:
            gate.fail(name, f"provenance record for {artifact}", "no record in provenance.json")
            continue
        for key in ("flags", "source_sha256", "sha256"):
            gate.record(
                name,
                f"{artifact}.{key} recorded",
                isinstance(record.get(key), str) and record[key].strip() != "",
                f"{record.get(key)!r}",
            )
        built = built_dir / artifact
        if built.is_file():
            observed = sha256_file(built)
            gate.record(
                name,
                f"{artifact} sha256 matches provenance",
                record.get("sha256") == observed,
                f"provenance={str(record.get('sha256'))[:12]} built={observed[:12]}",
            )
    return records


def validate_entry(entry: Any, index: int, sources_dir: Path, gate: Gate, schema_tools: dict) -> dict | None:
    name = f"entry[{index}]"
    if not isinstance(entry, dict):
        gate.fail(name, "expectation is an object", f"{type(entry).__name__}")
        return None
    label = entry.get("name") or name
    for key in ("artifact", "source", "targets", "expect"):
        if key not in entry:
            gate.fail(label, f"entry has {key}", f"missing key {key}")
            return None
    if not isinstance(entry["targets"], list) or not entry["targets"]:
        gate.fail(label, "entry targets", f"expected a non-empty list, got {entry['targets']!r}")
        return None
    for target in entry["targets"]:
        if not isinstance(target, str) or target.strip() == "":
            gate.fail(label, "entry target ids", f"invalid target {target!r}")
            return None
    expect = entry["expect"]
    if not isinstance(expect, dict):
        gate.fail(label, "entry expect", f"expected an object, got {type(expect).__name__}")
        return None
    if "verdict" not in expect and "verdict_any_of" not in expect:
        gate.fail(label, "entry expects a verdict", "neither verdict nor verdict_any_of")
        return None
    for key in ("verdict",):
        if key in expect and expect[key] not in EXIT_FOR_VERDICT:
            gate.fail(label, "entry verdict", f"unknown verdict {expect[key]!r}")
            return None
    if "verdict_any_of" in expect:
        allowed = expect["verdict_any_of"]
        if not isinstance(allowed, list) or not allowed:
            gate.fail(label, "entry verdict_any_of", f"expected a non-empty list, got {allowed!r}")
            return None
        for verdict in allowed:
            if verdict not in EXIT_FOR_VERDICT:
                gate.fail(label, "entry verdict_any_of", f"unknown verdict {verdict!r}")
                return None
    if not expected_exit_codes(expect):
        gate.fail(label, "entry exit code", "no expected exit code could be derived")
        return None
    for key in RULE_ID_KEYS:
        value = expect.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            gate.fail(label, f"entry {key}", f"expected a list of rule ids, got {value!r}")
            return None
    for key in ("min_functions_recovered",):
        if key in expect and not isinstance(expect[key], int):
            gate.fail(label, f"entry {key}", f"expected an integer, got {expect[key]!r}")
            return None
    for item in expect.get("require_finding_field", []):
        if not isinstance(item, dict) or "id" not in item or "field" not in item:
            gate.fail(label, "entry require_finding_field", f"malformed {item!r}")
            return None
    for value in list(expect.get("forbid_findings", [])) + [
        item for pair in expect.get("require_finding_field", []) for item in [pair.get("id")]
    ]:
        if isinstance(value, str) and value not in schema_tools.get("rule_ids", []):
            gate.fail(label, "entry rule id", f"unknown rule id {value!r}")
            return None
    source = sources_dir / entry["source"]
    if not source.is_file():
        gate.fail(label, "entry source exists", f"{source} is missing under {sources_dir}")
        return None
    return entry


def check_entry(entry: dict, built_dir: Path, binary: Path, gate: Gate) -> None:
    name = entry["name"]
    artifact = built_dir / entry["artifact"]
    if not artifact.is_file():
        gate.fail(name, "built artifact", NOT_BUILT_MESSAGE)
        return
    expect = entry["expect"]
    flags = [str(flag) for flag in entry.get("flags", [])]
    code, stdout, stderr = run_abigate(binary, artifact, entry["targets"], flags)
    if code is None:
        gate.fail(name, "abigate runs", stderr)
        return
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError as error:
        gate.fail(name, "report is JSON", f"{error}: {stdout[:200]!r} stderr={stderr[:200]!r}")
        return

    expected_codes = expected_exit_codes(expect)
    gate.record(
        name,
        "exit code",
        code in expected_codes,
        f"got {code}, expected {'/'.join(str(value) for value in expected_codes)}",
    )

    verdict = report.get("verdict")
    allowed = expect.get("verdict_any_of") or [expect.get("verdict")]
    gate.record(
        name,
        "verdict",
        verdict in allowed,
        f"got {verdict!r}, expected {'/'.join(str(value) for value in allowed)}",
    )

    findings = report.get("findings")
    if not isinstance(findings, list):
        gate.fail(name, "report findings", f"expected a list, got {type(findings).__name__}")
        return
    present_ids = sorted({finding.get("id") for finding in findings if isinstance(finding, dict)})

    for rule_id in expect.get("require_findings", []):
        gate.record(
            name,
            f"finding {rule_id} present",
            rule_id in present_ids,
            f"present: {', '.join(present_ids) or 'none'}",
        )
    for rule_id in expect.get("forbid_findings", []):
        gate.record(
            name,
            f"finding {rule_id} absent",
            rule_id not in present_ids,
            f"present: {', '.join(present_ids) or 'none'}",
        )
    if expect.get("forbid_violations"):
        seen = [rule_id for rule_id in VIOLATION_RULE_IDS_FALLBACK if rule_id in present_ids]
        gate.record(
            name,
            "no unwaived violation",
            not seen,
            f"violations present: {', '.join(seen)}" if seen else "none",
        )

    for requirement in expect.get("require_finding_field", []):
        rule_id = requirement["id"]
        field = requirement["field"]
        wanted = requirement.get("value", requirement.get("values"))
        matches = [
            finding
            for finding in findings
            if isinstance(finding, dict) and finding.get("id") == rule_id
        ]
        values = [dotted(finding, field) for finding in matches]
        if isinstance(wanted, list):
            ok = any(value in wanted for value in values)
            detail = f"{field} values {values!r}, expected one of {wanted!r}"
        else:
            ok = any(value == wanted for value in values)
            detail = f"{field} values {values!r}, expected {wanted!r}"
        gate.record(name, f"finding {rule_id} {field}", ok, detail)

    minimum = expect.get("min_functions_recovered", 0)
    coverage = report.get("coverage")
    recovered = coverage.get("functions_recovered") if isinstance(coverage, dict) else None
    gate.record(
        name,
        "functions recovered",
        isinstance(recovered, int) and recovered >= minimum,
        f"got {recovered!r}, expected at least {minimum}",
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="verify_qualification.py",
        description=(
            "Compare abigate verdicts for the real-toolchain qualification corpus "
            "against hand-authored expectations derived from toolchain facts."
        ),
    )
    parser.add_argument(
        "--fixtures",
        required=True,
        type=Path,
        help="qualification directory containing expectations.json (and sources/)",
    )
    parser.add_argument(
        "--built",
        required=True,
        type=Path,
        help="build.sh output directory (QUALIFICATION_OUT) holding the built ELFs and provenance.json",
    )
    parser.add_argument(
        "--binary",
        required=True,
        type=Path,
        help="path to the compiled abigate CLI",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    gate = Gate()

    fixtures_dir: Path = args.fixtures
    built_dir: Path = args.built
    binary: Path = args.binary
    sources_dir = fixtures_dir / "sources"

    if not fixtures_dir.is_dir():
        print(f"qualification gate: {NOT_BUILT_MESSAGE}", file=sys.stderr)
        print(f"qualification gate: fixtures directory {fixtures_dir} does not exist", file=sys.stderr)
        return 2
    if not binary.is_file():
        print(
            f"qualification gate: abigate binary {binary} is missing; build it with cargo build --locked",
            file=sys.stderr,
        )
        return 2
    if not built_dir.is_dir():
        print(f"qualification gate: {NOT_BUILT_MESSAGE}", file=sys.stderr)
        print(f"qualification gate: build directory {built_dir} does not exist", file=sys.stderr)
        return 2

    document = load_json(fixtures_dir / "expectations.json", "expectations", gate)
    if document is None:
        print("qualification gate: 0 fixtures, 0 checks, 1 failures")
        return 2
    if document.get("schema") != EXPECTATION_SCHEMA:
        gate.record(
            "gate", "expectations schema",
            False, f"schema={document.get('schema')!r}",
        )

    expectations = document.get("expectations")
    if not isinstance(expectations, list) or not expectations:
        gate.fail("gate", "expectations list", "no expectations entries")
        print("qualification gate: 0 fixtures, 0 checks, 1 failures")
        return 2

    rule_ids = set(VIOLATION_RULE_IDS_FALLBACK)
    rule_ids.update(violation_rule_ids(document))
    known_rules = {
        "abigate.declared-isa-unsupported",
        "abigate.glibc-private-symbol",
        "abigate.missing-symbol-version",
        "abigate.startup-isa-unsupported",
        "abigate.unguarded-isa",
        "abigate.safe-dispatched",
        "abigate.unknown-dispatch",
        "abigate.linkage-policy-violation",
        "abigate.package-tag-mismatch",
        "abigate.unsupported-input",
        "abigate.analysis-limit",
        "abigate.resource-limit",
        "abigate.bundled-dependency",
        "abigate.unresolved-dependency",
        "abigate.unsupported-runpath-token",
    }
    schema_tools = {"rule_ids": sorted(known_rules | rule_ids)}

    names: set[str] = set()
    validated = []
    for index, entry in enumerate(expectations):
        prepared = validate_entry(entry, index, sources_dir, gate, schema_tools)
        if prepared is None:
            continue
        label = prepared["name"]
        if label in names:
            gate.fail(label, "unique expectation name", f"duplicate name {label!r}")
            continue
        names.add(label)
        validated.append(prepared)

    if not validated:
        print(
            "qualification gate: no expectation entry could be validated",
            file=sys.stderr,
        )
        return 2

    built_artifacts = [
        entry for entry in validated if (built_dir / entry["artifact"]).is_file()
    ]
    if not built_artifacts:
        # Fail closed rather than silently skipping the whole gate: a Windows
        # checkout has no built corpus, and a runner that forgot the build step
        # has none either. Neither may look like a green gate.
        print(f"qualification gate: {NOT_BUILT_MESSAGE}", file=sys.stderr)
        print(
            f"qualification gate: no expected artifact found in {built_dir} "
            f"({len(validated)} fixtures expected)",
            file=sys.stderr,
        )
        return 2

    check_provenance(built_dir, document, gate)

    for entry in validated:
        check_entry(entry, built_dir, binary, gate)

    print(
        f"qualification gate: {len(validated)} fixtures, {gate.checks} checks, "
        f"{gate.failures} failures"
    )
    return gate.status


if __name__ == "__main__":
    sys.exit(main())