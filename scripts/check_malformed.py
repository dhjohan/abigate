#!/usr/bin/env python3
"""Malformed-input gate: run the compiled CLI over the adversarial corpus.

Workstream A of ``docs/phase-10/plan.md``. ``scripts/mutate_fixtures.py``
produces a seeded corpus of one-operator mutations over the committed fixtures
plus synthesized magic-header stubs. This script runs the compiled ``abigate``
CLI on every case under a fixed, strict invocation and asserts the frozen
contracts:

* exit codes are only ever ``0`` (pass), ``1`` (unwaived violation) or ``2``
  (controlled input/configuration error, or strict ``INCOMPLETE``); a signal,
  an abort or any other code is a gate failure;
* an exit-``2`` controlled error prints nothing on stdout and a controlled
  diagnostic on stderr, never ``panicked``/``RUST_BACKTRACE``/``thread 'main'``;
* an emitted report parses as JSON, carries the frozen
  ``abigate.report/0.1.0-alpha.1`` schema version, and its verdict obeys the
  strict exit mapping (``PASS``/``PASS_WITH_WAIVERS`` -> 0, ``FAIL`` -> 1,
  ``INCOMPLETE`` -> 2);
* the verdict is *recomputed from the findings alone* (an unwaived
  ``violation`` finding means ``FAIL``, an unwaived and unacknowledged
  ``warning`` means ``INCOMPLETE``, otherwise ``PASS``) and must agree with the
  reported verdict;
* every case finishes inside ``--timeout`` seconds.

Exit code ``2`` has two contract-legal shapes and the gate distinguishes them:
the report shape (a JSON report on stdout, strict ``INCOMPLETE``) and the
controlled-error shape (empty stdout, diagnostic on stderr). Only the
controlled-error shape requires an empty stdout, so the gate does not reject
the legitimate strict-``INCOMPLETE`` report.

Verdicts are additionally compared against a committed golden file so a parser
change cannot silently turn an ``INCOMPLETE`` into a ``PASS``: a legitimate
verdict change is recorded by re-running with ``--update-golden`` and is
explained in the commit message. The checker never auto-updates the golden.

Exit status: ``0`` clean, ``1`` invariant or golden drift, ``2`` harness error
(binary not found, unreadable corpus, malformed manifest or golden).
"""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MUTATOR = ROOT / "scripts" / "mutate_fixtures.py"
DEFAULT_GOLDEN = ROOT / "scripts" / "malformed_golden.json"
DEFAULT_SEED = 20261205
DEFAULT_COUNT = 256
DEFAULT_TIMEOUT = 20.0
TARGET = "rhel8"
SCHEMA_VERSION = "abigate.report/0.1.0-alpha.1"
VERDICTS = ("PASS", "FAIL", "INCOMPLETE")
EXIT_FOR_VERDICT = {
    "PASS": 0,
    "PASS_WITH_WAIVERS": 0,
    "FAIL": 1,
    "INCOMPLETE": 2,
}
PANIC_MARKERS = ("panicked", "RUST_BACKTRACE", "thread 'main'")
GOLDEN_FIELDS = ("exit", "verdict", "findings")


class HarnessError(Exception):
    """A harness problem: not a gate failure of the product."""


def decode(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def cli_prefix() -> list[str]:
    """Locate the compiled CLI, building it through cargo when it is absent.

    A cargo build that cannot produce the binary is a harness error rather than
    a product violation, so the fallback probes a trivial invocation first and
    only then re-resolves the freshly built binary path.
    """
    candidate = ROOT / "target" / "debug" / (
        "abigate.exe" if sys.platform == "win32" else "abigate"
    )
    if candidate.is_file():
        return [str(candidate)]
    cargo = shutil.which("cargo")
    if cargo is None:
        raise HarnessError(
            f"the compiled CLI was not found at {candidate} and cargo is "
            "unavailable; build it first with 'cargo build --offline'"
        )
    try:
        probe = subprocess.run(
            [cargo, "run", "--quiet", "--offline", "--", "--version"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise HarnessError(
            "cargo did not finish building the CLI; build it first with "
            "'cargo build --offline'"
        ) from error
    except OSError as error:
        raise HarnessError(
            f"cannot run cargo ({error}); build the CLI first with "
            "'cargo build --offline'"
        ) from error
    if probe.returncode != 0:
        raise HarnessError(
            "cargo could not build the CLI (exit "
            f"{probe.returncode}: {probe.stderr.strip()[:200]}); build it first "
            "with 'cargo build --offline'"
        )
    if candidate.is_file():
        return [str(candidate)]
    return [cargo, "run", "--quiet", "--offline", "--"]


def check_command(prefix: list[str], case_path: Path) -> list[str]:
    return [
        *prefix,
        "check",
        str(case_path),
        "--target",
        TARGET,
        "--format",
        "json",
        "--no-policy",
    ]


def run_case(prefix: list[str], case_path: Path, timeout: float) -> dict:
    command = check_command(prefix, case_path)
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command, cwd=ROOT, capture_output=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {
            "timed_out": True,
            "exit": None,
            "stdout": "",
            "stderr": "",
            "report": None,
            "verdict": None,
            "findings_count": None,
            "seconds": timeout,
        }
    except OSError as error:
        raise HarnessError(
            f"cannot run the CLI ({error}); build it first with 'cargo build --offline'"
        ) from error
    seconds = time.monotonic() - started
    result = {
        "timed_out": False,
        "exit": completed.returncode,
        "stdout": decode(completed.stdout),
        "stderr": decode(completed.stderr),
        "seconds": seconds,
        "report": None,
        "verdict": None,
        "findings_count": None,
    }
    stdout = result["stdout"]
    if stdout.strip():
        try:
            report = json.loads(stdout)
        except json.JSONDecodeError:
            result["report"] = None
            result["stdout_is_json"] = False
            return result
        result["stdout_is_json"] = True
        result["report"] = report if isinstance(report, dict) else {}
        if isinstance(report, dict):
            result["verdict"] = report.get("verdict")
            findings = report.get("findings")
            if isinstance(findings, list):
                result["findings_count"] = len(findings)
    else:
        result["stdout_is_json"] = None
    return result


def panic_marker(stderr: str) -> str | None:
    for marker in PANIC_MARKERS:
        if marker in stderr:
            return marker
    return None


def recompute_verdict(report: dict) -> str | None:
    findings = report.get("findings")
    if not isinstance(findings, list):
        return None
    verdict = "PASS"
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = finding.get("severity")
        waived = finding.get("waiver") is not None
        acknowledged = finding.get("acknowledged") is not None
        if severity == "violation" and not waived:
            return "FAIL"
        if severity == "warning" and not waived and not acknowledged:
            verdict = "INCOMPLETE"
    return verdict


def violation(case: dict, expected: str, actual: str) -> dict:
    return {
        "case_id": case["case_id"],
        "op": case["op"],
        "expected": expected,
        "actual": actual,
    }


def invariant_violations(case: dict, result: dict, timeout: float) -> list[dict]:
    found: list[dict] = []
    if result["timed_out"]:
        return [
            violation(
                case,
                f"completes within {timeout:g} s",
                "the CLI timed out (hang)",
            )
        ]
    exit_code = result["exit"]
    if exit_code not in (0, 1, 2):
        return [
            violation(
                case,
                "exit code in {0, 1, 2}",
                f"exit code {exit_code} (signal, abort or runtime failure)",
            )
        ]
    stdout = result["stdout"]
    if result["stdout_is_json"] is False:
        found.append(
            violation(case, "stdout is a JSON report", "stdout is not valid JSON")
        )
        return found
    if result["stdout_is_json"] is True and not isinstance(result["report"], dict):
        found.append(
            violation(case, "stdout is a JSON object", "stdout is a JSON scalar or array")
        )
        return found
    report = result["report"]
    if isinstance(report, dict):
        verdict = report.get("verdict")
        if verdict not in VERDICTS:
            found.append(
                violation(
                    case,
                    "verdict is PASS, FAIL or INCOMPLETE",
                    f"verdict {verdict!r}",
                )
            )
        expected_exit = EXIT_FOR_VERDICT.get(verdict)
        if expected_exit is None or expected_exit != exit_code:
            found.append(
                violation(
                    case,
                    f"exit {expected_exit} for verdict {verdict}",
                    f"exit {exit_code}",
                )
            )
        recomputed = recompute_verdict(report)
        if verdict in VERDICTS and recomputed is not None and recomputed != verdict:
            found.append(
                violation(
                    case,
                    f"verdict recomputed from findings is {verdict}",
                    f"recomputed {recomputed}",
                )
            )
        schema = report.get("schema_version")
        if schema != SCHEMA_VERSION:
            found.append(
                violation(
                    case,
                    f"schema_version {SCHEMA_VERSION}",
                    f"schema_version {schema!r}",
                )
            )
        findings = report.get("findings")
        if not isinstance(findings, list):
            found.append(
                violation(
                    case,
                    "findings is a JSON array",
                    f"findings is {type(findings).__name__}",
                )
            )
    else:
        if exit_code != 2:
            found.append(
                violation(
                    case,
                    "exit 2 with an empty stdout for a controlled error",
                    f"exit {exit_code} with no report on stdout",
                )
            )
        if not result["stderr"].strip():
            found.append(
                violation(
                    case,
                    "a controlled diagnostic on stderr",
                    "stderr was empty",
                )
            )
    marker = panic_marker(result["stderr"])
    if marker is not None:
        found.append(
            violation(case, "no panic markers on stderr", f"stderr carries {marker!r}")
        )
    return found


def golden_record(result: dict) -> dict:
    return {
        "exit": result["exit"],
        "verdict": result["verdict"] if result["verdict"] in VERDICTS else None,
        "findings": result["findings_count"],
    }


def load_golden(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise HarnessError(f"cannot read the golden file {path}: {error}") from error
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise HarnessError(f"the golden file {path} is not valid JSON: {error}") from error
    if data == {}:
        return None
    if not isinstance(data, dict):
        raise HarnessError(f"the golden file {path} must map case ids to records")
    for case_id, entry in data.items():
        if not isinstance(case_id, str) or not isinstance(entry, dict):
            raise HarnessError(
                f"the golden file {path} has a malformed entry for {case_id!r}"
            )
        code = entry.get("exit")
        if code is not None and not isinstance(code, int):
            raise HarnessError(
                f"the golden file {path} entry {case_id!r} has a non-integer exit"
            )
    return data


def write_golden(path: Path, entries: list[dict]) -> None:
    golden = {entry["case_id"]: golden_record(entry["result"]) for entry in entries}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(golden, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except OSError as error:
        raise HarnessError(f"cannot write the golden file {path}: {error}") from error


def golden_drift(entries: list[dict], golden: dict) -> list[dict]:
    drift: list[dict] = []
    actual = {entry["case_id"] for entry in entries}
    for case_id in sorted(set(golden) - actual):
        drift.append(
            {
                "case_id": case_id,
                "field": "case_id",
                "golden": "recorded",
                "actual": "not in this run",
                "op": "-",
            }
        )
    for entry in entries:
        expected = golden.get(entry["case_id"])
        if expected is None:
            drift.append(
                {
                    "case_id": entry["case_id"],
                    "field": "case_id",
                    "golden": "no entry",
                    "actual": "present",
                    "op": entry["op"],
                }
            )
            continue
        actual_record = golden_record(entry["result"])
        for field in GOLDEN_FIELDS:
            want = expected.get(field)
            have = actual_record.get(field)
            if want != have:
                drift.append(
                    {
                        "case_id": entry["case_id"],
                        "field": field,
                        "golden": format_golden(want),
                        "actual": format_golden(have),
                        "op": entry["op"],
                    }
                )
    return drift


def format_golden(value) -> str:
    if value is None:
        return "null"
    return str(value)


def render_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))
    lines = [
        "  "
        + "  ".join(
            header.ljust(widths[index]) for index, header in enumerate(headers)
        ).rstrip(),
    ]
    for row in rows:
        lines.append(
            "  "
            + "  ".join(
                str(cell).ljust(widths[index]) for index, cell in enumerate(row)
            ).rstrip()
        )
    return "\n".join(lines)


def load_manifest(cases_dir: Path, manifest_path: Path) -> list[dict]:
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except OSError as error:
        raise HarnessError(
            f"the cases directory {cases_dir} has no manifest.json; pass "
            f"--manifest explicitly: {error}"
        ) from error
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise HarnessError(f"{manifest_path} is not valid JSON: {error}") from error
    cases = data.get("cases") if isinstance(data, dict) else data
    if not isinstance(cases, list) or not cases:
        raise HarnessError(f"{manifest_path} lists no cases")
    seen = set()
    for index, case in enumerate(cases):
        if not isinstance(case, dict):
            raise HarnessError(f"{manifest_path} entry {index} is not an object")
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            raise HarnessError(f"{manifest_path} entry {index} has no case_id")
        if case_id in seen:
            raise HarnessError(f"{manifest_path} repeats the case id {case_id}")
        seen.add(case_id)
        for field in ("source", "op", "sha256"):
            if not isinstance(case.get(field), str) or not case.get(field):
                raise HarnessError(
                    f"{manifest_path} case {case_id} has no {field}"
                )
        if not isinstance(case.get("size"), int) or isinstance(case.get("size"), bool):
            raise HarnessError(f"{manifest_path} case {case_id} has no integer size")
    return sorted(cases, key=lambda case: case["case_id"])


def verify_case_bytes(case: dict, cases_dir: Path) -> Path:
    path = cases_dir / "cases" / f"{case['case_id']}.bin"
    if not path.is_file():
        raise HarnessError(f"case file {path} is missing from the corpus")
    try:
        data = path.read_bytes()
    except OSError as error:
        raise HarnessError(f"cannot read the case file {path}: {error}") from error
    if len(data) != case["size"]:
        raise HarnessError(
            f"case {case['case_id']} is {len(data)} bytes but its manifest "
            f"declares {case['size']}"
        )
    digest = hashlib.sha256(data).hexdigest()
    if digest != case["sha256"]:
        raise HarnessError(
            f"case {case['case_id']} hashes to {digest} but its manifest "
            f"declares {case['sha256']}"
        )
    return path


def generate_corpus() -> Path:
    directory = Path(tempfile.mkdtemp(prefix="abigate-malformed-"))
    command = [
        sys.executable,
        str(MUTATOR),
        "--seed",
        str(DEFAULT_SEED),
        "--count",
        str(DEFAULT_COUNT),
        "--out",
        str(directory),
    ]
    print(f"+ {' '.join(command)}", flush=True)
    try:
        completed = subprocess.run(
            command, cwd=ROOT, capture_output=True, text=True, check=False
        )
    except OSError as error:
        raise HarnessError(f"cannot run the corpus generator: {error}") from error
    if completed.returncode != 0:
        raise HarnessError(
            f"the corpus generator failed (exit {completed.returncode}): "
            f"{completed.stderr.strip()}"
        )
    print(completed.stdout.strip(), flush=True)
    return directory


def report_slow_cases(entries: list[dict]) -> None:
    for entry in entries:
        seconds = entry["result"]["seconds"]
        if seconds > 1.0:
            print(
                f"  slow case {entry['case_id']} ({entry['op']}): {seconds:.2f} s",
                flush=True,
            )


def parse_timeout(value: str) -> float:
    try:
        number = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"not a number: {value}") from error
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check_malformed.py",
        description="Run the malformed-input gate over an adversarial corpus.",
    )
    parser.add_argument(
        "--cases",
        help="corpus directory produced by mutate_fixtures.py; generated on the fly when omitted",
    )
    parser.add_argument(
        "--manifest", help="explicit manifest path (default: <cases>/manifest.json)"
    )
    parser.add_argument("--golden", default=str(DEFAULT_GOLDEN))
    parser.add_argument("--update-golden", action="store_true")
    parser.add_argument("--timeout", type=parse_timeout, default=DEFAULT_TIMEOUT)
    args = parser.parse_args(argv)

    golden_path = Path(args.golden)
    temporary_corpus: Path | None = None
    try:
        if args.cases is None and args.manifest is None:
            temporary_corpus = generate_corpus()
            cases_dir = temporary_corpus
        elif args.cases is None:
            cases_dir = Path(args.manifest).parent
        else:
            cases_dir = Path(args.cases)
        if not cases_dir.is_dir():
            raise HarnessError(f"the cases directory {cases_dir} does not exist")
        manifest_path = (
            Path(args.manifest) if args.manifest else cases_dir / "manifest.json"
        )
        cases = load_manifest(cases_dir, manifest_path)
        prefix = cli_prefix()
        print(
            f"+ {prefix[0]} check <case> --target {TARGET} --format json --no-policy",
            flush=True,
        )
        print(
            f"malformed input gate: running {len(cases)} cases with a "
            f"{args.timeout:g} s timeout",
            flush=True,
        )

        entries = []
        for case in cases:
            path = verify_case_bytes(case, cases_dir)
            result = run_case(prefix, path, args.timeout)
            entries.append(
                {
                    "case_id": case["case_id"],
                    "op": case["op"],
                    "case": case,
                    "result": result,
                    "violations": invariant_violations(case, result, args.timeout),
                }
            )
        report_slow_cases(entries)

        violations = [row for entry in entries for row in entry["violations"]]
        golden = load_golden(golden_path)
        drift: list[dict] = []
        if golden is None and not args.update_golden:
            write_golden(golden_path, entries)
            print(
                f"malformed input gate: golden bootstrapped with {len(entries)} cases"
            )
        elif args.update_golden:
            write_golden(golden_path, entries)
            print(
                f"malformed input gate: golden updated with {len(entries)} cases"
            )
        else:
            drift = golden_drift(entries, golden)
            if drift:
                print(
                    "malformed input gate: golden drift against "
                    f"{golden_path.relative_to(ROOT) if golden_path.is_relative_to(ROOT) else golden_path}"
                )
                print(
                    render_table(
                        ["case_id", "field", "golden", "actual", "op"],
                        [
                            [
                                row["case_id"],
                                row["field"],
                                row["golden"],
                                row["actual"],
                                row["op"],
                            ]
                            for row in drift
                        ],
                    )
                )

        if violations:
            print("malformed input gate: invariant violations")
            print(
                render_table(
                    ["case_id", "op", "expected", "actual"],
                    [
                        [row["case_id"], row["op"], row["expected"], row["actual"]]
                        for row in violations
                    ],
                )
            )

        total = len(violations) + len(drift)
        if total:
            print(f"malformed input gate: {len(entries)} cases, {total} violations")
            return 1
        print(
            f"malformed input gate: {len(entries)} cases, 0 violations"
        )
        print("all cases satisfy the invariants")
        return 0
    except HarnessError as error:
        print(f"malformed input gate: {error}", file=sys.stderr)
        return 2
    finally:
        if temporary_corpus is not None:
            shutil.rmtree(temporary_corpus, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())