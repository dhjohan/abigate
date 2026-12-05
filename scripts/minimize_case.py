#!/usr/bin/env python3
"""Delta-debugging minimizer for a failing malformed-input case.

Workstream A triage in ``docs/phase-10/plan.md``: a violation reported by
``scripts/check_malformed.py`` is minimized before it is root-caused. This
script reduces a case to a small byte string that still preserves one
predicate:

* ``panic`` — stderr carries ``panicked`` or ``RUST_BACKTRACE``;
* ``hang`` — the CLI does not finish within ``--timeout`` seconds;
* ``wrong-exit`` — the exit code differs from ``--expected-exit``.

The reduction is classic greedy delta debugging (``ddmin``): remove one chunk
of ``len/2``, ``len/4`` ... complement at a time, keeping every candidate that
still satisfies the predicate, then a final suffix-truncation pass. Every step
is deterministic, no wall-clock value is ever written into the output, and the
predicate is re-confirmed on the minimized bytes before they are written.

Usage:

    python scripts/minimize_case.py --case case.bin --predicate wrong-exit \
        --expected-exit 0 --out case.bin.min
"""

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PREDICATES = ("panic", "hang", "wrong-exit")
PANIC_MARKERS = ("panicked", "RUST_BACKTRACE")
DEFAULT_TIMEOUT = 20.0


class HarnessError(Exception):
    """A harness problem: not a minimization failure."""


def decode(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def cli_prefix() -> list[str]:
    """Locate the compiled CLI, building it through cargo when it is absent.

    A cargo build that cannot produce the binary is a harness error rather than
    a minimization failure, so the fallback probes a trivial invocation first
    and only then re-resolves the freshly built binary path.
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


def run_case(prefix: list[str], case_path: Path, timeout: float) -> dict:
    command = [
        *prefix,
        "check",
        str(case_path),
        "--target",
        "rhel8",
        "--format",
        "json",
        "--no-policy",
    ]
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command, cwd=ROOT, capture_output=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {
            "timed_out": True,
            "exit": None,
            "stderr": "",
            "seconds": timeout,
        }
    except OSError as error:
        raise HarnessError(
            f"cannot run the CLI ({error}); build it first with 'cargo build --offline'"
        ) from error
    return {
        "timed_out": False,
        "exit": completed.returncode,
        "stderr": decode(completed.stderr),
        "seconds": time.monotonic() - started,
    }


def predicate_holds(result: dict, predicate: str, expected_exit: int | None) -> bool:
    if predicate == "panic":
        marker = next(
            (marker for marker in PANIC_MARKERS if marker in result["stderr"]), None
        )
        return marker is not None
    if predicate == "hang":
        return result["timed_out"]
    if result["timed_out"] or result["exit"] is None:
        return False
    return result["exit"] != expected_exit


def describe(result: dict, predicate: str, expected_exit: int | None) -> str:
    if predicate == "panic":
        marker = next(
            (marker for marker in PANIC_MARKERS if marker in result["stderr"]), None
        )
        return f"stderr carries {marker!r}" if marker else "no panic marker on stderr"
    if predicate == "hang":
        return "the CLI timed out" if result["timed_out"] else "the CLI finished in time"
    if result["timed_out"]:
        return "the CLI timed out"
    return f"exit {result['exit']} (expected {expected_exit})"


def ddmin(data: bytes, predicate, evaluations: list[int]) -> bytes:
    current = data
    complements = 2
    while len(current) >= 2:
        chunk_size = -(-len(current) // complements)
        reduced = False
        for index in range(complements):
            start = index * chunk_size
            end = min(start + chunk_size, len(current))
            if start >= end:
                continue
            if start == 0 and end == len(current):
                continue
            candidate = current[:start] + current[end:]
            evaluations[0] += 1
            if predicate(candidate):
                current = candidate
                complements = max(complements - 1, 2)
                reduced = True
                break
        if not reduced:
            if complements >= len(current):
                break
            complements = min(2 * complements, len(current))
    return current


def shrink_suffix(data: bytes, predicate, evaluations: list[int]) -> bytes:
    current = data
    while len(current) >= 2:
        reduced = False
        for numerator, denominator in ((1, 2), (3, 4), (7, 8)):
            length = max(1, len(current) * numerator // denominator)
            if length >= len(current):
                continue
            candidate = current[:length]
            evaluations[0] += 1
            if predicate(candidate):
                current = candidate
                reduced = True
                break
        if not reduced:
            break
    return current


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
        prog="minimize_case.py",
        description="Minimize a malformed-input case while preserving a predicate.",
    )
    parser.add_argument("--case", required=True, help="the failing case file")
    parser.add_argument("--predicate", required=True, choices=PREDICATES)
    parser.add_argument(
        "--expected-exit",
        type=int,
        help="the exit code the CLI must not produce (wrong-exit predicate)",
    )
    parser.add_argument(
        "--out", help="output path for the minimized case (default: <case>.min)"
    )
    parser.add_argument("--timeout", type=parse_timeout, default=DEFAULT_TIMEOUT)
    args = parser.parse_args(argv)

    try:
        if args.predicate == "wrong-exit" and args.expected_exit is None:
            raise HarnessError(
                "the wrong-exit predicate requires --expected-exit <int>"
            )
        case_path = Path(args.case)
        if not case_path.is_file():
            raise HarnessError(f"the case file {case_path} does not exist")
        data = case_path.read_bytes()
        prefix = cli_prefix()
        output = Path(args.out) if args.out else Path(str(case_path) + ".min")
        evaluations = [0]

        handle = tempfile.NamedTemporaryFile(
            prefix="abigate-minimize-", suffix=".bin", delete=False
        )
        candidate_path = Path(handle.name)
        handle.close()
        try:
            def predicate(candidate: bytes) -> bool:
                candidate_path.write_bytes(candidate)
                result = run_case(prefix, candidate_path, args.timeout)
                return predicate_holds(result, args.predicate, args.expected_exit)

            original = run_case(prefix, case_path, args.timeout)
            if not predicate_holds(original, args.predicate, args.expected_exit):
                raise HarnessError(
                    "the "
                    + args.predicate
                    + " predicate does not hold on the original case ("
                    + describe(original, args.predicate, args.expected_exit)
                    + "); nothing to minimize"
                )
            print(
                f"minimize: predicate {args.predicate} holds on {len(data)} byte(s) "
                f"({describe(original, args.predicate, args.expected_exit)})"
            )
            minimized = ddmin(data, predicate, evaluations)
            minimized = shrink_suffix(minimized, predicate, evaluations)
            if not predicate(minimized):
                raise HarnessError(
                    "the minimized case no longer satisfies the "
                    + args.predicate
                    + " predicate"
                )
            output.write_bytes(minimized)
        finally:
            candidate_path.unlink(missing_ok=True)
        confirmed = predicate_holds(
            run_case(prefix, output, args.timeout), args.predicate, args.expected_exit
        )
        if not confirmed:
            raise HarnessError(
                f"the written case {output} does not satisfy the {args.predicate} predicate"
            )
        print(f"minimize: {evaluations[0]} predicate evaluations")
        print(
            f"minimize: {len(data)} -> {len(minimized)} bytes; predicate "
            f"{args.predicate} confirmed at {output}"
        )
        return 0
    except HarnessError as error:
        print(f"minimize: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"minimize: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())