"""Console entry point: find the bundled binary and hand over the process."""

import os
import sys
from pathlib import Path


def bundled_binary() -> Path:
    """Path of the musl-static binary shipped inside this wheel."""
    return Path(__file__).resolve().parent / "_bin" / "abigate"


def main() -> int:
    binary = bundled_binary()
    if not binary.is_file():
        sys.stderr.write(
            "abigate: the bundled executable is missing from this build.\n"
        )
        return 2
    argv = [str(binary), *sys.argv[1:]]
    if os.name == "posix":
        # execv replaces this process: exit codes and signals pass through
        # exactly, which is the tool's public contract.
        os.execv(str(binary), argv)
        # execv only returns on failure.
        sys.stderr.write(f"abigate: could not execute {binary}\n")
        return 2
    import subprocess

    completed = subprocess.run(argv)
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main())