import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CARGO = shutil.which("cargo") or "cargo"
FORBIDDEN = re.compile(r"zstd-sys|capstone|libc|\bcc v[0-9]")
SPIKE_MANIFEST = ROOT / "spikes" / "dependency-spike" / "Cargo.toml"
SPIKE_DIR = SPIKE_MANIFEST.parent
MACHETE_FLAGS = ["--with-metadata", "--skip-target-dir"]
SPIKE_COMMANDS = (
    [
        CARGO,
        "fmt",
        "--manifest-path",
        str(SPIKE_MANIFEST),
        "--",
        "--check",
    ],
    [
        CARGO,
        "run",
        "--quiet",
        "--locked",
        "--manifest-path",
        str(SPIKE_MANIFEST),
    ],
    [
        CARGO,
        "test",
        "--locked",
        "--manifest-path",
        str(SPIKE_MANIFEST),
    ],
)
COMMANDS = (
    [CARGO, "fmt", "--", "--check"],
    [
        CARGO,
        "check",
        "--workspace",
        "--all-targets",
        "--all-features",
        "--locked",
    ],
    [
        CARGO,
        "clippy",
        "--workspace",
        "--all-targets",
        "--all-features",
        "--locked",
        "--",
        "-D",
        "warnings",
    ],
    [CARGO, "test", "--workspace", "--all-targets", "--locked"],
)


def run(command, workdir=None):
    print(f"+ {' '.join(command)}", flush=True)
    try:
        return subprocess.run(command, cwd=workdir or ROOT).returncode
    except FileNotFoundError as error:
        print(f"verification failed: {error}", file=sys.stderr)
        return 1


def dependency_audit():
    command = [
        CARGO,
        "tree",
        "--target",
        "x86_64-unknown-linux-gnu",
        "-e",
        "normal,build",
    ]
    print(f"+ {' '.join(command)}", flush=True)
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as error:
        print(f"verification failed: {error}", file=sys.stderr)
        return 1
    print(completed.stdout, end="")
    if completed.returncode != 0:
        print(completed.stderr, file=sys.stderr, end="")
        return completed.returncode
    if FORBIDDEN.search(completed.stdout):
        print(
            "forbidden native build dependency detected; keep the runtime graph pure Rust",
            file=sys.stderr,
        )
        return 1
    return 0


def main():
    for command in COMMANDS:
        if run(command) != 0:
            return 1
    for command in SPIKE_COMMANDS:
        if run(command) != 0:
            return 1
    for workdir in (ROOT, SPIKE_DIR):
        if run([CARGO, "machete", *MACHETE_FLAGS], workdir=workdir) != 0:
            return 1
    return dependency_audit()


if __name__ == "__main__":
    raise SystemExit(main())
