import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CARGO = shutil.which("cargo") or "cargo"
SPIKE_MANIFEST = ROOT / "spikes" / "dependency-spike" / "Cargo.toml"
SPIKE_DIR = SPIKE_MANIFEST.parent
SPIKE_FIXTURE_SCRIPT = SPIKE_DIR / "fixtures" / "make_minimal_elf.py"
DATASET_GENERATOR = ROOT / "data" / "targets" / "build_dataset.py"
FIXTURE_GENERATORS = (
    ROOT / "fixtures" / "phase2" / "make_elf_fixtures.py",
    ROOT / "fixtures" / "phase6" / "make_archive_fixtures.py",
    ROOT / "fixtures" / "phase7" / "make_package_fixtures.py",
    ROOT / "fixtures" / "phase8" / "make_image_fixtures.py",
    ROOT / "fixtures" / "phase12" / "make_elf_fixtures.py",
)
GENERATED_PATHS = (
    "data/targets/dataset.json",
    "fixtures/",
    "spikes/dependency-spike/fixtures/",
)
MACHETE_FLAGS = ["--with-metadata", "--skip-target-dir"]

FORBIDDEN_PACKAGES = frozenset({
    "bindgen",
    "capstone",
    "cc",
    "cmake",
    "libc",
    "nasm-rs",
    "pkg-config",
    "vcpkg",
    "zstd-sys",
})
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
    """Fail when a forbidden native build crate is reachable on the Linux target.

    The graph comes from ``cargo tree --locked --all-features`` for
    x86_64-unknown-linux-gnu over normal and build edges. Forbidden entries
    are matched against exact package names parsed from the tree output,
    never against raw output text, so repository or registry path strings
    cannot trigger false positives. The parsed names are also cross-checked
    against Cargo.lock so the audit runs over reviewed, locked metadata only.
    """
    command = [
        CARGO,
        "tree",
        "--locked",
        "--all-features",
        "--target",
        "x86_64-unknown-linux-gnu",
        "-e",
        "normal,build",
        "--prefix",
        "none",
    ]
    print(f"+ {' '.join(command)}", flush=True)
    try:
        completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    except FileNotFoundError as error:
        print(f"verification failed: {error}", file=sys.stderr)
        return 1
    print(completed.stdout, end="")
    if completed.returncode != 0:
        print(completed.stderr, file=sys.stderr, end="")
        return completed.returncode
    package_names = set(
        re.findall(r"^([A-Za-z0-9_.-]+) v[0-9]", completed.stdout, re.MULTILINE)
    )
    if not package_names:
        print("dependency audit parsed no package names", file=sys.stderr)
        return 1
    lock_names = set(
        re.findall(
            r'^name = "([^"]+)"$',
            (ROOT / "Cargo.lock").read_text(encoding="utf-8"),
            re.MULTILINE,
        )
    )
    outside_lock = sorted(package_names - lock_names)
    if outside_lock:
        print(
            "dependency graph is out of sync with Cargo.lock: "
            + ", ".join(outside_lock),
            file=sys.stderr,
        )
        return 1
    forbidden = sorted(package_names & FORBIDDEN_PACKAGES)
    if forbidden:
        print(
            "forbidden native build dependency detected in the Linux-target "
            "graph: " + ", ".join(forbidden)
            + "; keep the runtime graph pure Rust (docs/phase-0/dependency-decisions.md)",
            file=sys.stderr,
        )
        return 1
    print(
        f"dependency purity audit: {len(package_names)} Linux-target packages, "
        "no forbidden native build dependencies"
    )
    return 0


def reproducibility_gate():
    """Regenerate the dataset and fixtures; fail on any committed-byte drift.

    Regeneration must reproduce the committed files byte for byte on any
    host. The dataset generator writes explicit UTF-8 bytes with LF
    newlines, zip members pin ``create_system = 0`` with a 1980 timestamp,
    tar members pin ``mtime = 0`` with zero ids and empty owner names, and
    gzip members use ``mtime = 0``. The deflate payload itself is produced
    by the host zlib: it is stable for a given zlib build, and a zlib
    upgrade that changes compressed bytes must be committed together with
    the regenerated fixtures. It then fails on any unstaged byte drift
    (`git diff --exit-code`) or any untracked file under those generated
    paths. Only the generated paths are compared, so unrelated work in the
    tree does not fail the gate. Staged generator-and-output changes are
    the deliberate in-progress case and are accepted; a legitimate
    generator change must be committed together with the regenerated
    output it produces.
    """
    for script in (DATASET_GENERATOR, *FIXTURE_GENERATORS, SPIKE_FIXTURE_SCRIPT):
        if run([sys.executable, str(script)]) != 0:
            return 1
    if run(["git", "diff", "--exit-code", "--", *GENERATED_PATHS]) != 0:
        print(
            "generated dataset or fixtures drifted from the committed bytes; "
            "regenerate and commit them together with the generator change",
            file=sys.stderr,
        )
        return 1
    try:
        status = subprocess.run(
            ["git", "status", "--porcelain", "--", *GENERATED_PATHS],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as error:
        print(f"verification failed: {error}", file=sys.stderr)
        return 1
    if status.returncode != 0:
        print(status.stderr, file=sys.stderr, end="")
        return status.returncode
    untracked = [line for line in status.stdout.splitlines() if line.startswith("??")]
    if untracked:
        print("untracked generated files:", file=sys.stderr)
        print("\n".join(untracked), file=sys.stderr)
        return 1
    return 0


def package_include_gate():
    """Assert the packaged .crate contains exactly the allowlisted files.

    Delegates to scripts/check_package_include.py: any path outside the
    allowlist (fixtures, docs, workflows, ...) or any missing required
    path (dataset, lockfile, licenses) fails the gate.
    """
    return run([sys.executable, str(ROOT / "scripts" / "check_package_include.py")])


def policy_parity_gate():
    """Differentially check the policy parser against Python's tomllib.

    Every accepted ``fixtures/phase9/*.toml`` policy must parse to the same
    structure under the Rust parser and under ``tomllib`` plus the policy
    schema mapping in ``scripts/check_policy_parity.py``; every rejected
    policy fixture must be rejected by the Rust parser. This keeps the
    hand-rolled TOML subset a true TOML 1.0 subset instead of a divergent
    dialect. Requires Python 3.11+ for ``tomllib``.
    """
    return run([sys.executable, str(ROOT / "scripts" / "check_policy_parity.py")])


def malformed_input_gate():
    """Run the compiled CLI over a seeded adversarial corpus and check invariants.

    Every case must end in a controlled outcome: an exit code in {0, 1, 2}, a
    report whose verdict is recomputable from its findings, or a controlled
    error with empty stdout - never a panic, a hang, or a verdict that
    disagrees with the findings. Per-case outcomes are compared against a
    committed golden file, so a parser change that turns an INCOMPLETE into a
    PASS without a documented justification fails the gate.
    """
    return run([sys.executable, str(ROOT / "scripts" / "check_malformed.py")])


def dataset_provenance_gate():
    """Every target profile is verified against a recorded source or provisional.

    Runs after the reproducibility gate so the regenerated canonical dataset is
    what gets validated. A profile whose ABI ceilings cannot be cited is
    provisional by construction, which makes the evaluator force INCOMPLETE for
    it instead of silently trusting the numbers.
    """
    return run([sys.executable, str(ROOT / "scripts" / "verify_dataset_provenance.py")])


def case_study_gate():
    """The evidence-corpus scanner's publication-critical helpers are tested.

    ``scripts/case_study_scan.py`` otherwise runs only in CI, where it decides
    which real-artifact findings are corroborated and therefore publishable.
    Its self-test needs no network or binutils and runs on any host: hash
    verification, magic-byte detection, member sanitization, and the symbol
    corroboration matcher.
    """
    return run([sys.executable, str(ROOT / "scripts" / "case_study_scan.py"), "--self-test"])


def action_pin_gate():
    """Third-party GitHub Actions are pinned to allowlisted commit SHAs.

    Tag and branch references are mutable; a release gate must run the action
    code its maintainers reviewed. Rotation lives in scripts/check_action_pins.py
    and docs/ci.md.
    """
    return run([sys.executable, str(ROOT / "scripts" / "check_action_pins.py")])


def release_version_gate():
    """Keep artifact versions and consumer-facing release instructions aligned.

    The stale-PyPI-page and stale-crates.io-release failures came from release
    metadata existing in several files while only the tag/manifest pair was
    gated. This gate delegates to scripts/check_release_version.py, which uses
    Cargo.toml as the source of truth and requires the lockfiles, Python and npm
    manifests, and the README that gets embedded into registry metadata to
    agree with it.
    """
    return run([sys.executable, str(ROOT / "scripts" / "check_release_version.py")])


def action_metadata_gate():
    """Keep action.yml publishable to the GitHub Marketplace.

    Marketplace publishing is a manual step at the end of the release runbook,
    so a metadata defect (an over-long description, missing branding, an
    input that never reaches the composite run step) would only surface after
    every channel is published. The repository-side prerequisite is validated
    here instead.
    """
    return run([sys.executable, str(ROOT / "scripts" / "check_action_metadata.py")])


def main():
    if release_version_gate() != 0:
        return 1
    if action_metadata_gate() != 0:
        return 1
    for command in COMMANDS:
        if run(command) != 0:
            return 1
    for command in SPIKE_COMMANDS:
        if run(command) != 0:
            return 1
    for workdir in (ROOT, SPIKE_DIR):
        if run([CARGO, "machete", *MACHETE_FLAGS], workdir=workdir) != 0:
            return 1
    if dependency_audit() != 0:
        return 1
    if package_include_gate() != 0:
        return 1
    if policy_parity_gate() != 0:
        return 1
    if malformed_input_gate() != 0:
        return 1
    if reproducibility_gate() != 0:
        return 1
    if dataset_provenance_gate() != 0:
        return 1
    if case_study_gate() != 0:
        return 1
    return action_pin_gate()


if __name__ == "__main__":
    raise SystemExit(main())
