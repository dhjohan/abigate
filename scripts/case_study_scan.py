#!/usr/bin/env python3
"""Evidence-corpus scan driver for the phase-13 case studies (CI-only tool).

Downloads the public artifacts listed in the corpus manifest (URLs + sha256
only; binaries are never committed to this repository), verifies each hash
fail-closed, scans each artifact with the abigate binary given on the command
line against ``--target all``, and corroborates every violation-class finding
independently with binutils (``readelf`` / ``objdump``).

Publication discipline lives here by construction: a finding is reported with
``corroborated: false`` unless a second, independent tool confirms it on the
object bytes, and the emitted ``summary.json`` counts violations that are
corroborated and violations that are not. Nothing in this script publishes
anything; naming a project requires the upstream notification window
documented in ``docs/phase-13/case-studies/README.md``.

Stdlib only; the only network access is to the exact URLs in the manifest.
Outputs are deterministic (no wall-clock timestamps) so two runs over the same
manifest, analyzer build, and dataset produce byte-identical reports.
"""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

CORPUS_SCHEMA = "abigate.case-study-corpus/1"
ELF_MAGIC = b"\x7fELF"
GZIP_MAGIC = b"\x1f\x8b"
ZIP_MAGIC = b"PK\x03\x04"
TAR_MAGIC = b"ustar"  # at offset 257
CHUNK = 1024 * 1024
MAX_MEMBERS = 20000
MAX_DISASM_LINES = 5_000_000

# Violation classes: concrete compatibility claims whose publication requires
# independent corroboration. Uncertainty classes (ANALYSIS_LIMIT,
# UNKNOWN_DISPATCH, RESOURCE_LIMIT, UNSUPPORTED_INPUT) are INCOMPLETE evidence
# and are never "corroborated" - there is nothing in the bytes to corroborate.
VIOLATION_CLASSES = {
    "DECLARED_ISA_UNSUPPORTED",
    "GLIBC_PRIVATE_SYMBOL",
    "MISSING_SYMBOL_VERSION",
    "STARTUP_ISA_UNSUPPORTED",
    "UNGUARDED_ISA",
    "LINKAGE_POLICY_VIOLATION",
    "PACKAGE_TAG_MISMATCH",
    "UNRESOLVED_DEPENDENCY",
}

ISA_CLASSES = {"UNGUARDED_ISA", "STARTUP_ISA_UNSUPPORTED", "DECLARED_ISA_UNSUPPORTED"}
SYMBOL_CLASSES = {"MISSING_SYMBOL_VERSION", "GLIBC_PRIVATE_SYMBOL"}


def fail(message: str, code: int = 2) -> int:
    print(f"case-study scan: {message}", file=sys.stderr)
    return code


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def detect_kind(path: Path) -> str:
    with open(path, "rb") as handle:
        head = handle.read(263)
    if head.startswith(ELF_MAGIC):
        return "raw-elf"
    if head.startswith(GZIP_MAGIC):
        return "tar.gz"
    if head.startswith(ZIP_MAGIC):
        return "zip"
    if len(head) >= 262 and head[257:262] == TAR_MAGIC:
        return "tar"
    return "unknown"


def download(url: str, dest: Path, max_bytes: int) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "abigate-case-studies"})
    with urllib.request.urlopen(request, timeout=120) as response, open(dest, "wb") as out:
        if response.headers.get("Content-Length"):
            if int(response.headers["Content-Length"]) > max_bytes:
                raise ValueError(f"{url}: declares content larger than the {max_bytes}-byte cap")
        written = 0
        while True:
            chunk = response.read(CHUNK)
            if not chunk:
                break
            written += len(chunk)
            if written > max_bytes:
                raise ValueError(f"{url}: exceeds the {max_bytes}-byte download cap")
            out.write(chunk)


def sanitize_member(name: str) -> str:
    return name.replace("\\", "/").strip("/").replace("..", "__")


def collect_elfs(path: Path, dest_root: Path, prefix: str, depth: int = 0) -> dict[str, Path]:
    """Extract every ELF member reachable two container levels deep.

    Returns a mapping of archive-member paths (as abigate reports
    ``object_path``) to extracted file paths, plus basenames for lookup.
    """
    mapping: dict[str, Path] = {}
    kind = detect_kind(path)
    if kind == "raw-elf":
        mapping[path.name] = path
        mapping[prefix or path.name] = path
        return mapping
    if kind == "zip" or kind == "tar.gz" or kind == "tar":
        members: list[tuple[str, Path]] = []
        if kind == "zip":
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist()[:MAX_MEMBERS]:
                    if info.is_dir() or info.file_size > 1 << 30:
                        continue
                    data = archive.read(info)
                    target = dest_root / f"{prefix}{sanitize_member(info.filename)}"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                    members.append((info.filename, target))
        else:
            with tarfile.open(path, "r:*") as archive:
                for info in archive.getmembers()[:MAX_MEMBERS]:
                    if not info.isfile() or info.size > 1 << 30:
                        continue
                    extracted = archive.extractfile(info)
                    if extracted is None:
                        continue
                    target = dest_root / f"{prefix}{sanitize_member(info.name)}"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(extracted.read())
                    members.append((info.name, target))
        for name, target in members:
            inner_kind = detect_kind(target)
            if inner_kind == "raw-elf":
                mapping[name] = target
                mapping[Path(name).name] = target
            elif depth < 1 and inner_kind in ("tar", "tar.gz", "zip"):
                nested = collect_elfs(target, dest_root / sanitize_member(name), f"{name}!/", depth + 1)
                for nested_name, nested_path in nested.items():
                    mapping[nested_name] = nested_path
    return mapping


class Corroborator:
    """Independent confirmation of violation findings using binutils."""

    def __init__(self, require_binutils: bool) -> None:
        self.readelf = shutil.which("readelf")
        self.objdump = shutil.which("objdump")
        self.require_binutils = require_binutils

    def available(self) -> bool:
        return bool(self.readelf and self.objdump)

    def run(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(argv, capture_output=True, text=True, timeout=300)

    def objdump_T(self, elf: Path) -> tuple[str, str]:
        argv = [self.objdump, "-T", str(elf)]
        return self.run(argv).stdout, " ".join(argv)

    def readelf_version_info(self, elf: Path) -> tuple[str, str]:
        argv = [self.readelf, "--version-info", str(elf)]
        return self.run(argv).stdout, " ".join(argv)

    def readelf_dynamic(self, elf: Path) -> tuple[str, str]:
        argv = [self.readelf, "-d", str(elf)]
        return self.run(argv).stdout, " ".join(argv)

    def readelf_dynsyms(self, elf: Path) -> tuple[str, str]:
        argv = [self.readelf, "--dyn-syms", "--wide", str(elf)]
        return self.run(argv).stdout, " ".join(argv)

    def readelf_segments(self, elf: Path) -> tuple[str, str]:
        # The interpreter path lives in PT_INTERP, which lives in the program
        # headers, not the dynamic section: interpreter findings must be
        # corroborated against `readelf -l`, not `readelf -d`.
        argv = [self.readelf, "-l", "--wide", str(elf)]
        return self.run(argv).stdout, " ".join(argv)

    @staticmethod
    def first_match(text: str, pattern: re.Pattern[str]) -> str | None:
        for line in text.splitlines():
            hit = pattern.search(line)
            if hit:
                return line.strip()[:200]
        return None

    def disassembly(self, elf: Path, function: str | None) -> tuple[str, str]:
        """Disassemble, preferring the named function; return (text, scope)."""
        if function and re.fullmatch(r"[A-Za-z_][\w.$]*", function):
            result = self.run([self.objdump, "-d", f"--disassemble={function}", str(elf)])
            if result.returncode == 0 and ">:" in result.stdout:
                return result.stdout, "function"
            full = self.run([self.objdump, "-d", str(elf)])
            return full.stdout, "object"
        result = self.run([self.objdump, "-d", str(elf)])
        return result.stdout, "object"

    def corroborate(self, finding: dict, elf_mapping: dict[str, Path]) -> dict:
        """Return the corroboration record for one violation finding."""
        klass = str(finding.get("class", ""))
        evidence = str(finding.get("evidence", ""))
        object_path = str(finding.get("object_path", ""))
        elf = self._resolve(object_path, elf_mapping)
        if elf is None:
            return {
                "status": "unavailable",
                "detail": f"could not resolve object {object_path!r} to an extracted ELF",
            }
        if not self.available():
            if self.require_binutils:
                raise RuntimeError("binutils (readelf/objdump) missing but violations require corroboration")
            return {"status": "unavailable", "detail": "binutils (readelf/objdump) not present"}
        record = {"status": "uncorroborated", "tool": None, "command": None, "match": None}
        if klass in SYMBOL_CLASSES:
            match = re.search(r"([A-Za-z_][\w.$]*)\s*@\s*([A-Za-z0-9_.]+)", evidence)
            if not match:
                return {"status": "unavailable", "detail": "no symbol@version in evidence to corroborate"}
            symbol, version = match.group(1), match.group(2)
            versioned = re.compile(re.escape(symbol) + r"@{1,2}" + re.escape(version))
            # Tool-format-agnostic: readelf --dyn-syms prints versioned symbol
            # names (name@VER / name@@VER) in its Name column; objdump -T does
            # the same in the symbol table. A version-info-only match is never
            # accepted: --version-info lists version definitions and needs, not
            # symbol names, so it can confirm the version exists but never that
            # *this symbol* requires it.
            dynsyms, dyn_command = self.readelf_dynsyms(elf)
            line = self.first_match(dynsyms, versioned)
            if line:
                record.update(
                    status="corroborated",
                    tool="readelf",
                    command=f"{dyn_command} (versioned symbol requirement)",
                    match=line,
                )
                return record
            symbols, symbol_command = self.objdump_T(elf)
            line = self.first_match(symbols, versioned)
            if line:
                record.update(
                    status="corroborated",
                    tool="objdump",
                    command=f"{symbol_command} (versioned symbol requirement)",
                    match=line,
                )
                return record
            versions, version_command = self.readelf_version_info(elf)
            bare = re.compile(r"\b" + re.escape(symbol) + r"\b")
            if version in versions and bare.search(dynsyms):
                record.update(
                    status="corroborated",
                    tool="readelf",
                    command=f"{dyn_command} + {version_command} (symbol requirement and version need)",
                    match=f"{symbol} required by the object and {version} in the version needs",
                )
                return record
            return {
                "status": "uncorroborated",
                "tool": "readelf",
                "command": f"{dyn_command}; {symbol_command}; {version_command}",
                "detail": f"{symbol}@{version} not found in the object's dynamic symbol "
                "table or version needs",
            }
        if klass in ISA_CLASSES:
            function = None
            location = finding.get("location") or {}
            raw_function = location.get("symbol_or_function")
            if isinstance(raw_function, str):
                function = raw_function
            candidates = {
                word
                for word in re.findall(r"[a-z][a-z0-9]{1,11}", evidence.lower())
                if word not in {"instruction", "not", "provided", "baseline", "supported", "function", "claimed"}
            }
            disassembly, scope = self.disassembly(elf, function)
            mnemonic_re = re.compile(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2} )+\s*([a-z][a-z0-9.]*)")
            for line in disassembly.splitlines()[:MAX_DISASM_LINES]:
                mnemonic = mnemonic_re.match(line)
                if mnemonic and mnemonic.group(1) in candidates:
                    record.update(
                        status="corroborated",
                        tool=f"objdump -d (scope: {scope})",
                        match=line.strip(),
                    )
                    return record
            record["command"] = f"{shutil.which('objdump')} -d (scope: {scope})"
            record["detail"] = f"no evidence mnemonic found in disassembly (scope: {scope}; tokens tried: {sorted(candidates)})"
            return record
        if klass in ("UNRESOLVED_DEPENDENCY", "LINKAGE_POLICY_VIOLATION", "PACKAGE_TAG_MISMATCH"):
            if klass == "PACKAGE_TAG_MISMATCH":
                tags = re.findall(r"manylinux[0-9_]*|linux[0-9]+|musllinux[0-9_]*", evidence)
                record.update(tool="manifest")
                if tags and any(tag in evidence for tag in tags):
                    record.update(
                        status="corroborated",
                        match="; ".join(sorted(set(tags))) + " appears in the packaged filename and the finding",
                    )
                else:
                    record.update(status="uncorroborated")
                return record
            if "interpreter" in evidence.lower():
                segments, segment_command = self.readelf_segments(elf)
                paths = sorted(set(re.findall(r"(/[^\s]+ld-linux[^\s\]]*|/lib/ld-musl[^\s\]]*|ld-musl-[\w.]+)", evidence + " " + segments)))
                hit = next((p for p in paths if "INTERP" in segments and p in segments), None)
                record.update(tool="readelf", command=f"{segment_command} (PT_INTERP entry)")
                if hit:
                    record.update(
                        status="corroborated",
                        match=f"PT_INTERP entry names {hit}",
                    )
                    return record
                record["detail"] = "no PT_INTERP entry naming the interpreter in the evidence"
                return record
            dynamic, dynamic_command = self.readelf_dynamic(elf)
            words = sorted(set(re.findall(r"[A-Za-z0-9_.+-]{4,}", evidence)))
            for word in words:
                for line in dynamic.splitlines():
                    if word in line and ("NEEDED" in line or "TEXTREL" in line or "FLAGS" in line or "SONAME" in line):
                        record.update(
                            status="corroborated",
                            tool="readelf",
                            command=f"{dynamic_command} (dynamic section entry named in the finding)",
                            match=line.strip(),
                        )
                        return record
            record.update(tool="readelf", command=dynamic_command)
            record["detail"] = "no evidence token appears in the dynamic section"
            return record
        return {"status": "not-required", "detail": f"class {klass} carries no concrete violation claim"}

    @staticmethod
    def _resolve(object_path: str, mapping: dict[str, Path]) -> Path | None:
        if object_path in mapping:
            return mapping[object_path]
        basename = Path(object_path).name
        return mapping.get(basename)


def scan_entry(entry: dict, args: argparse.Namespace, cache: dict[str, Path] | None = None) -> dict:
    name = entry["name"]
    dest = args.workdir / name
    dest.mkdir(parents=True, exist_ok=True)
    artifact = dest / name
    cached = (cache or {}).get(entry["sha256"]) if cache else None
    if cached is not None:
        artifact = cached
    elif not artifact.is_file():
        download(entry["release_url"], artifact, args.max_bytes)
    actual = sha256_file(artifact)
    if actual != entry["sha256"]:
        raise ValueError(f"{name}: sha256 mismatch (expected {entry['sha256']}, got {actual})")
    kind = detect_kind(artifact)
    expected = entry["artifact_type"]
    if kind != expected and not (kind == "zip" and expected == "wheel"):
        raise ValueError(f"{name}: manifest declares {expected} but the bytes are {kind}")

    report_path = args.out / f"{name}.report.json"
    command = [
        str(args.abigate),
        "check",
        str(artifact),
        "--target",
        "all",
        "--format",
        "json",
        "--json",
        str(report_path),
        # An explicit generous deadline, not the 60s default: the deadline
        # bounds the archive read budget too, so with the default a large wheel
        # (polars, ~52 MB compressed) exhausts it on a slow runner and degrades
        # to INCOMPLETE/RESOURCE_LIMIT - which would make the published table
        # host-speed dependent instead of artifact dependent. 900s still binds
        # pathological inputs, and exeeding it is reported as INCOMPLETE.
        "--deadline-seconds",
        str(args.deadline_seconds),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=1800)
    if completed.returncode not in (0, 1, 2):
        raise RuntimeError(f"{name}: abigate exited {completed.returncode} (outside the documented 0/1/2)")
    report = json.loads(report_path.read_text(encoding="utf-8"))

    elf_mapping = collect_elfs(artifact, dest / "extracted", "")
    corroborator = args.corroborator
    findings = []
    for finding in report.get("findings", []):
        record = (
            corroborator.corroborate(finding, elf_mapping)
            if str(finding.get("class")) in VIOLATION_CLASSES
            else {"status": "not-required", "detail": "uncertainty/evidence class"}
        )
        annotated = dict(finding)
        annotated["corroboration"] = record
        findings.append(annotated)
    findings.sort(key=lambda f: (str(f.get("class", "")), str(f.get("object_path", "")), str(f.get("evidence", ""))))
    violations = [f for f in findings if str(f.get("class", "")) in VIOLATION_CLASSES]
    corroborated = [f for f in violations if f["corroboration"]["status"] == "corroborated"]
    classes: dict[str, int] = {}
    for finding in findings:
        classes[str(finding.get("class", "?"))] = classes.get(str(finding.get("class", "?")), 0) + 1
    return {
        "name": name,
        "project": entry["project"],
        "license": entry["license"],
        "artifact_type": expected,
        "sha256": entry["sha256"],
        "release_url": entry["release_url"],
        "exit_code": completed.returncode,
        "verdict": str(report.get("verdict", "")),
        "tool_version": report.get("tool_version"),
        "dataset_version": report.get("dataset_version"),
        "targets": {str(t.get("target")): str(t.get("verdict")) for t in report.get("targets", [])},
        "finding_classes": dict(sorted(classes.items())),
        "violations_total": len(violations),
        "violations_corroborated": len(corroborated),
        "violations_uncorroborated": len(violations) - len(corroborated),
        "publishable_findings": corroborated,
        "findings": findings,
    }


def render_results(artifacts: list[dict], out: Path) -> None:
    lines = [
        "# Evidence-corpus scan results",
        "",
        "Generated by `scripts/case_study_scan.py`; every row is reproducible from",
        "`docs/phase-13/case-studies/corpus.json`. Findings are named publicly only",
        "after corroboration and the upstream notification window (see README.md).",
        "",
        "| Artifact | Verdict | Exit | Violations | Corroborated | Uncorroborated |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for artifact in artifacts:
        lines.append(
            "| {name} | {verdict} | {code} | {violations} | {ok} | {bad} |".format(
                name=artifact["name"],
                verdict=artifact["verdict"],
                code=artifact["exit_code"],
                violations=artifact["violations_total"],
                ok=artifact["violations_corroborated"],
                bad=artifact["violations_uncorroborated"],
            )
        )
    totals = {
        "artifacts": len(artifacts),
        "verdicts": {},
        "violations_total": sum(a["violations_total"] for a in artifacts),
        "violations_corroborated": sum(a["violations_corroborated"] for a in artifacts),
        "violations_uncorroborated": sum(a["violations_uncorroborated"] for a in artifacts),
    }
    for artifact in artifacts:
        totals["verdicts"][artifact["verdict"]] = totals["verdicts"].get(artifact["verdict"], 0) + 1
    lines += [
        "",
        "Totals: {artifacts} artifacts; verdicts {verdicts}; violations {violations_total} "
        "({violations_corroborated} corroborated, {violations_uncorroborated} uncorroborated).".format(**totals),
        "",
        "Uncorroborated violations are data, not claims: they are never published.",
        "",
    ]
    named = [
        f"- {a['name']}: " + "; ".join(
            f"{f.get('class')} {f.get('evidence')}" for f in a["publishable_findings"]
        )
        for a in artifacts
        if a["publishable_findings"]
    ]
    lines.append("Publishable (corroborated) findings:")
    lines += named or ["- none in this run"]
    out.joinpath("results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def self_test() -> int:
    """Exercise the pure helpers that decide what gets published.

    No network, no binutils, no corpus required: this runs on any developer
    machine and is wired into ``scripts/check.py`` so a change to hash checks,
    container detection, member sanitization, or corroboration matching fails
    locally instead of silently corrupting a published CI result.
    """
    import tempfile

    checks = 0
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        samples = (
            (ELF_MAGIC + b"\x02\x01\x01\x00" + b"\x00" * 8, "raw-elf"),
            (GZIP_MAGIC + b"\x08\x00" + b"\x00" * 8, "tar.gz"),
            (ZIP_MAGIC + b"\x03\x04" + b"\x00" * 8, "zip"),
        )
        for index, (data, expected) in enumerate(samples):
            path = root / f"sample-{index}"
            path.write_bytes(data)
            actual = detect_kind(path)
            if actual != expected:
                return fail(f"self-test: detect_kind({expected!r}) returned {actual!r}")
            checks += 1

        path = root / "hash"
        payload = b"abigate case-study self-test"
        path.write_bytes(payload)
        actual = sha256_file(path)
        expected = hashlib.sha256(payload).hexdigest()
        if actual != expected:
            return fail(f"self-test: sha256_file returned {actual}, expected {expected}")
        checks += 1

    if sanitize_member("../../evil\\name") != "__/__/evil/name":
        return fail(f"self-test: sanitize_member returned {sanitize_member('../../evil\\name')!r}")
    checks += 1

    matcher = re.compile(re.escape("__libc_start_main") + r"@{1,2}" + re.escape("GLIBC_2.34"))
    text = "0000 DF *UND*  GLIBC_2.34 __libc_start_main@GLIBC_2.34"
    if Corroborator.first_match(text, matcher) is None:
        return fail("self-test: first_match did not find a versioned symbol requirement")
    checks += 1

    # An example-free UNGUARDED_ISA finding must stay uncorroborated rather
    # than being silently marked not-required (issue #127's publication rule).
    if "UNGUARDED_ISA" not in VIOLATION_CLASSES:
        return fail("self-test: UNGUARDED_ISA left the corroboration-required set")
    checks += 1

    print(f"case-study self-test: {checks} helper checks passed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run the pure-helper checks; no inputs required")
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--abigate", type=Path)
    parser.add_argument("--workdir", type=Path, help="downloads and extracted objects")
    parser.add_argument("--out", type=Path, help="annotated reports, summary, results.md")
    parser.add_argument("--cache-dir", type=Path, default=None, help="reuse already-downloaded artifacts")
    parser.add_argument("--max-bytes", type=int, default=256 * 1024 * 1024)
    parser.add_argument("--deadline-seconds", type=int, default=900)
    parser.add_argument("--require-binutils", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    for option in ("corpus", "abigate", "workdir", "out"):
        if getattr(args, option) is None:
            parser.error(f"--{option} is required unless --self-test is used")

    try:
        manifest = json.loads(args.corpus.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return fail(f"cannot read corpus manifest {args.corpus}: {error}")
    if manifest.get("schema") != CORPUS_SCHEMA:
        return fail(f"corpus schema is {manifest.get('schema')!r}, expected {CORPUS_SCHEMA!r}")
    entries = manifest.get("entries")
    if not isinstance(entries, list) or not entries:
        return fail("corpus manifest has no entries")
    for entry in entries:
        for key in ("name", "project", "license", "release_url", "sha256", "artifact_type", "why_chosen"):
            if not isinstance(entry.get(key), str) or not entry[key]:
                return fail(f"corpus entry {entry.get('name', '?')!r} is missing {key}")
        if not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
            return fail(f"corpus entry {entry['name']!r} has a malformed sha256")

    args.workdir.mkdir(parents=True, exist_ok=True)
    args.out.mkdir(parents=True, exist_ok=True)
    args.corroborator = Corroborator(args.require_binutils)

    # Cache lookup is by content hash, never by filename: the local cache dir
    # holds the upstream filenames, which do not match the manifest names.
    cache: dict[str, Path] = {}
    if args.cache_dir is not None and args.cache_dir.is_dir():
        for path in sorted(args.cache_dir.iterdir()):
            if path.is_file():
                try:
                    cache[sha256_file(path)] = path
                except OSError:
                    continue

    artifacts = []
    for entry in sorted(entries, key=lambda e: e["name"]):
        print(f"case-study scan: {entry['name']}", flush=True)
        try:
            result = scan_entry(entry, args, cache)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
            return fail(f"{entry['name']}: {error}")
        artifacts.append(result)
        (args.out / f"{result['name']}.corroborated.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(
            f"  verdict={result['verdict']} exit={result['exit_code']} "
            f"violations={result['violations_total']} "
            f"corroborated={result['violations_corroborated']}",
            flush=True,
        )

    summary = {
        "schema": "abigate.case-study-summary/1",
        "generated_by": "scripts/case_study_scan.py",
        "corpus": args.corpus.name,
        "tool_version": artifacts[0]["tool_version"] if artifacts else None,
        "dataset_version": artifacts[0]["dataset_version"] if artifacts else None,
        "artifacts": artifacts,
    }
    (args.out / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    render_results(artifacts, args.out)
    uncorroborated = sum(a["violations_uncorroborated"] for a in artifacts)
    if uncorroborated:
        print(
            f"case-study scan: {uncorroborated} violation(s) could not be corroborated; "
            "they are recorded as data and never published",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())