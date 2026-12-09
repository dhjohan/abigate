# Alternatives: when to reach for what

abigate overlaps with several established tools. This page states what each
tool is for and where the scope differs, so you can pick the smallest tool that
answers your question. It is a scope comparison, not a quality ranking, and it
reflects each project's published scope as of December 2026; corrections are
welcome through an issue.

## The short version

| Tool | What it answers | What it does not cover |
|---|---|---|
| **abigate** | Can this Linux ELF, archive, wheel, Node package, or image run on this architecture + CPU level + OS/ABI target? Gives `PASS` / `FAIL` / `INCOMPLETE` per target with instruction and symbol evidence, and never executes the artifact. | Kernel syscall floors, AArch64 artifacts (v0.2), ABI diffs between two library versions. |
| **linux-abi-scan** (`rustcommons/linux-abi-tools`) | Does this x86_64 ELF satisfy a distro preset or an explicit glibc/kernel floor? Std-only Rust. | CPU ISA scanning, formats other than ELF, verdicts for archives/wheels/images. |
| **elfx86exts** | Which x86 CPU instruction-set extensions this ELF or Mach-O uses. | Any target policy or verdict, symbol/glibc checks, archives, packages. Links Capstone (C). |
| **auditwheel** (PyPA) | Is this Python wheel manylinux/musllinux compliant, and can it be repaired? Checks external shared libraries and symbol versions. | Non-wheel artifacts, CPU instruction scans; repair needs Linux, Python, and `patchelf`. |
| **lddtree** (pax-utils) and similar | What the `DT_NEEDED` dependency tree of an ELF is. | CPU/ABI policy, verdicts, instruction evidence. |
| **libabigail** (`abidiff`, `abicompat`, `abipkgdiff`) | Did the ABI change between two builds of a library or package? Often needs debug info. | Whether one release artifact runs on a target OS + CPU; a different question. |
| **abi-compliance-checker** | Are two versions of a library API/ABI compatible? | Same as libabigail: version-to-version comparison, not artifact-to-target. |
| **rpminspect** | Does an RPM deviate from Fedora/RHEL policy? | Non-RPM artifacts, portable static gate, pure-Rust installation; C/distro tooling. |
| `objdump -T \| grep GLIBC_`, `readelf -d` | Whatever one-liner someone wrote. | Transitive dependencies, instruction-level ISA checks, archives/images, repeatable verdicts. |

## What abigate adds

- **One pass over the union of the checks.** A single artifact produces symbol
  floors, declared and observed instruction requirements, dependency closure,
  and package/image tag consistency together, with per-finding evidence.
- **Inputs other than a bare ELF.** Bounded tar/tar.gz/tar.zst/zip readers,
  Python wheels, Node native packages, `docker save` and OCI layout images, with
  per-member and per-layer provenance.
- **`INCOMPLETE` as a first-class result.** Anything unproven is reported and
  gated, never rounded up to `PASS`.
- **No execution and no system tooling.** Pure-Rust runtime dependencies, magic
  bytes rather than filenames, no `patchelf`, `ldd`, Capstone, libabigail, or
  Docker daemon.

## What abigate does not do (yet)

- **Kernel syscall floors.** `linux-abi-scan` models kernel and heuristic
  syscall requirements; abigate currently checks glibc/musl symbol floors and
  CPU ISA, not kernel versions. If syscall floors are your question, use that
  tool today.
- **AArch64 artifacts.** They are `INCOMPLETE` by design until v0.2
  (`.gopclntab` support is also v0.2). The release binary runs on aarch64
  hosts, but it analyzes x86-64 inputs.
- **ABI diffs between library versions.** That is libabigail's and
  abi-compliance-checker's job.
- **Runtime proof.** No static tool can prove runtime behavior on a specific
  machine; abigate reports compatibility evidence for the analyzed bytes.

## When to use something else

- Repairing a Python wheel for manylinux: `auditwheel` is the standard and
  does the repair. Run abigate afterwards to catch the C-extension compiled
  with AVX2 that auditwheel's checks cannot see.
- Comparing two releases of your own library for ABI breakage: libabigail or
  abi-compliance-checker.
- Kernel syscall floors on x86_64 ELF: `linux-abi-scan`.
- A quick "which extensions does this binary use" report: `elfx86exts`.
- RPM policy compliance: `rpminspect`.

The union is the point: most teams currently glue `objdump`, `readelf`,
`elfx86exts`, `lddtree`, and manual unpacking together. abigate is the
portable, no-execution version of that pipeline when the question is "will this
release artifact run on this target?"
