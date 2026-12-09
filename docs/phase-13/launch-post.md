# Launch post brief

Status: **draft brief only, not publishable.** The post is blocked on Track C
evidence: it needs at least one corroborated, reproducible finding from the
real-artifact corpus. Do not publish placeholder findings or aggregate numbers
that have not been reproduced.

## Positioning

One sentence: *abigate statically checks whether a Linux release artifact can
actually run on the distro and CPU generation you claim to support — before a
user finds out with `Illegal instruction` or `GLIBC_2.38 not found`.*

Lead with the two failure modes, not the architecture. The formal model
(targets, verdicts, invariants) comes after the reader recognizes their own
problem.

## Working titles

- "Your CI runner has AVX2. Your users' RHEL 8 boxes don't."
- "I statically scanned N popular Linux release artifacts for RHEL 8 — here is
  what would have crashed."
- "Stop shipping `GLIBC_2.38 not found`: a no-execution compatibility gate for
  Linux artifacts."

## Audience

Maintainers of Linux release artifacts: Rust, C/C++, Go, and Python native
packaging, plus anyone shipping tarballs, debs, rpms, or container images from
CI. They already know `objdump` and `auditwheel`; they do not have a single
check that covers symbols, ISA, dependencies, and packages without running the
artifact.

## Outline (target length 1,200-1,800 words)

1. **The two failures** — a SIGILL from an AVX2 code path on an older Xeon, and
   a `GLIBC_2.38 not found` from a runner upgrade. Concrete, short, no drama.
2. **Why the status quo misses them** — `objdump | grep GLIBC_` sees one
   binary and no ISA; `auditwheel` is wheels-only and blind to instructions;
   `ldd` needs to run untrusted code. Each tool is good at its job; none
   answers the combined question.
3. **What abigate does** — one static pass, `PASS` / `FAIL` / `INCOMPLETE` per
   target, evidence per finding, no execution. Link the README "What it looks
   like" block and the INCOMPLETE guide.
4. **The findings** — the Track C results. Named examples only after
   corroboration and maintainer notification; aggregate counts in a table;
   every claim links to a committed manifest entry (artifact URL, SHA-256,
   abigate version, exact command).
5. **What it cannot do** — x86-64 only until v0.2, no kernel syscall floor, no
   runtime proof, dispatch stays conservative, and abigate cannot yet assert
   `PASS` on its own release binary (issue #84). Say this before a commenter
   does.
6. **Try it** — `uvx abigate@<version> --version` and one check command against
   a fixture, then the GitHub Action snippet. Link the comparison page.
7. **Call to action** — run it on your release artifact, report INCOMPLETEs
   through the issue form, and star the repo if it saved a release.

## Evidence rules for section 4

- Every named artifact has a committed manifest entry with the download URL,
  SHA-256, abigate version, target list, and the exact command.
- Every named `FAIL` is corroborated by at least one independent tool
  (`readelf` symbol versions, `objdump` disassembly, or `elfx86exts` for ISA).
- Anything abigate could not decide is reported as an `INCOMPLETE` count, never
  as a finding.
- Maintainers are notified before publication with a reasonable response
  window. If they state the requirement is deliberate, the case is reframed as
  a documented-versus-actual mismatch or dropped.
- No customer or proprietary binaries; no claims of vulnerabilities, only
  compatibility evidence.
- Do not state or imply that the release dogfood gate asserts `PASS`; it
  records conservative ISA and dispatch verdicts instead.

## Channels and sequence

1. Publish the post at a stable URL and commit its source under
   `docs/phase-13/`.
2. Open a GitHub Discussion linking it, with the comparison and INCOMPLETE
   guides as pinned follow-ups.
3. Cross-post: Show HN, r/rust, r/linux, lobste.rs, This Week in Rust
   submission. One channel per day, not a blast.
4. Answer questions in the first 48 hours; fold recurring questions into the
   README FAQ.

## Success measures (four weeks)

- At least one external issue or discussion with a real artifact.
- At least one external pull request.
- Registry downloads and GitHub traffic above the launch-week baseline, with
  the trend recorded in `WORKFLOW_STATE.md`.
- If none of these move, treat it as a positioning problem, not a feature
  backlog problem, and revisit the framing before adding scope.
