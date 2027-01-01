# SkillTrace plan, January 2027

Status: P0 is settled and in progress. The direction section is filled in once the landscape and comparison work is done.

Gaps that are not fixed yet are described by class, not with working examples.

## 1. Findings

Measured on Windows 11, Python 3.10, commit `8cb29ff`, no Docker.

| Check | Linux CI | Windows |
|---|---|---|
| Tests | pass | 540 passed, 3 failed, 10 skipped |
| Benchmark (95 fixtures) | 45/45 caught, 0/50 false positives | 44/45 caught, 0/50 false positives |

The Windows failures were invisible because CI only runs on Linux. The missed fixture is `symlink-escape`: git on Windows checks the link out as a text file.

Found by reading the code and probing with inert fixtures. Each was reproduced:

1. **A skill can switch the scanner off.** A policy file inside a local target is loaded automatically, so a downloaded skill can suppress its own findings. Remote scans already refuse this.
2. **Files outside a skill folder are never read** when the target contains at least one `SKILL.md` further down. Skills under `tests/` or `fixtures/` are skipped with no message.
3. **"Looks safe to use" is claimed without evidence.** A static scan of `examples/malicious/runtime-beacon` prints that verdict, and lists an invocation as attempted when nothing ran.
4. **One malformed file crashes the scan.** In a collection, one bad skill loses the report for all of them. Some large inputs take over 45 seconds.
5. **Static rules stop at a short list of file types and shapes.** Decode-and-run and download-and-run are mostly covered in prose and Python, and mostly missed in shell, PowerShell, Node, package lifecycle scripts, and files with unusual extensions.
6. **Some scripts never reach the sandbox and the report does not say so**, for example PowerShell, or scripts past the run quota.

The perfect benchmark score did not show any of this, because the fixtures were written from the rules.

## 2. P0 workstreams

Every workstream needs: full test suite passing, no benchmark regression, and a regression test for each fixed bypass.

### P0.1 Scan scope and trust
Goal: a target cannot hide files or findings from the scan.
Files: `policy.py`, `cli.py`, `skillmd.py`, `precommit.py`.
Accept when: policy files inside the target are not applied unless they are the user's own (working directory) or passed with `--config`; any applied ignore rule is visible in the report; leftover root files are scanned; skipped skill folders are reported.
Risk: people relying on auto-discovery from another directory must pass `--config`. Documented in the changelog.

### P0.2 Crash isolation
Goal: bad input gives a finding, never a lost report.
Files: `cli.py`, `skillmd.py`, `sandbox.py`. Sequenced after P0.1 because both touch `cli.py`.
Accept when: every known crash input produces a report, and one bad skill does not affect others.

### P0.3 Honest verdicts
Goal: the report never claims more than was checked.
Files: `report.py`, `console.py`, `pr_comment.py`.
Accept when: no static-only or partial scan says "safe"; commands that did not run are not listed as attempted. JSON keys stay the same.

### P0.4 Static detection gaps
Goal: cover the missing languages, file types and shapes, and bound the slow patterns.
Files: `heuristics.py`, `static_checks.py`, `artifacts.py`, `mcp.py`, `benchmarks/`.
Accept when: each class has a malicious fixture and a harmless look-alike, with 0 false positives.
Risk: false positives on installers. Plain installer patterns stay MEDIUM.

### P0.5 Platform and repo hardening
Goal: the same results on Windows, macOS and Linux, and a supply chain that fits a security tool.
Files: `tests/`, `benchmarks/run.py`, `.github/`, `CHANGELOG.md`.
Accept when: CI runs static tests on all three systems, tests do not depend on terminal color, actions are pinned to commits, and workflow permissions are minimal.

PR #36 already fixes the stale install examples and is waiting for review, so it is not repeated here.
