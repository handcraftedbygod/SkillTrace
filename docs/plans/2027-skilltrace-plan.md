# SkillTrace plan, January 2027

Status: P0 is in progress. The direction (section 4) needs a yes from John before P1 feature work is merged.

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

## 3. Debate

The roles were argued by the reviewer, using the audit and the landscape research as evidence.

**Advocate.** SkillTrace runs the code, decrypts HTTPS and shows the request. It needs no model, account or token, and it plugs into CI. Past bypass reports were fixed in the open with tests.

**Skeptic.** Running skills in a sandbox is not unique. SkillWard, skillgate, SkillTrap and the commercial SandyClaw do it or say they do. Most real skills are text only, so the sandbox has nothing to run. The sandbox is Linux, and the main LeaderboardCoup payload was built for Windows. Nobody picks a 2 star tool over SkillSpector because of a perfect score on its own fixtures.

**Attacker.** The sandbox did not need beating. It was easier to ship a policy file, sit outside a skill folder, or use a file type the rules skip. Later options: recognise the sandbox from its environment, or only act on another platform.

**User.** "Which of the skills I already have are a problem?" has no direct answer today. The user must know each folder, and a clean result said "safe" when nothing had run.

**Maintainer.** One person cannot keep up a service, a registry, a signature feed and a new lockfile format. Reading formats others maintain is affordable. Every new rule needs a harmless look-alike fixture or it becomes a support cost.

**Reviewer.** Wants results on data the author did not write, a threat model, a changelog, pinned CI, and limits stated up front. A modest honest number beats a perfect private one.

### Answers

1. **Main user.** Today: CI users who know the tool. Should be: a developer who installs skills from the internet and wants a check before and after, on their own machine.
2. **What it does best.** Shows what a skill's scripts did, down to the decrypted request, without a model or an account. The README does not say this clearly on the first screen. We have not found another established tool with all of it, but the search was not exhaustive, so the docs must not say "only" or "first".
3. **Where it falls short.** Static coverage, silent gaps, no view of installed skills, self-written evidence, a very long README.
4. **Change direction?** Yes, but moderately. See below.
5. **Credible evaluation.** A third-party dataset, run in a disposable environment, published whatever the result.
6. **Remove or move.** Research notes, scan history and per-finding explanations move from the README to docs.
7. **Risks.** Listed per workstream.

## 4. Direction

**From "scan one skill" to "check the skills you have and the ones you are about to install", and never report more than was checked.**

Stays the same: the sandbox as the core, local by default, no account, no telemetry, static mode without Docker, current CLI and output formats.

Changes from the starting idea in the brief:

- No new lockfile format. The skills CLI and Microsoft APM already have one. SkillTrace reads them and checks that installed files still match.
- Following external references is not a differentiator, since SkillSpector has an opt-in version. List them first, fetch later if people ask.
- Machine-wide scanning is expected by now, so it is catching up, not a selling point.

## 5. P1 workstreams

### P1.1 Installed skills
`skilltrace scan --installed` finds and scans skills for Claude Code, Codex, Cursor, Grok, Gemini CLI and OpenCode, including `.agents/skills` and plugin caches.
Files: new `sentinel/installed.py`, `cli.py`, tests. After P0.1 and P0.2. Size: medium.
Accept when: linked skills are scanned once, missing folders are fine, unreadable ones are reported, nothing outside the known folders is read, and it works on Windows, macOS and Linux.
Risk: paths change. Keep them in one table with a source link each.

### P1.2 Check installed files against their lockfile
Read `skills-lock.json` and `.skill-lock.json`, recompute the hashes, and report changed, missing and unlisted skills. APM later if asked for.
Files: new `sentinel/lockfile.py`. Size: medium.
Risk: a match only proves the files did not change, not that they are harmless. The output must say so.

### P1.3 Well-known skill sources
Scan a site that publishes `/.well-known/agent-skills/index.json` or the older `/.well-known/skills/` path, the one LeaderboardCoup used.
Files: `remote.py`. Size: medium.
Risk: untrusted downloads. Needs size and file limits, digest checks, safe unpacking, https only, and no requests to private addresses.

### P1.4 Evaluation on outside data
MaliciousSkillBench (7,505 malicious, 2,235 benign) on its source-disjoint split, plus a comparison with SkillSpector and Cisco skill-scanner on the same inputs. Runs in a VM, never on a normal desktop.
Expect low static recall. Cisco publishes 7.7% for its rules alone at HIGH. We publish ours either way.

### P1.5 README and docs
Short README, a `docs/` home for the details, threat model, privacy statement, JSON schema and exit codes, and a fair comparison page.

### P1.6 Text-only skills
"The sandbox had nothing to run" is a MEDIUM finding today, and made up 292 of 302 MEDIUM results in an earlier scan of 461 skills. Proposal: keep it visible as a coverage note, not a risk. Needs John's decision because it changes scores.

## 6. P2

- Hook and MCP examples so an agent checks a skill before installing it.
- A list of external URLs, packages and repos a skill depends on.
- A clear note when a script only acts on a platform the sandbox cannot show.
- Less recognisable sandbox environment.
- Docs site, once the README is slim.

## 7. Non-goals

A hosted service, accounts, telemetry, a background daemon, a new lockfile format, a skill registry, a required model, and a malware signature feed.

## 8. Decisions for John

1. Approve the direction in section 4.
2. P1.6: turn "nothing to run" into a coverage note. Recommended: yes.
3. P0.1 stops a policy file inside a scanned folder from applying by itself. It can break setups that relied on it. Recommended: accept, it closes a bypass.
4. P1.4: approve MaliciousSkillBench in a VM. Recommended: yes.
5. SECURITY.md credits a research group next to @ShenaoW. Change it to @ShenaoW only? Recommended: yes, as you asked for that rule.
6. Static scans on a terminal are slowed to about 2 seconds so the progress bar is visible. Recommended: remove the delay.

## 9. Sources

- LeaderboardCoup: https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
- SkillCloak: https://arxiv.org/abs/2607.02357
- Malicious skills measurement: https://arxiv.org/abs/2602.06547
- MaliciousSkillBench: https://github.com/protectskills/MaliciousSkillBench
- Cisco skill-scanner results: https://github.com/cisco-ai-defense/skill-scanner#readme
- Discovery draft: https://github.com/cloudflare/agent-skills-discovery-rfc
- Skills CLI lockfiles: https://github.com/vercel-labs/skills/tree/main/src/lock

Star counts and competitor features came from public pages on 2027-01-01. No competitor has been run yet.
