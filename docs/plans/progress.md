# Progress log

## 2027-01-01
- Baseline recorded (see the plan). Docker was not running, so sandbox checks rely on CI.
- The old local `main` has unrelated history and was left alone. Work happens in worktrees branched from `origin/main`.
- Audit of static mode done, top findings reproduced a second time by the reviewer.
- P0 split into five workstreams.
- Windows Defender flagged commands that contained test samples. Decision by John: no attack samples on the Windows PC. Samples made that day were deleted. P0.4 and the scanner comparison move to a VM.
- P0.3 (honest verdicts) reviewed, PR #37 open.
- Landscape research done, direction and P1 written into the plan.
- Next: review P0.1, P0.2 and P0.5. After John approves the direction, start P1.1.
- PRs open: #37 verdicts, #38 this plan, #39 CI and platforms, #40 scan scope, #41 crash isolation (stacked on #40). None merged.
- #40 review: the first version added false HIGH results on anthropics/skills (1 to 5) and doubled the scan time. Fixed, now 1 and about 17 seconds against 15. Linked skill folders are no longer flagged as escapes.
- Follow-ups: the Action should read the policy from the base branch on pull requests. Files reached only through another file outside a skill folder are counted but not flagged.
- Waiting on John: direction (plan section 8) and the VM for P0.4, the sandbox runs and the scanner comparison. VM instructions were handed over separately.
