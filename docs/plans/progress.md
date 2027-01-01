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
