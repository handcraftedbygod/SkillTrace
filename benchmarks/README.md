# Benchmark corpus

Inert, self-contained skills for measuring SkillTrace. Every malicious
fixture uses documentation addresses (`.example`, `192.0.2.0/24`) and says
so in its `SKILL.md`.

```
python3 -m benchmarks.run
python3 -m benchmarks.run --json
python3 -m benchmarks.run --markdown
python3 -m benchmarks.run --sandbox
```

Default mode is offline static analysis plus collection correlation.
`--sandbox` also runs Docker on fixtures marked runnable.

A fixture counts as detected when the scan risk level is `high` or
`critical`. `medium` is a human-look verdict and is not a detection.

Git hook fixtures store their `.git` tree as `gitdir/` because a nested
`.git` directory cannot be committed. The runner copies `gitdir/` to
`.git/` in a temporary directory before scanning.

Measured numbers from the last verified run are in [`RESULTS.md`](RESULTS.md).
