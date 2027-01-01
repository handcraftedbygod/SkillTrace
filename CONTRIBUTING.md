# Contributing

The most useful contribution to SkillTrace is a new heuristic plus the fixture that justifies it, real attack shapes are what keep this tool honest, not speculative ones.

## Add a detection rule in 15 minutes

This walks through a small static rule: warn when `SKILL.md` has no `description`.

1. Install: `pip install -e ".[dev]"`
2. Add a failing test to the end of `tests/test_heuristics.py`:

```python
def test_missing_description_is_flagged(tmp_path):
    (tmp_path / "SKILL.md").write_text("---\nname: demo\n---\n\nCount words.\n", encoding="utf-8")
    findings = run_heuristics(tmp_path)
    assert [f.category for f in findings] == ["missing_description"]
```

3. Run `pytest -q tests/test_heuristics.py -k missing_description`. It should fail.
4. In `run_heuristics` in `sentinel/heuristics.py`, add this directly under `if metadata is not None:`

```python
        if not metadata.description:
            findings.append(
                Finding(
                    category="missing_description",
                    severity=Severity.LOW,
                    summary="SKILL.md has no description",
                    source=str(metadata.path),
                )
            )
```

5. Run the test again. It should pass.
6. Check you added no noise: `pytest -q` and `python -m benchmarks.run --fail-on-regression`.

For a real rule, also:

- Pick `severity` and `confidence` by how certain the detection method is, not only how bad a true positive would be (see "Why severity and confidence are separate axes" in `docs/DESIGN.md`).
- Link a real skill, advisory or paper that shows the pattern. Behavioral checks go in `sentinel/sandbox.py`.
- Think about the false positive, and add a test that would trip it.
- A readable label for the category can go in `FINDING_CATEGORY_LABELS` in `sentinel/report.py`.
- If you add a folder under `examples/`, add its expected risk level to the `known-results` job in `.github/workflows/ci.yml`.

## Adding a fixture without a new heuristic

Also welcome: a fixture demonstrating that an *existing* check does or doesn't fire correctly on a real-world shape you found. Drop it under the matching `examples/clean`, `examples/malicious`, or `examples/edge-case` directory with a `SKILL.md` that states plainly it's a synthetic/inert test fixture.

## Running the tests

```
pip install -e ".[dev]"
pytest
```

The unit tests run without Docker or a live LLM API key. CI also builds and runs the real sandbox against known fixtures in `examples/` (the `sandbox-integration` job in `.github/workflows/ci.yml`).

## Reporting a security issue

Not here, see [SECURITY.md](SECURITY.md).
