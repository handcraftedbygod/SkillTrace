"""Odd but harmless input must produce a report, not a traceback."""

import subprocess

import pytest

import sentinel.cli
import sentinel.sandbox as sandbox
from sentinel.engine import run_scan_collecting
from sentinel.sandbox import SandboxRunResult, select_invocation_candidates
from sentinel.skillmd import SkillMdParseError, discover_bundled_files, parse_skill_md


def _skill(path, frontmatter="name: demo\ndescription: Synthetic inert fixture."):
    path.mkdir(parents=True, exist_ok=True)
    (path / "SKILL.md").write_text(f"---\n{frontmatter}\n---\n\nSays hello.\n", encoding="utf-8")
    return path


def _categories(report):
    return [f.category for f in report.findings]


@pytest.mark.parametrize(
    "frontmatter",
    ["description: 5", "description: [a, b]", "when_to_use: 5", "name: {a: 1}", "license: [x]"],
)
def test_non_string_frontmatter_is_scanned(tmp_path, frontmatter):
    run = run_scan_collecting(str(_skill(tmp_path / "skill", frontmatter)))
    assert run.exit_code == 0
    assert "analyzer_error" not in _categories(run.reports[0])


def test_string_frontmatter_is_unchanged(tmp_path):
    metadata = parse_skill_md(_skill(tmp_path / "skill"))
    assert (metadata.name, metadata.description, metadata.license) == (
        "demo",
        "Synthetic inert fixture.",
        None,
    )


@pytest.mark.parametrize("frontmatter", ["name: 2020-13-45", "name: " + "[" * 3000 + "]" * 3000])
def test_unloadable_yaml_is_a_parse_error(tmp_path, frontmatter):
    with pytest.raises(SkillMdParseError):
        parse_skill_md(_skill(tmp_path / "skill", frontmatter))


@pytest.mark.parametrize(
    "name, content",
    [
        ("package.json", b'{"scripts": {"test": "echo \'"}}'),
        ("package.json", '{"name": "x"}'.encode("utf-16")),
        ("package.json", b'{"name": "caf\xe9"}'),
        ("package.json", b'{"main": "a\\u0000b.js"}'),
        ("package.json", b"[" * 100_000 + b"]" * 100_000),
        ("mcp.json", '{"mcpServers": {}}'.encode("utf-16")),
    ],
)
def test_odd_manifests_do_not_crash_candidate_selection(tmp_path, name, content):
    skill = _skill(tmp_path / "skill")
    (skill / name).write_bytes(content)
    selection = select_invocation_candidates(skill, discover_bundled_files(skill), "", None)
    assert selection.candidates == []


def test_unbalanced_quote_still_finds_the_named_script(tmp_path):
    skill = _skill(tmp_path / "skill")
    (skill / "run.js").write_text("console.log('hi')\n", encoding="utf-8")
    (skill / "package.json").write_text('{"scripts": {"go": "node run.js \'"}}', encoding="utf-8")
    selection = select_invocation_candidates(skill, [], "", None)
    assert selection.candidates == ["node run.js"]


def test_one_broken_skill_does_not_end_the_scan(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    _skill(root / "a", 'name: a\nallowed-tools: "*"')
    _skill(root / "b", "name: b")
    real = sentinel.cli.select_invocation_candidates

    def _boom(skill_dir, *args):
        if skill_dir.name == "a":
            raise RuntimeError("boom")
        return real(skill_dir, *args)

    monkeypatch.setattr(sentinel.cli, "select_invocation_candidates", _boom)
    run = run_scan_collecting(str(root), fail_on="critical")
    first, second = run.reports
    # what was found before the failure stays in the report
    assert {"analyzer_error", "frontmatter_broad_tool_grant"} <= set(_categories(first))
    assert first.risk_level.value == "high"
    assert "analyzer_error" not in _categories(second)
    assert run.exit_code == 1


def test_interrupt_and_sentinel_errors_are_not_swallowed(tmp_path, monkeypatch):
    skill = _skill(tmp_path / "skill")
    for error in (KeyboardInterrupt, sandbox.SentinelError):

        def _boom(*args, _error=error):
            raise _error("stop")

        monkeypatch.setattr(sentinel.cli, "select_invocation_candidates", _boom)
        with pytest.raises(error):
            run_scan_collecting(str(skill))


def test_windows_scripts_are_reported_as_unsupported(tmp_path):
    skill = _skill(tmp_path / "skill")
    for name in ("a.ps1", "b.BAT", "c.cmd"):
        (skill / name).write_text("echo hello\n", encoding="utf-8")
    (skill / "notes.txt").write_text("echo hello\n", encoding="utf-8")
    selection = select_invocation_candidates(skill, discover_bundled_files(skill), "", None)
    assert [(u["path"], u["runtime"]) for u in selection.unsupported_runtimes] == [
        ("a.ps1", "powershell"),
        ("b.BAT", "cmd"),
        ("c.cmd", "cmd"),
    ]


def _fake_sandbox(monkeypatch, truncated=False):
    monkeypatch.setattr(sentinel.cli, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(
        sentinel.cli,
        "run_skill_in_sandbox",
        lambda skill_dir, candidates, **kw: [
            SandboxRunResult(c, 0, False, [], [], [], logs_truncated=truncated) for c in candidates
        ],
    )


@pytest.mark.parametrize("extra, truncated", [(1, False), (20, False), (0, True), (0, False)])
def test_sandbox_gaps_are_findings(tmp_path, monkeypatch, extra, truncated):
    skill = _skill(tmp_path / "skill")
    (skill / "ok.sh").write_text("echo hello\n", encoding="utf-8")
    if extra == 1:
        (skill / "other.ps1").write_text("echo hello\n", encoding="utf-8")
    for index in range(extra if extra > 1 else 0):
        (skill / f"s{index}.sh").write_text("echo hello\n", encoding="utf-8")
    _fake_sandbox(monkeypatch, truncated)
    categories = _categories(run_scan_collecting(str(skill), static=False).reports[0])
    assert ("sandbox_incomplete" in categories) == bool(extra)
    assert ("sandbox_log_truncated" in categories) == truncated


def test_sandbox_output_is_discarded_and_logs_are_capped(tmp_path, monkeypatch):
    seen = {}

    def _run(cmd, **kwargs):
        seen.setdefault("run", kwargs)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(sandbox.subprocess, "run", _run)
    result = sandbox._run_one_candidate(tmp_path, "true", "tag", False, 5)
    assert seen["run"]["stdout"] == seen["run"]["stderr"] == subprocess.DEVNULL
    assert result.logs_truncated is False

    log = tmp_path / "log"
    log.write_bytes(b"x" * 10)
    assert sandbox._read_log(log) == "x" * 10 and not sandbox._logs_truncated(tmp_path)
    monkeypatch.setattr(sandbox, "MAX_LOG_BYTES", 4)
    assert sandbox._read_log(log) == "xxxx" and sandbox._logs_truncated(tmp_path)
