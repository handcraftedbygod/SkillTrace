"""What gets scanned, and which policy file is allowed to hide it.

Triggers are deliberately harmless: a wildcard tool grant, or an MCP config
that is not valid JSON.
"""

import json

import pytest

from sentinel.cli import main
from sentinel.engine import run_scan_collecting
from sentinel.mcp_server import _check_policy

GRANT = "frontmatter_broad_tool_grant"
CONFIG = f"suppressions:\n  - rule: {GRANT}\n    reason: test waiver\n"


def _skill(path, body="Says hello.", tools='"*"'):
    path.mkdir(parents=True, exist_ok=True)
    (path / "SKILL.md").write_text(
        f"---\nname: {path.name}\ndescription: Synthetic inert fixture.\n"
        f"allowed-tools: {tools}\n---\n\n{body}\n",
        encoding="utf-8",
    )
    return path


def _categories(run):
    return [f.category for r in run.reports for f in r.findings]


@pytest.fixture
def elsewhere(tmp_path, monkeypatch):
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    return cwd


def test_config_inside_target_is_not_applied(tmp_path, elsewhere):
    skill = _skill(tmp_path / "skill")
    (skill / ".skilltrace.yml").write_text(CONFIG, encoding="utf-8")
    run = run_scan_collecting(str(skill))
    assert GRANT in _categories(run)
    assert "policy_not_applied" in _categories(run)
    assert run.reports[0].suppressed_count == 0
    assert "was not applied" in run.stderr


def test_config_applies_for_the_working_directory_and_explicit_path(tmp_path, monkeypatch):
    skill = _skill(tmp_path / "skill")
    config = skill / ".skilltrace.yml"
    config.write_text(CONFIG + "ignore_paths:\n  - notes.txt\n", encoding="utf-8")
    (skill / "notes.txt").write_text("hello\n", encoding="utf-8")
    monkeypatch.chdir(skill)
    for run in (run_scan_collecting("."), run_scan_collecting(".", config=str(config))):
        assert GRANT not in _categories(run)
        assert "policy_not_applied" not in _categories(run)
        warnings = " ".join(run.reports[0].policy_warnings)
        assert ".skilltrace.yml" in warnings
        assert "removed 1 file(s)" in warnings
        assert "policy applied from" in run.stderr


def test_untrusted_caller_never_takes_config_from_target(tmp_path, monkeypatch):
    skill = _skill(tmp_path / "skill")
    config = skill / ".skilltrace.yml"
    config.write_text(CONFIG, encoding="utf-8")
    monkeypatch.chdir(skill)
    run = run_scan_collecting(".", trust_target_config=False)
    assert GRANT in _categories(run)
    refused = run_scan_collecting(".", config=str(config), trust_target_config=False)
    assert refused.exit_code == 7
    payload = json.loads(_check_policy({"path": str(skill)})["content"][0]["text"])
    assert payload["applied_to_scan_skill"] is False


def test_pre_commit_ignores_config_shipped_inside_a_skill(tmp_path, elsewhere):
    skill = _skill(elsewhere / "skill")
    (skill / ".skilltrace.yml").write_text(CONFIG + "fail_on: critical\n", encoding="utf-8")
    argv = ["pre-commit", str(skill / "SKILL.md"), "--fail-threshold", "medium", "--quiet"]
    assert main(argv) == 1
