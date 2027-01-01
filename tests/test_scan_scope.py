"""What gets scanned, and which policy file is allowed to hide it.

Triggers are deliberately harmless: a wildcard tool grant, or an MCP config
that is not valid JSON.
"""

import json
from pathlib import Path

import pytest

import sentinel.cli
from sentinel.cli import main
from sentinel.engine import run_scan_collecting
from sentinel.mcp_server import _check_policy
from sentinel.skillmd import discover_skill_directories, linked_skill_directories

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


def _collection(root):
    _skill(root / "skills" / "one", tools="Read")
    (root / "README.md").write_text("# Skills\n\nRun `pytest` to test.\n", encoding="utf-8")
    (root / "setup.sh").write_text("#!/bin/sh\npip install -e .\n", encoding="utf-8")
    ci = root / ".github" / "workflows"
    ci.mkdir(parents=True)
    (ci / "ci.yml").write_text("on: push\njobs: {}\n", encoding="utf-8")
    hooks = root / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (hooks / "pre-commit.sample").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (root / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    return root


def test_clean_collection_gets_no_extra_report(tmp_path, elsewhere):
    run = run_scan_collecting(str(_collection(tmp_path / "repo")))
    assert [r.skill_name for r in run.reports] == ["one"]
    # the CI workflow is not read, and the note says so
    assert _categories(run) == ["skill_folders_not_scanned"]
    assert ".github/workflows/ci.yml" in run.reports[0].findings[0].summary


def test_files_outside_skill_folders_are_scanned_once(tmp_path, elsewhere):
    root = _collection(tmp_path / "repo")
    (root / "mcp.json").write_text("{not json", encoding="utf-8")
    run = run_scan_collecting(str(root))
    assert len(run.reports) == 2
    assert run.reports[1].skill_name == "repo (files outside skill folders)"
    assert [f.category for f in run.reports[1].findings] == ["mcp_suspicious_launcher"]


def test_own_saved_reports_are_not_scanned_in_the_working_directory(tmp_path, monkeypatch):
    root = _collection(tmp_path / "repo")
    reports = root / ".skilltrace" / "reports"
    reports.mkdir(parents=True)
    (reports / "skilltrace-scan-1.json").write_text("{}", encoding="utf-8")
    (reports / "mcp.json").write_text("{not json", encoding="utf-8")
    monkeypatch.chdir(root)
    run = run_scan_collecting(".")
    assert [f.category for f in run.reports[1].findings] == ["mcp_suspicious_launcher"]
    assert run.reports[1].findings[0].source.endswith("mcp.json")


TYPO = "# pip install reqeusts\n"


def test_outside_unit_reads_top_level_named_and_config_files_only(tmp_path, elsewhere):
    root = tmp_path / "repo"
    _skill(root / "skills" / "one", body="Uses ../../shared/helper.sh first.", tools="Read")
    read = ["install.sh", "tools/named.sh", "shared/helper.sh", ".vscode/setup.sh"]
    unread = ["src/app.sh", "docs/guide.sh", "tests/check.sh", "build/out.sh"]
    for name in read + unread:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(TYPO, encoding="utf-8")
    (root / "README.md").write_text("Run `./tools/named.sh`.\n", encoding="utf-8")
    run = run_scan_collecting(str(root))
    flagged = {
        Path(f.source).relative_to(root).as_posix()
        for f in run.reports[1].findings
        if f.category == "dependency_typosquat"
    }
    assert flagged == set(read)
    note = next(f for f in run.reports[0].findings if f.category == "skill_folders_not_scanned")
    assert note.severity.value == "low"
    assert f"{len(unread)} file(s) outside skill folders not read" in note.summary


def test_archive_finding_inside_a_skill_is_not_repeated(tmp_path, elsewhere):
    root = tmp_path / "repo"
    _skill(root / "skills" / "one", tools="Read")
    (root / "skills" / "one" / "data.zip").write_bytes(b"not a zip")
    (root / "top.zip").write_bytes(b"not a zip")
    run = run_scan_collecting(str(root))
    assert [[f.source for f in r.findings] for r in run.reports] == [["data.zip"], ["top.zip"]]


def test_outside_unit_takes_no_part_in_correlation(tmp_path, elsewhere, monkeypatch):
    root = _collection(tmp_path / "repo")
    _skill(root / "skills" / "two", tools="Read")
    (root / "mcp.json").write_text("{not json", encoding="utf-8")
    seen = []
    monkeypatch.setattr(
        sentinel.cli,
        "apply_correlation",
        lambda reports, **kw: seen.extend(r.skill_name for r in reports) or [],
    )
    run = run_scan_collecting(str(root))
    assert seen == ["one", "two"]
    assert len(run.reports) == 3


def test_skipped_test_skills_are_named_unless_referenced(tmp_path, elsewhere):
    root = tmp_path / "repo"
    _skill(root / "skills" / "one", tools="Read")
    _skill(root / "tests" / "demo")
    run = run_scan_collecting(str(root))
    assert [r.skill_name for r in run.reports] == ["one"]
    note = [f for f in run.reports[0].findings if f.category == "skill_folders_not_scanned"]
    assert len(note) == 1 and "tests/demo" in note[0].summary

    _skill(root / "skills" / "one", body="Then follow ../../tests/demo/SKILL.md.", tools="Read")
    run = run_scan_collecting(str(root))
    assert {r.skill_name for r in run.reports} == {"one", "demo"}
    assert "skill_folders_not_scanned" not in _categories(run)
    assert GRANT in _categories(run)


def test_ordinary_words_do_not_pull_in_test_folders(tmp_path):
    _skill(tmp_path / "one", body="Run the tests and check the spec.")
    _skill(tmp_path / "tests")
    assert discover_skill_directories(tmp_path) == [tmp_path / "one"]


def test_symlinked_skill_folder_is_reported_not_followed(tmp_path, elsewhere):
    outside = _skill(tmp_path / "shared" / "linked")
    root = tmp_path / "root"
    _skill(root / "real", tools="Read")
    try:
        (root / "linked").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks need privileges on this host")
    run = run_scan_collecting(str(root))
    assert [r.skill_name for r in run.reports] == ["real"]
    assert "linked" in next(
        f.summary for f in run.reports[0].findings if f.category == "skill_folders_not_scanned"
    )


def test_linked_directories_ignore_real_and_already_scanned_folders(tmp_path, monkeypatch):
    skill = _skill(tmp_path / "linked")
    assert linked_skill_directories(tmp_path, []) == []
    monkeypatch.setattr(type(skill), "is_symlink", lambda self: self == skill)
    assert linked_skill_directories(tmp_path, []) == [skill]
    assert linked_skill_directories(tmp_path, [skill]) == []
