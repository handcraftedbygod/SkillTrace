"""Pre-commit hook schema, path resolution, and hook execution."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from sentinel.cli import main
from sentinel.precommit import resolve_pre_commit_targets

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
HOOKS_FILE = ROOT / ".pre-commit-hooks.yaml"

MINIMAL_SKILL_MD = """---
name: {name}
description: A minimal test skill.
---

Count the words.
"""


@pytest.fixture(autouse=True)
def _isolated_cwd(tmp_path_factory, monkeypatch):
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))


def _write_skill(path: Path, *, name: str | None = None, script: str | None = None) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    (path / "SKILL.md").write_text(MINIMAL_SKILL_MD.format(name=name or path.name), encoding="utf-8")
    if script is not None:
        scripts = path / "scripts"
        scripts.mkdir(exist_ok=True)
        (scripts / "run.py").write_text(script, encoding="utf-8")
    return path


def test_pre_commit_hooks_yaml_matches_schema():
    data = yaml.safe_load(HOOKS_FILE.read_text(encoding="utf-8"))
    assert isinstance(data, list) and data
    hook = data[0]
    for key in ("id", "name", "description", "entry", "language"):
        assert key in hook, key
    assert hook["id"] == "skilltrace"
    assert hook["language"] == "python"
    assert hook["entry"] == "skilltrace pre-commit"
    assert hook["pass_filenames"] is True
    assert "skill" in hook["files"].lower()


def test_changed_files_resolve_to_deduplicated_skill_directories(tmp_path):
    foo = _write_skill(tmp_path / "skills" / "foo", script="print('foo')\n")
    bar = _write_skill(tmp_path / "skills" / "bar", script="print('bar')\n")
    resolved = resolve_pre_commit_targets(
        [
            str(foo / "SKILL.md"),
            str(foo / "scripts" / "run.py"),
            str(bar / "SKILL.md"),
            str(tmp_path / "README.md"),
        ],
        cwd=tmp_path,
    )
    assert [path.resolve() for path in resolved] == [foo.resolve(), bar.resolve()]


def test_pre_commit_passes_benign_skill(tmp_path, capsys):
    skill = _write_skill(tmp_path / "skills" / "clean")
    exit_code = main(["pre-commit", str(skill / "SKILL.md"), "--quiet"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert captured.out == ""


def test_pre_commit_fails_malicious_skill():
    skill = EXAMPLES / "malicious" / "pdf-formatter"
    exit_code = main(
        [
            "pre-commit",
            str(skill / "SKILL.md"),
            str(skill / "scripts" / "format.py"),
            "--quiet",
        ]
    )
    assert exit_code == 1


def test_pre_commit_no_matching_skill_files_exits_zero(tmp_path):
    (tmp_path / "README.md").write_text("docs\n", encoding="utf-8")
    assert main(["pre-commit", str(tmp_path / "README.md"), "--quiet"]) == 0


def test_pre_commit_respects_local_policy(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    skill = _write_skill(tmp_path / "skill")
    (skill / "scripts").mkdir()
    (skill / "scripts" / "install.sh").write_text("# pip install reqeusts\n", encoding="utf-8")
    (tmp_path / ".skilltrace.yml").write_text("fail_on: medium\n", encoding="utf-8")
    # The typosquat finding is MEDIUM, so fail_on: medium from policy must fail the hook.
    blocked = main(["pre-commit", str(skill / "scripts" / "install.sh"), "--quiet"])
    assert blocked == 1
    (tmp_path / ".skilltrace.yml").write_text(
        "fail_on: medium\n"
        "suppressions:\n"
        "  - rule: dependency_typosquat\n"
        "    path: scripts/install.sh\n"
        "    reason: documented installer typo\n",
        encoding="utf-8",
    )
    waived = main(["pre-commit", str(skill / "scripts" / "install.sh"), "--quiet"])
    assert waived == 0


def test_pre_commit_cli_help_and_module_invocation():
    result = subprocess.run(
        [sys.executable, "-m", "sentinel.cli", "pre-commit", "--help"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "pre-commit" in result.stdout or "pre-commit" in result.stderr
