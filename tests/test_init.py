"""skilltrace init scaffolds policy and optional GitHub Action files."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.cli import main


@pytest.fixture(autouse=True)
def _isolated_cwd(tmp_path_factory, monkeypatch):
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))


def test_init_writes_commented_config(tmp_path, capsys):
    exit_code = main(["init", "--dir", str(tmp_path)])
    assert exit_code == 0
    config = tmp_path / ".skilltrace.yml"
    text = config.read_text(encoding="utf-8")
    assert "version: 1" in text
    assert "allowed_domains:" in text
    assert "suppressions:" in text
    assert "reason" in text
    assert "wrote" in capsys.readouterr().out


def test_init_github_action_writes_workflow(tmp_path):
    exit_code = main(["init", "--dir", str(tmp_path), "--github-action"])
    assert exit_code == 0
    workflow = (tmp_path / ".github" / "workflows" / "skilltrace.yml").read_text(encoding="utf-8")
    assert "handcraftedbygod/SkillTrace@v1" in workflow
    assert "upload-sarif: true" in workflow
    assert "comment-on-pr: true" in workflow
    assert "security-events: write" in workflow
    assert "pull-requests: write" in workflow
    assert "config: .skilltrace.yml" in workflow


def test_init_ci_alias_writes_workflow(tmp_path):
    assert main(["init", "--dir", str(tmp_path), "--ci"]) == 0
    assert (tmp_path / ".github" / "workflows" / "skilltrace.yml").is_file()


def test_init_refuses_overwrite_without_force(tmp_path, capsys):
    config = tmp_path / ".skilltrace.yml"
    config.write_text("version: 1\n", encoding="utf-8")
    exit_code = main(["init", "--dir", str(tmp_path)])
    assert exit_code != 0
    assert config.read_text(encoding="utf-8") == "version: 1\n"
    assert "refusing to overwrite" in capsys.readouterr().err


def test_init_force_overwrites(tmp_path):
    config = tmp_path / ".skilltrace.yml"
    config.write_text("version: 1\n", encoding="utf-8")
    exit_code = main(["init", "--dir", str(tmp_path), "--force"])
    assert exit_code == 0
    assert "allowed_domains:" in config.read_text(encoding="utf-8")
