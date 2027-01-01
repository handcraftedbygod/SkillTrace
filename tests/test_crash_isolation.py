"""Odd but harmless input must produce a report, not a traceback."""

import pytest

from sentinel.engine import run_scan_collecting
from sentinel.sandbox import select_invocation_candidates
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
