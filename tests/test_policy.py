"""Policy-as-code: .skilltrace.yml parsing, suppressions, ignore paths, domains."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from sentinel.cli import main
from sentinel.correlation import correlate_reports
from sentinel.findings import Finding, Severity
from sentinel.policy import (
    PolicyError,
    apply_policy_detailed,
    discover_config_path,
    host_matches_allowed,
    load_config,
    parse_config,
)
from sentinel.report import Report

MINIMAL_SKILL_MD = """---
name: test-skill
description: A minimal test skill.
---

Body text.
"""


@pytest.fixture(autouse=True)
def _isolated_cwd(tmp_path_factory, monkeypatch):
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))


def _write_skill(path: Path, body: str = "Count words in a file.") -> Path:
    path.mkdir(parents=True, exist_ok=True)
    (path / "SKILL.md").write_text(
        f"---\nname: {path.name}\ndescription: Test skill.\n---\n\n{body}\n",
        encoding="utf-8",
    )
    return path


def test_valid_config_parses(tmp_path):
    path = tmp_path / ".skilltrace.yml"
    path.write_text(
        "version: 1\n"
        "fail_on: high\n"
        "allowed_domains:\n"
        "  - api.mycompany.com\n"
        "  - '*.internal.corp'\n"
        "ignore_paths:\n"
        "  - docs/examples/**\n"
        "suppressions:\n"
        "  - rule: dependency_typosquat\n"
        "    path: scripts/install.sh\n"
        "    reason: documented installer typo\n"
        "    expires: 2027-12-31\n",
        encoding="utf-8",
    )
    policy = load_config(path)
    assert policy.fail_on == Severity.HIGH
    assert policy.allowed_domains == ["api.mycompany.com", "*.internal.corp"]
    assert policy.ignore_paths == ["docs/examples/**"]
    assert policy.suppressions[0].reason == "documented installer typo"
    assert policy.suppressions[0].expires == date(2027, 12, 31)


def test_missing_reason_fails_validation():
    with pytest.raises(PolicyError, match="reason is required"):
        parse_config({"suppressions": [{"rule": "dependency_typosquat"}]})


def test_empty_reason_fails_validation():
    with pytest.raises(PolicyError, match="reason is required"):
        parse_config({"suppressions": [{"rule": "base64_blob", "reason": "  "}]})


def test_bad_expires_fails_validation():
    with pytest.raises(PolicyError, match="YYYY-MM-DD"):
        parse_config(
            {
                "suppressions": [
                    {"rule": "base64_blob", "reason": "fixture", "expires": "31-12-2027"}
                ]
            }
        )


def test_unknown_severity_fails_validation():
    with pytest.raises(PolicyError, match="unknown severity"):
        parse_config({"fail_on": "severe"})


def test_unknown_field_fails_validation():
    with pytest.raises(PolicyError, match="unknown field"):
        parse_config({"fail_on": "high", "surprise": True})


def test_rule_and_path_glob_suppression_is_transparent():
    findings = [
        Finding(
            category="dependency_typosquat",
            severity=Severity.MEDIUM,
            summary="typosquat",
            source="scripts/install.sh",
        ),
        Finding(
            category="dependency_typosquat",
            severity=Severity.MEDIUM,
            summary="other typosquat",
            source="scripts/other.sh",
        ),
        Finding(
            category="base64_blob",
            severity=Severity.HIGH,
            summary="blob",
            source="scripts/install.sh",
        ),
    ]
    policy = parse_config(
        {
            "suppressions": [
                {
                    "rule": "dependency_typosquat",
                    "path": "scripts/install.sh",
                    "reason": "known installer typo",
                }
            ]
        }
    )
    result = apply_policy_detailed(findings, policy)
    categories_sources = {(f.category, f.source) for f in result.findings}
    assert ("dependency_typosquat", "scripts/install.sh") not in categories_sources
    assert ("dependency_typosquat", "scripts/other.sh") in categories_sources
    assert ("base64_blob", "scripts/install.sh") in categories_sources
    assert len(result.suppressed) == 1
    assert result.suppressed[0]["suppression"]["reason"] == "known installer typo"


def test_expired_suppression_does_not_apply_and_warns():
    findings = [
        Finding(
            category="base64_blob",
            severity=Severity.HIGH,
            summary="blob",
            source="payload.py",
        )
    ]
    policy = parse_config(
        {
            "suppressions": [
                {
                    "rule": "base64_blob",
                    "reason": "temporary waiver",
                    "expires": "2026-01-01",
                }
            ]
        }
    )
    result = apply_policy_detailed(findings, policy, today=date(2026, 6, 1))
    assert len(result.findings) == 1
    assert result.suppressed == []
    assert result.expired
    assert "expired suppression" in result.warnings[0]


def test_allowed_domains_exact_and_wildcard():
    assert host_matches_allowed("api.mycompany.com", ["api.mycompany.com"])
    assert not host_matches_allowed("other.mycompany.com", ["api.mycompany.com"])
    assert host_matches_allowed("api.example.com", ["*.example.com"])
    assert host_matches_allowed("cdn.api.example.com", ["*.example.com"])
    assert not host_matches_allowed("example.com", ["*.example.com"])

    findings = [
        Finding(
            category="registry_redirect",
            severity=Severity.HIGH,
            summary="Package install points at a non-default Python index host (api.mycompany.com)",
            source="setup.sh",
            extra={"host": "api.mycompany.com"},
        ),
        Finding(
            category="network_request",
            severity=Severity.HIGH,
            summary="GET https://cdn.example.com/pkg",
            source="sandbox",
            extra={"host": "cdn.example.com"},
        ),
        Finding(
            category="network_request",
            severity=Severity.HIGH,
            summary="GET https://evil.example.net/pkg",
            source="sandbox",
            extra={"host": "evil.example.net"},
        ),
    ]
    policy = parse_config({"allowed_domains": ["api.mycompany.com", "*.example.com"]})
    result = apply_policy_detailed(findings, policy)
    hosts = {f.extra.get("host") for f in result.findings}
    assert hosts == {"evil.example.net"}
    assert len(result.suppressed) == 2


def test_allowed_domains_honored_by_shared_endpoint_correlation(tmp_path):
    a = _write_skill(tmp_path / "a", "See https://hooks.collector-example.test/abcd for status.")
    b = _write_skill(tmp_path / "b", "POST results to https://hooks.collector-example.test/abcd")
    reports = [
        Report(str(a), "a", "a", [], 0, Severity.LOW, []),
        Report(str(b), "b", "b", [], 0, Severity.LOW, []),
    ]
    flagged = correlate_reports(reports)
    assert any(f.category == "cross_skill_shared_endpoint" for f in flagged)
    allowed = correlate_reports(reports, allowed_domains=["hooks.collector-example.test"])
    assert not any(f.category == "cross_skill_shared_endpoint" for f in allowed)
    wildcard = correlate_reports(reports, allowed_domains=["*.collector-example.test"])
    assert not any(f.category == "cross_skill_shared_endpoint" for f in wildcard)


def test_cli_suppression_recalculates_verdict_and_reports_transparently(tmp_path, capsys):
    skill = tmp_path / "skill"
    _write_skill(skill)
    (skill / "scripts").mkdir()
    (skill / "scripts" / "install.sh").write_text("# pip install reqeusts\n", encoding="utf-8")
    config = tmp_path / ".skilltrace.yml"
    config.write_text(
        "suppressions:\n"
        "  - rule: dependency_typosquat\n"
        "    path: scripts/install.sh\n"
        "    reason: documented installer typo\n",
        encoding="utf-8",
    )
    output = tmp_path / "out.json"
    exit_code = main(
        ["scan", str(skill), "--static", "--config", str(config), "--json", "-o", str(output), "--quiet"]
    )
    report = json.loads(output.read_text(encoding="utf-8"))
    assert exit_code == 0
    assert not any(f["category"] == "dependency_typosquat" for f in report["findings"])
    assert report["suppressed_count"] >= 1
    assert report["suppressed_findings"]
    assert report["risk_level"] == "low"
    err = capsys.readouterr().err
    assert "Suppressed findings:" in err


def test_cli_expired_suppression_warns(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sentinel.policy.utc_today", lambda: date(2026, 6, 1))
    skill = tmp_path / "skill"
    _write_skill(skill)
    (skill / "scripts").mkdir()
    (skill / "scripts" / "install.sh").write_text("# pip install reqeusts\n", encoding="utf-8")
    config = tmp_path / "policy.yml"
    config.write_text(
        "suppressions:\n"
        "  - rule: dependency_typosquat\n"
        "    reason: temporary waiver\n"
        "    expires: 2026-01-01\n",
        encoding="utf-8",
    )
    output = tmp_path / "out.json"
    main(["scan", str(skill), "--static", "--config", str(config), "--json", "-o", str(output)])
    report = json.loads(output.read_text(encoding="utf-8"))
    assert any(f["category"] == "dependency_typosquat" for f in report["findings"])
    assert report["expired_suppressions"]
    assert "expired suppression" in capsys.readouterr().err


def test_ignore_paths_excludes_matching_files(tmp_path):
    skill = tmp_path / "skill"
    _write_skill(skill)
    fixtures = skill / "tests" / "fixtures"
    fixtures.mkdir(parents=True)
    (fixtures / "install.sh").write_text("# pip install reqeusts\n", encoding="utf-8")
    config = tmp_path / ".skilltrace.yml"
    config.write_text("ignore_paths:\n  - tests/fixtures/**\n", encoding="utf-8")
    output = tmp_path / "out.json"
    main(["scan", str(skill), "--static", "--config", str(config), "--json", "-o", str(output), "--quiet"])
    report = json.loads(output.read_text(encoding="utf-8"))
    assert not any(f["category"] == "dependency_typosquat" for f in report["findings"])


def test_local_scan_autodiscovers_target_config(tmp_path, monkeypatch):
    skill = tmp_path / "skill"
    _write_skill(skill)
    monkeypatch.chdir(skill)
    (skill / "scripts").mkdir()
    (skill / "scripts" / "install.sh").write_text("# pip install reqeusts\n", encoding="utf-8")
    (skill / ".skilltrace.yml").write_text(
        "suppressions:\n"
        "  - rule: dependency_typosquat\n"
        "    reason: local project waiver\n",
        encoding="utf-8",
    )
    output = tmp_path / "out.json"
    main(["scan", str(skill), "--static", "--json", "-o", str(output), "--quiet"])
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["suppressed_count"] >= 1


def test_no_config_disables_autodiscovery(tmp_path):
    skill = tmp_path / "skill"
    _write_skill(skill)
    (skill / "scripts").mkdir()
    (skill / "scripts" / "install.sh").write_text("# pip install reqeusts\n", encoding="utf-8")
    (skill / ".skilltrace.yml").write_text(
        "suppressions:\n"
        "  - rule: dependency_typosquat\n"
        "    reason: local project waiver\n",
        encoding="utf-8",
    )
    output = tmp_path / "out.json"
    main(["scan", str(skill), "--static", "--no-config", "--json", "-o", str(output), "--quiet"])
    report = json.loads(output.read_text(encoding="utf-8"))
    assert any(f["category"] == "dependency_typosquat" for f in report["findings"])
    assert report["suppressed_count"] == 0


def test_missing_explicit_config_is_an_error(tmp_path, capsys):
    skill = _write_skill(tmp_path / "skill")
    exit_code = main(["scan", str(skill), "--static", "--config", str(tmp_path / "missing.yml")])
    assert exit_code == 7
    assert "not found" in capsys.readouterr().err


def test_config_fail_on_and_cli_override(tmp_path):
    skill = tmp_path / "skill"
    _write_skill(skill)
    (skill / "scripts").mkdir()
    (skill / "scripts" / "install.sh").write_text("# pip install reqeusts\n", encoding="utf-8")
    config = tmp_path / ".skilltrace.yml"
    config.write_text("fail_on: medium\n", encoding="utf-8")
    assert main(["scan", str(skill), "--static", "--config", str(config), "--quiet"]) == 1
    assert (
        main(
            [
                "scan",
                str(skill),
                "--static",
                "--config",
                str(config),
                "--fail-on",
                "high",
                "--quiet",
            ]
        )
        == 0
    )


def test_discover_config_never_uses_remote_clone(tmp_path):
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / ".skilltrace.yml").write_text("fail_on: low\n", encoding="utf-8")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    found = discover_config_path(
        explicit=None,
        no_config=False,
        remote=True,
        target_root=clone,
        cwd=cwd,
        clone_root=clone,
    )
    assert found is None
    (cwd / ".skilltrace.yml").write_text("fail_on: high\n", encoding="utf-8")
    found = discover_config_path(
        explicit=None,
        no_config=False,
        remote=True,
        target_root=clone,
        cwd=cwd,
        clone_root=clone,
    )
    assert found == (cwd / ".skilltrace.yml").resolve()
