"""Coverage for sentinel.sarif's SARIF 2.1.0 rendering."""

import json

from sentinel.findings import Confidence, Finding, Severity
from sentinel.report import Report
from sentinel.sarif import build_sarif, render_sarif


def _report(skill_path: str, findings: list[Finding], name: str = "demo-skill") -> Report:
    return Report(
        skill_path=skill_path,
        skill_name=name,
        skill_description=None,
        findings=findings,
        risk_score=0,
        risk_level=Severity.LOW,
        invocations=[],
    )


def _finding(**kw) -> Finding:
    base = dict(category="hidden_executable", severity=Severity.CRITICAL, summary="x", confidence=Confidence.HIGH)
    base.update(kw)
    return Finding(**base)


def test_render_sarif_is_valid_json_with_the_required_envelope():
    doc = json.loads(render_sarif([_report("/skill", [_finding()])]))
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["name"] == "SkillTrace"
    assert len(doc["runs"][0]["results"]) == 1
    assert doc["runs"][0]["results"][0]["ruleId"] == "hidden_executable"
    assert doc["runs"][0]["results"][0]["level"] == "error"


def test_rule_carries_mitre_tag_and_security_severity():
    doc = build_sarif([_report("/skill", [_finding()])])
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert "external/mitre/attack/T1564.001" in rule["properties"]["tags"]
    assert rule["properties"]["security-severity"] == "9.5"
    assert "attack.mitre.org" in rule["helpUri"]


def test_security_severity_takes_the_max_over_a_category_with_mixed_severities():
    findings = [
        _finding(severity=Severity.MEDIUM, source="/skill/.github/scripts/a.sh"),
        _finding(severity=Severity.CRITICAL, source="/skill/.cache/b"),
    ]
    doc = build_sarif([_report("/skill", findings)])
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "9.5"


def test_file_source_becomes_a_relative_location_with_a_line_number():
    finding = _finding(
        category="base64_blob",
        source="/skill/scripts/format.py",
        detail="line 42: ...",
    )
    result = build_sarif([_report("/skill", [finding])])["runs"][0]["results"][0]
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "scripts/format.py"
    assert loc["region"]["startLine"] == 42


def test_non_file_sources_produce_a_result_with_no_location():
    result = build_sarif([_report("/skill", [_finding(source="invocation: sh -c foo")])])["runs"][0]["results"][0]
    assert "locations" not in result


def test_partial_fingerprints_are_distinct_across_unnamed_skills_and_dup_findings():
    dup = _finding(category="unexpected_subprocess", severity=Severity.MEDIUM, summary="spawned nc")
    doc = build_sarif(
        [
            _report("/a", [dup, _finding(**vars(dup))], name=None),
            _report("/b", [_finding(**vars(dup))], name=None),
        ]
    )
    fps = [r["partialFingerprints"]["skilltraceFindingV1"] for r in doc["runs"][0]["results"]]
    assert len(set(fps)) == 3  # two dups in /a + one in /b, none collide


def test_startline_is_clamped_to_one():
    finding = _finding(category="base64_blob", source="/skill/x.py", detail="line 0: ...")
    result = build_sarif([_report("/skill", [finding])])["runs"][0]["results"][0]
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 1


def test_collection_scan_merges_all_skills_into_one_run():
    doc = build_sarif(
        [
            _report("/a", [_finding(category="network_request", severity=Severity.HIGH)], name="a"),
            _report("/b", [_finding(category="dns_lookup", severity=Severity.MEDIUM)], name="b"),
        ]
    )
    run = doc["runs"][0]
    assert len(run["results"]) == 2
    assert {r["properties"]["skill"] for r in run["results"]} == {"a", "b"}
    assert {rule["id"] for rule in run["tool"]["driver"]["rules"]} == {"network_request", "dns_lookup"}
