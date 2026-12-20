"""SARIF 2.1.0 output.

GitHub code scanning (and most other CI security dashboards) ingest SARIF
natively: findings show up as PR annotations and as entries in the repo's
Security tab, deduplicated and tracked across scans, with no glue script. For
a *behavioral* scanner this is more useful than for a static one - "this skill
POSTed your API key to an unknown host at runtime" as a code-scanning alert on
the PR that added the skill.

Kept in its own module rather than in report.py: report.py is already large,
and the SARIF shape has nothing to do with the Markdown/HTML/JSON renderers.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from sentinel import __version__
from sentinel.findings import Finding, Severity
from sentinel.report import CATEGORY_METADATA, FINDING_CATEGORY_LABELS, Report

PROJECT_URL = "https://github.com/handcraftedbygod/SkillTrace"

# SARIF's own level enum. CRITICAL and HIGH both map to "error" - SARIF has no
# rung above "error", so the Critical/High distinction is carried by
# `security-severity` below, which is what GitHub actually buckets alerts on.
_SARIF_LEVEL = {
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}

# GitHub code scanning sorts alerts into Critical/High/Medium/Low by this
# CVSS-style 0-10 string on the *rule*, not by `level`. A category whose
# findings vary in severity (e.g. hidden_executable) takes the max it produced.
_SECURITY_SEVERITY = {
    Severity.LOW: "2.0",
    Severity.MEDIUM: "5.0",
    Severity.HIGH: "7.5",
    Severity.CRITICAL: "9.5",
}

_LINE_RE = re.compile(r"\bline (\d+)\b")
# "path/to/SKILL.md (when_to_use)" -> ("path/to/SKILL.md", "when_to_use")
_SOURCE_CONTEXT_RE = re.compile(r"^(?P<path>.*?)(?: \((?P<context>[^)]+)\))?$")
_NON_FILE_SOURCES = {"", "sandbox", "cli", "semantic review"}


def _rule_name(category: str) -> str:
    return "".join(word.capitalize() for word in category.split("_"))


def _relative_uri(path_part: str, skill_path: str) -> str:
    """A URI GitHub code scanning can resolve. Prefer relative-to-cwd (== the
    repo checkout root under the bundled action, so `skills/foo/SKILL.md`
    resolves correctly for a collection scan); fall back to relative-to-skill
    (a git-URL scan runs from a temp dir that isn't under cwd), then to the
    bare filename."""
    candidate = Path(path_part)
    for base in (Path.cwd(), Path(skill_path)):
        try:
            rel = candidate.relative_to(base).as_posix()
            if rel and rel != ".":
                return rel
        except ValueError:
            continue
    return candidate.name


def _location(finding: Finding, skill_path: str) -> list[dict]:
    source = finding.source or ""
    if source in _NON_FILE_SOURCES or source.startswith("invocation:"):
        return []
    match = _SOURCE_CONTEXT_RE.match(source)
    path_part = (match.group("path") if match else source).strip()
    uri = _relative_uri(path_part, skill_path)
    if not uri:
        return []
    physical: dict = {"artifactLocation": {"uri": uri}}
    line_match = _LINE_RE.search(finding.detail or "")
    if line_match:
        # SARIF 2.1.0 requires startLine >= 1.
        physical["region"] = {"startLine": max(1, int(line_match.group(1)))}
    return [{"physicalLocation": physical}]


def build_sarif(reports: list[Report]) -> dict:
    rules: dict[str, dict] = {}
    rule_severity: dict[str, Severity] = {}
    results: list[dict] = []
    fingerprint_counts: dict[str, int] = {}

    for report in reports:
        for finding in report.findings:
            category = finding.category
            if category not in rules:
                _confidence, technique = CATEGORY_METADATA.get(category, (None, ""))
                tags = ["security"]
                help_uri = PROJECT_URL
                if technique:
                    tags.append(f"external/mitre/attack/{technique}")
                    help_uri = f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"
                rules[category] = {
                    "id": category,
                    "name": _rule_name(category),
                    "shortDescription": {
                        "text": FINDING_CATEGORY_LABELS.get(category, category.replace("_", " "))
                    },
                    "helpUri": help_uri,
                    "properties": {"tags": tags},
                }
            if finding.severity.rank > rule_severity.get(category, Severity.LOW).rank:
                rule_severity[category] = finding.severity

            skill_id = report.skill_name or report.skill_path
            result: dict = {
                "ruleId": category,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {
                    "text": finding.summary + (f"\n{finding.detail}" if finding.detail else "")
                },
                "properties": {
                    "severity": finding.severity.value,
                    "confidence": finding.confidence.value,
                    "security-severity": _SECURITY_SEVERITY[finding.severity],
                    "skill": skill_id,
                },
            }
            locations = _location(finding, report.skill_path)
            if locations:
                result["locations"] = locations

            # Stable across re-scans so GitHub tracks one alert instead of
            # resurfacing it every scan. Keyed on the skill identifier, category,
            # summary and file - plus an occurrence counter so two genuinely
            # distinct findings that share all of those (e.g. repeated
            # unexpected_subprocess) don't collapse into one alert.
            uri = locations[0]["physicalLocation"]["artifactLocation"]["uri"] if locations else ""
            base_key = f"{skill_id}\x00{category}\x00{finding.summary}\x00{uri}"
            fingerprint_counts[base_key] = fingerprint_counts.get(base_key, 0) + 1
            fingerprint = hashlib.sha256(
                f"{base_key}\x00{fingerprint_counts[base_key]}".encode("utf-8")
            ).hexdigest()[:16]
            result["partialFingerprints"] = {"skilltraceFindingV1": fingerprint}
            results.append(result)

    for category, rule in rules.items():
        rule["properties"]["security-severity"] = _SECURITY_SEVERITY[
            rule_severity.get(category, Severity.LOW)
        ]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SkillTrace",
                        "informationUri": PROJECT_URL,
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                **(
                    {"properties": {"source": reports[0].source}}
                    if reports and reports[0].source
                    else {}
                ),
            }
        ],
    }


def render_sarif(reports: list[Report]) -> str:
    return json.dumps(build_sarif(reports), indent=2)
