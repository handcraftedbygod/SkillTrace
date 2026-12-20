"""Optional scan policy loaded only from an explicit --policy path.

A policy file sitting inside the scanned skill is never auto-loaded.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from sentinel.findings import Finding, Severity
from sentinel.sandbox import SentinelError

SEVERITY_BY_NAME = {s.value: s for s in Severity}


@dataclass
class ScanPolicy:
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    suppress: set[str] = field(default_factory=set)
    allowlisted_domains: set[str] = field(default_factory=set)


def load_policy(path: Path) -> ScanPolicy:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SentinelError(f"Could not read --policy file {path}: {exc}") from exc
    try:
        if path.suffix.lower() == ".json":
            data = json.loads(text)
        else:
            data = yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise SentinelError(f"--policy file {path} could not be parsed: {exc}") from exc
    if not isinstance(data, dict):
        raise SentinelError(f"--policy file {path} must be a JSON or YAML mapping")

    overrides: dict[str, Severity] = {}
    raw_overrides = data.get("severity_overrides") or data.get("severity-overrides") or {}
    if isinstance(raw_overrides, dict):
        for category, value in raw_overrides.items():
            severity = SEVERITY_BY_NAME.get(str(value).strip().lower())
            if severity is not None:
                overrides[str(category)] = severity

    suppress: set[str] = set()
    raw_suppress = data.get("suppress") or data.get("fingerprint_suppressions") or []
    if isinstance(raw_suppress, list):
        suppress = {str(item) for item in raw_suppress if item}

    domains: set[str] = set()
    raw_domains = data.get("allowlisted_domains") or data.get("allowlisted-domains") or []
    if isinstance(raw_domains, list):
        domains = {str(item).strip().lower().rstrip(".") for item in raw_domains if item}

    return ScanPolicy(
        severity_overrides=overrides,
        suppress=suppress,
        allowlisted_domains=domains,
    )


def finding_fingerprint(finding: Finding) -> str:
    return f"{finding.category}|{finding.source}|{finding.summary}"


def _finding_hosts(finding: Finding) -> set[str]:
    hosts: set[str] = set()
    extra_host = finding.extra.get("host") if finding.extra else None
    if extra_host:
        hosts.add(str(extra_host).lower())
    for token in finding.summary.replace("/", " ").replace(":", " ").split():
        if "." in token:
            hosts.add(token.strip(".,;()[]'\"").lower())
    return hosts


def apply_policy(findings: list[Finding], policy: ScanPolicy | None) -> list[Finding]:
    if policy is None:
        return findings
    kept: list[Finding] = []
    for finding in findings:
        fingerprint = finding_fingerprint(finding)
        if fingerprint in policy.suppress or finding.category in policy.suppress:
            continue
        if policy.allowlisted_domains and finding.category in {
            "registry_redirect",
            "network_request",
            "dns_lookup",
            "network_connection",
        }:
            hosts = _finding_hosts(finding)
            if hosts and hosts <= policy.allowlisted_domains:
                continue
            if any(host in policy.allowlisted_domains for host in hosts):
                continue
        override = policy.severity_overrides.get(finding.category)
        if override is not None:
            finding.severity = override
        kept.append(finding)
    return kept
