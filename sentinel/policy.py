"""Policy-as-code for SkillTrace scans.

`.skilltrace.yml` / `.skilltrace.yaml` is loaded from an explicit `--config`
path, or auto-discovered for local scans. A remote clone is untrusted: its
own config file is never read. Legacy `--policy` files (severity overrides
and fingerprint suppressions) still load through `load_policy`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

import yaml

from sentinel.findings import Finding, Severity
from sentinel.sandbox import SentinelError

SEVERITY_BY_NAME = {s.value: s for s in Severity}
CONFIG_FILENAMES = (".skilltrace.yml", ".skilltrace.yaml")
SUPPORTED_VERSION = 1
KNOWN_CONFIG_KEYS = {
    "version",
    "fail_on",
    "allowed_domains",
    "ignore_paths",
    "suppressions",
    # Legacy --policy keys, accepted so an older file still loads.
    "severity_overrides",
    "severity-overrides",
    "suppress",
    "fingerprint_suppressions",
    "allowlisted_domains",
    "allowlisted-domains",
}
NETWORK_CATEGORIES = {
    "registry_redirect",
    "network_request",
    "dns_lookup",
    "network_connection",
    "cross_skill_shared_endpoint",
}
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DOMAIN_RE = re.compile(
    r"^(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
    r"|^(?:\d{1,3}\.){3}\d{1,3}$"
    r"|^localhost$"
)


class PolicyError(SentinelError):
    """Raised when a policy/config file is missing or fails validation."""


def utc_today() -> date:
    return datetime.now(timezone.utc).date()


@dataclass
class Suppression:
    rule: str
    reason: str
    path: str | None = None
    expires: date | None = None

    def to_dict(self) -> dict:
        payload = {"rule": self.rule, "reason": self.reason}
        if self.path:
            payload["path"] = self.path
        if self.expires is not None:
            payload["expires"] = self.expires.isoformat()
        return payload


@dataclass
class ExpiredSuppression:
    rule: str
    reason: str
    expires: date
    path: str | None = None

    def warning(self) -> str:
        where = f" path={self.path}" if self.path else ""
        return (
            f"expired suppression for rule {self.rule}{where} "
            f"(expired {self.expires.isoformat()}): {self.reason}"
        )

    def to_dict(self) -> dict:
        payload = {
            "rule": self.rule,
            "reason": self.reason,
            "expires": self.expires.isoformat(),
        }
        if self.path:
            payload["path"] = self.path
        return payload


@dataclass
class ScanPolicy:
    version: int = SUPPORTED_VERSION
    fail_on: Severity | None = None
    allowed_domains: list[str] = field(default_factory=list)
    ignore_paths: list[str] = field(default_factory=list)
    suppressions: list[Suppression] = field(default_factory=list)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    suppress: set[str] = field(default_factory=set)
    allowlisted_domains: set[str] = field(default_factory=set)
    source_path: Path | None = None

    def domain_patterns(self) -> list[str]:
        patterns = list(self.allowed_domains)
        for item in sorted(self.allowlisted_domains):
            if item not in patterns:
                patterns.append(item)
        return patterns


@dataclass
class PolicyApplication:
    findings: list[Finding]
    suppressed: list[dict] = field(default_factory=list)
    expired: list[ExpiredSuppression] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def load_policy(path: Path) -> ScanPolicy:
    """Load a legacy --policy file or a .skilltrace.yml config."""
    return load_config(path, strict=False)


def load_config(path: Path, *, strict: bool = True, today: date | None = None) -> ScanPolicy:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"Could not read config file {path}: {exc}") from exc
    try:
        if path.suffix.lower() == ".json":
            data = json.loads(text)
        else:
            data = yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise PolicyError(f"Config file {path} could not be parsed: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise PolicyError(f"Config file {path} must be a YAML or JSON mapping")
    return parse_config(data, source=path, strict=strict, today=today)


def parse_config(
    data: dict,
    *,
    source: Path | None = None,
    strict: bool = True,
    today: date | None = None,
) -> ScanPolicy:
    label = str(source) if source is not None else "config"
    unknown = sorted(str(key) for key in data if str(key) not in KNOWN_CONFIG_KEYS)
    if strict and unknown:
        raise PolicyError(f"{label}: unknown field(s): {', '.join(unknown)}")

    version = data.get("version", SUPPORTED_VERSION)
    if version is None:
        version = SUPPORTED_VERSION
    if not isinstance(version, int) or isinstance(version, bool):
        raise PolicyError(f"{label}: version must be an integer, got {version!r}")
    if version != SUPPORTED_VERSION:
        raise PolicyError(f"{label}: unsupported version {version}; expected {SUPPORTED_VERSION}")

    fail_on = None
    if "fail_on" in data and data.get("fail_on") is not None:
        fail_on = _parse_severity(data.get("fail_on"), field_name="fail_on", label=label)

    allowed_domains = _parse_string_list(
        data.get("allowed_domains"),
        field_name="allowed_domains",
        label=label,
        strict=strict,
    )
    for domain in allowed_domains:
        if not _DOMAIN_RE.match(domain):
            raise PolicyError(
                f"{label}: allowed_domains entry {domain!r} is not a domain or *.domain pattern"
            )

    ignore_paths = _parse_string_list(
        data.get("ignore_paths"),
        field_name="ignore_paths",
        label=label,
        strict=strict,
    )

    suppressions = _parse_suppressions(data.get("suppressions"), label=label, today=today)

    overrides: dict[str, Severity] = {}
    raw_overrides = data.get("severity_overrides") or data.get("severity-overrides") or {}
    if raw_overrides:
        if not isinstance(raw_overrides, dict):
            raise PolicyError(f"{label}: severity_overrides must be a mapping")
        for category, value in raw_overrides.items():
            if strict:
                overrides[str(category)] = _parse_severity(
                    value, field_name=f"severity_overrides.{category}", label=label
                )
            else:
                severity = SEVERITY_BY_NAME.get(str(value).strip().lower())
                if severity is not None:
                    overrides[str(category)] = severity

    suppress: set[str] = set()
    raw_suppress = data.get("suppress") or data.get("fingerprint_suppressions") or []
    if raw_suppress:
        if not isinstance(raw_suppress, list):
            raise PolicyError(f"{label}: suppress must be a list")
        suppress = {str(item) for item in raw_suppress if item}

    legacy_domains: set[str] = set()
    raw_legacy = data.get("allowlisted_domains") or data.get("allowlisted-domains") or []
    if raw_legacy:
        if not isinstance(raw_legacy, list):
            raise PolicyError(f"{label}: allowlisted_domains must be a list")
        legacy_domains = {str(item).strip().lower().rstrip(".") for item in raw_legacy if item}

    return ScanPolicy(
        version=version,
        fail_on=fail_on,
        allowed_domains=allowed_domains,
        ignore_paths=ignore_paths,
        suppressions=suppressions,
        severity_overrides=overrides,
        suppress=suppress,
        allowlisted_domains=legacy_domains,
        source_path=source,
    )


def discover_config_path(
    *,
    explicit: str | Path | None,
    no_config: bool,
    remote: bool,
    target_root: Path | None,
    cwd: Path | None = None,
    clone_root: Path | None = None,
    trust_target: bool = True,
    ignored: list[Path] | None = None,
) -> Path | None:
    """Resolve which config file to load.

    Remote scans never read a config from the cloned tree. Local scans look
    at the target root, then the caller's working directory. A file found
    inside the target is not applied (and is appended to `ignored`) unless the
    target is the working directory itself and `trust_target` is set.
    """
    base = (cwd if cwd is not None else Path.cwd()).resolve()
    target = None if remote or target_root is None else target_root.resolve()

    def _from_target(path: Path) -> bool:
        if target is None or (trust_target and target == base):
            return False
        return _is_relative_to(path.resolve(), target)

    if no_config and explicit:
        raise PolicyError("--config and --no-config cannot be used together")
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise PolicyError(f"--config file not found: {path}")
        resolved = path.resolve()
        if remote and clone_root is not None and _is_relative_to(resolved, clone_root.resolve()):
            raise PolicyError(
                "Refusing to load --config from inside a cloned remote repository; "
                "pass a local config path outside the clone"
            )
        if not trust_target and _from_target(resolved):
            raise PolicyError("Refusing to load a config from inside the scan target")
        return resolved
    if no_config:
        return None

    search_roots: list[Path] = []
    if not remote and target_root is not None:
        search_roots.append(target_root)
    search_roots.append(cwd if cwd is not None else Path.cwd())

    seen: set[Path] = set()
    for root in search_roots:
        try:
            resolved_root = root.resolve()
        except OSError:
            continue
        if resolved_root in seen:
            continue
        seen.add(resolved_root)
        if remote and clone_root is not None and _is_relative_to(resolved_root, clone_root.resolve()):
            continue
        for name in CONFIG_FILENAMES:
            candidate = resolved_root / name
            if not candidate.is_file():
                continue
            if not _from_target(candidate):
                return candidate
            if ignored is not None and candidate not in ignored:
                ignored.append(candidate)
    return None


def finding_fingerprint(finding: Finding) -> str:
    return f"{finding.category}|{finding.source}|{finding.summary}"


def glob_match(path: str, pattern: str) -> bool:
    """Match a POSIX path against a glob that may include **."""
    normalized_path = path.replace("\\", "/").lstrip("./")
    normalized_pattern = pattern.replace("\\", "/").lstrip("./")
    if not normalized_pattern:
        return False
    regex = _glob_to_regex(normalized_pattern)
    if regex.match(normalized_path):
        return True
    # A pattern without a slash also matches the basename, like gitignore.
    if "/" not in normalized_pattern.rstrip("/"):
        return bool(regex.match(Path(normalized_path).name))
    return False


def path_is_ignored(path: str | Path, patterns: Sequence[str], roots: Sequence[Path] = ()) -> bool:
    if not patterns:
        return False
    candidates = _path_candidates(path, roots)
    return any(glob_match(candidate, pattern) for pattern in patterns for candidate in candidates)


def host_matches_allowed(host: str, patterns: Iterable[str]) -> bool:
    needle = host.lower().rstrip(".")
    if not needle:
        return False
    for raw in patterns:
        pattern = str(raw).strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if needle.endswith(suffix) and needle != suffix[1:]:
                return True
        elif needle == pattern:
            return True
    return False


def apply_policy(
    findings: list[Finding],
    policy: ScanPolicy | None,
    *,
    today: date | None = None,
    roots: Sequence[Path] = (),
) -> list[Finding]:
    return apply_policy_detailed(findings, policy, today=today, roots=roots).findings


def apply_policy_detailed(
    findings: list[Finding],
    policy: ScanPolicy | None,
    *,
    today: date | None = None,
    roots: Sequence[Path] = (),
) -> PolicyApplication:
    if policy is None:
        return PolicyApplication(findings=list(findings))

    current = today or utc_today()
    kept: list[Finding] = []
    suppressed: list[dict] = []
    expired: list[ExpiredSuppression] = []
    warnings: list[str] = []
    seen_expired: set[tuple[str, str | None, str]] = set()

    for suppression in policy.suppressions:
        if suppression.expires is not None and suppression.expires < current:
            key = (suppression.rule, suppression.path, suppression.expires.isoformat())
            if key not in seen_expired:
                seen_expired.add(key)
                record = ExpiredSuppression(
                    rule=suppression.rule,
                    reason=suppression.reason,
                    expires=suppression.expires,
                    path=suppression.path,
                )
                expired.append(record)
                warnings.append(record.warning())

    domain_patterns = policy.domain_patterns()

    for finding in findings:
        if policy.ignore_paths and path_is_ignored(finding.source, policy.ignore_paths, roots):
            suppressed.append(_suppressed_record(finding, reason="ignore_paths", rule=finding.category))
            continue

        fingerprint = finding_fingerprint(finding)
        if fingerprint in policy.suppress or finding.category in policy.suppress:
            suppressed.append(
                _suppressed_record(finding, reason="legacy suppress list", rule=finding.category)
            )
            continue

        if domain_patterns and finding.category in NETWORK_CATEGORIES:
            hosts = _finding_hosts(finding)
            if hosts and all(host_matches_allowed(host, domain_patterns) for host in hosts):
                suppressed.append(
                    _suppressed_record(
                        finding,
                        reason="allowed_domains",
                        rule=finding.category,
                    )
                )
                continue

        matched = _matching_suppression(finding, policy.suppressions, current, roots)
        if matched is not None:
            suppressed.append(
                _suppressed_record(
                    finding,
                    reason=matched.reason,
                    rule=matched.rule,
                    path=matched.path,
                    expires=matched.expires,
                )
            )
            continue

        override = policy.severity_overrides.get(finding.category)
        if override is not None:
            finding.severity = override
        kept.append(finding)

    return PolicyApplication(
        findings=kept,
        suppressed=suppressed,
        expired=expired,
        warnings=warnings,
    )


DEFAULT_CONFIG_TEMPLATE = """\
# SkillTrace policy-as-code.
# Loaded from this file on local scans. Remote URL scans never read a
# .skilltrace.yml committed inside the cloned repository.

version: 1

# Fail the scan when any remaining finding is at or above this severity.
# CLI --fail-on / --fail-threshold overrides this value when passed.
# fail_on: high

# Hosts that should not be treated as suspicious by network or
# cross-skill shared-endpoint checks. Wildcards match subdomains only:
# *.example.com matches api.example.com, not example.com.
allowed_domains: []
#  - api.mycompany.com
#  - "*.internal.corp"

# Glob patterns excluded from scanning, relative to the scan root.
ignore_paths: []
#  - docs/examples/**
#  - tests/fixtures/**

# Auditable finding suppressions. `reason` is required. An expired
# suppression is ignored and reported as a warning.
suppressions: []
#  - rule: dependency_typosquat
#    path: scripts/install.sh
#    reason: Documented installer typo, tracked in ISSUE-123
#    expires: 2027-12-31
"""

DEFAULT_WORKFLOW_TEMPLATE = """\
name: SkillTrace scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: handcraftedbygod/SkillTrace@v1
        with:
          path: .
          fail-threshold: high
          upload-sarif: true
          comment-on-pr: true
          config: .skilltrace.yml
"""


def _parse_severity(value: object, *, field_name: str, label: str) -> Severity:
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{label}: {field_name} must be one of low, medium, high, critical")
    severity = SEVERITY_BY_NAME.get(value.strip().lower())
    if severity is None:
        raise PolicyError(
            f"{label}: unknown severity {value!r} for {field_name}; "
            "expected low, medium, high, or critical"
        )
    return severity


def _parse_string_list(value: object, *, field_name: str, label: str, strict: bool) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise PolicyError(f"{label}: {field_name} must be a list of strings")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            if strict:
                raise PolicyError(f"{label}: {field_name} entries must be non-empty strings")
            continue
        items.append(item.strip())
    return items


def _parse_suppressions(value: object, *, label: str, today: date | None) -> list[Suppression]:
    del today  # expiry is evaluated when the policy is applied, not at parse time
    if value is None:
        return []
    if not isinstance(value, list):
        raise PolicyError(f"{label}: suppressions must be a list of objects")
    parsed: list[Suppression] = []
    for index, item in enumerate(value):
        prefix = f"{label}: suppressions[{index}]"
        if not isinstance(item, dict):
            raise PolicyError(f"{prefix} must be an object with rule and reason")
        extra = sorted(str(key) for key in item if str(key) not in {"rule", "path", "reason", "expires"})
        if extra:
            raise PolicyError(f"{prefix}: unknown field(s): {', '.join(extra)}")
        rule = item.get("rule")
        if not isinstance(rule, str) or not rule.strip():
            raise PolicyError(f"{prefix}: rule is required")
        reason = item.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise PolicyError(f"{prefix}: reason is required and must be a non-empty string")
        path = item.get("path")
        if path is not None and (not isinstance(path, str) or not path.strip()):
            raise PolicyError(f"{prefix}: path must be a non-empty glob string when set")
        expires = None
        if "expires" in item and item.get("expires") is not None:
            expires = _parse_expires(item.get("expires"), prefix=prefix)
        parsed.append(
            Suppression(
                rule=rule.strip(),
                reason=reason.strip(),
                path=path.strip() if isinstance(path, str) else None,
                expires=expires,
            )
        )
    return parsed


def _parse_expires(value: object, *, prefix: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not _DATE_RE.match(value.strip()):
        raise PolicyError(f"{prefix}: expires must be a date in YYYY-MM-DD form")
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise PolicyError(f"{prefix}: expires is not a valid date: {value!r}") from exc


def _matching_suppression(
    finding: Finding,
    suppressions: Sequence[Suppression],
    today: date,
    roots: Sequence[Path],
) -> Suppression | None:
    for suppression in suppressions:
        if suppression.expires is not None and suppression.expires < today:
            continue
        if finding.category != suppression.rule:
            continue
        if suppression.path and not path_is_ignored(finding.source, [suppression.path], roots):
            continue
        return suppression
    return None


def _finding_hosts(finding: Finding) -> set[str]:
    hosts: set[str] = set()
    extra = finding.extra or {}
    extra_host = extra.get("host")
    if extra_host:
        hosts.add(str(extra_host).lower().rstrip("."))
    endpoint = extra.get("endpoint")
    if endpoint:
        host = str(endpoint).split("/", 1)[0].lower().rstrip(".")
        if host:
            hosts.add(host)
    for token in finding.summary.replace("/", " ").replace(":", " ").split():
        cleaned = token.strip(".,;()[]'\"").lower().rstrip(".")
        if "." in cleaned:
            hosts.add(cleaned)
    return hosts


def _suppressed_record(
    finding: Finding,
    *,
    reason: str,
    rule: str,
    path: str | None = None,
    expires: date | None = None,
) -> dict:
    payload = finding.to_dict()
    payload["suppression"] = {"rule": rule, "reason": reason}
    if path:
        payload["suppression"]["path"] = path
    if expires is not None:
        payload["suppression"]["expires"] = expires.isoformat()
    return payload


def _path_candidates(path: str | Path, roots: Sequence[Path]) -> list[str]:
    raw = str(path).replace("\\", "/")
    candidates = [raw, Path(raw).name]
    try:
        resolved = Path(path).expanduser()
        if resolved.exists() or resolved.is_absolute():
            resolved = resolved.resolve()
        posix = resolved.as_posix()
        candidates.append(posix)
        for root in roots:
            try:
                rel = resolved.relative_to(root.resolve()).as_posix()
            except (ValueError, OSError):
                continue
            candidates.append(rel)
    except OSError:
        pass
    # Also try stripping each root as a string prefix for sources that were
    # recorded before resolve() or that no longer exist.
    for root in roots:
        prefix = root.as_posix().rstrip("/") + "/"
        if raw.startswith(prefix):
            candidates.append(raw[len(prefix) :])
        try:
            resolved_prefix = root.resolve().as_posix().rstrip("/") + "/"
        except OSError:
            continue
        if raw.startswith(resolved_prefix):
            candidates.append(raw[len(resolved_prefix) :])
    # Deduplicate while preserving order.
    unique: list[str] = []
    seen: set[str] = set()
    for item in candidates:
        if item and item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    i = 0
    parts = ["^"]
    while i < len(pattern):
        if pattern.startswith("**/", i):
            parts.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
