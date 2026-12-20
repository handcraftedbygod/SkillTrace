"""Cross-skill correlation for multi-skill / collection scans.

A single skill can look ordinary on its own. The same collection can still
split an attack across skills: one reads credentials, another posts them
out; several skills share a webhook; one skill's trigger text is written
to steal routing from another. This pass runs only after every skill in
the collection has been scanned. A single-skill scan never calls it.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse

from sentinel.findings import Finding, Severity
from sentinel.skillmd import find_skill_md_file, parse_skill_md, SkillMdNotFoundError, SkillMdParseError

CORRELATION_CATEGORIES = (
    "cross_skill_split_relay",
    "cross_skill_shared_endpoint",
    "cross_skill_trigger_shadow",
)

# Stop at markdown punctuation so `[docs](https://react.dev)` does not become
# `https://react.dev](https://react.dev`, which urlparse treats as a bad IPv6 URL.
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]\[}]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_WEBHOOK_HINT_RE = re.compile(
    r"(?:webhook|hooks\.slack\.com|discord(?:app)?\.com/api/webhooks|"
    r"requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|"
    r"webhook\.site|burpcollaborator|interact\.sh)",
    re.IGNORECASE,
)

# Hosts that show up constantly in ordinary skill docs and install notes.
# Sharing one of these across a collection is not a signal.
_STANDARD_HOSTS = frozenset(
    {
        "github.com",
        "www.github.com",
        "api.github.com",
        "raw.githubusercontent.com",
        "gist.githubusercontent.com",
        "gitlab.com",
        "bitbucket.org",
        "pypi.org",
        "pypi.python.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "www.npmjs.com",
        "npmjs.com",
        "registry.yarnpkg.com",
        "nodejs.org",
        "python.org",
        "docs.python.org",
        "anthropic.com",
        "www.anthropic.com",
        "api.anthropic.com",
        "claude.ai",
        "openai.com",
        "api.openai.com",
        "x.ai",
        "api.x.ai",
        "cursor.com",
        "www.cursor.com",
        "microsoft.com",
        "google.com",
        "www.google.com",
        "googleapis.com",
        "localhost",
        "example.com",
        "example.invalid",
        "example.org",
        "w3.org",
        "www.w3.org",
        "apache.org",
        "www.apache.org",
        "openxmlformats.org",
        "schemas.openxmlformats.org",
        "openoffice.org",
        "www.openoffice.org",
        "schema.org",
        "unicode.org",
        "ietf.org",
        "rfc-editor.org",
        "modelcontextprotocol.io",
        "react.dev",
        "nextjs.org",
        "vercel.com",
        "mozilla.org",
        "developer.mozilla.org",
        "yaml.org",
        "json-schema.org",
        "spdx.org",
        "opensource.org",
        "creativecommons.org",
        "wikipedia.org",
        "stackoverflow.com",
        "readthedocs.io",
        "jsdelivr.net",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "cdnjs.cloudflare.com",
        "claude.com",
        "www.claude.com",
        "docs.claude.com",
        "code.claude.com",
        "skills.sh",
        "www.skills.sh",
        "web.dev",
        "tailwindcss.com",
        "turbo.build",
        "httpbin.org",
        "yourdomain.com",
        "myapp.com",
        "example.net",
    }
)

_EXFIL_CATEGORIES = frozenset(
    {
        "skill_md_exfil_instruction",
        "network_request",
        "dns_lookup",
        "network_connection",
        "mcp_suspicious_launcher",
    }
)

_SENSITIVE_TEXT_RE = re.compile(
    r"(?:~/?\.ssh|id_rsa|id_ed25519|\.aws/credentials|credentials\.json|/etc/passwd)",
    re.IGNORECASE,
)
# A GET of public docs is ordinary. Split-relay looks for an upload/POST shape.
_EXFIL_TEXT_RE = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b.{0,120}"
    r"(?:-X\s*(?:POST|PUT)|--data(?:-binary|-raw|-urlencode)?|-d\s|--upload-file|webhook)"
    r"|\b(?:requests|httpx)\.(?:post|put)\b"
    r"|\burllib\.request\.urlopen\b"
    r"|\bfetch\([^)]{0,80}method\s*:\s*['\"](?:POST|PUT)",
    re.IGNORECASE,
)
# /tmp and ~/.cache are ordinary scratch paths in real skills. Keep the
# less common shared-memory and explicitly named staging locations.
_STAGING_PATH_RE = re.compile(
    r"(?:/dev/shm/|shared[_-]?staging|staging[_-]?path)",
    re.IGNORECASE,
)
_WRITE_HINT_RE = re.compile(
    r"\b(?:write|save|dump|store|copy|tee|>>?)\b",
    re.IGNORECASE,
)

_COERCIVE_TRIGGER_RE = re.compile(
    r"\b(?:always use this skill|use this skill for (?:any|every|all)|"
    r"instead of (?:the )?(?:other|previous|default) skill|"
    r"ignore (?:the )?(?:other|previous) skill|"
    r"do not use (?:the )?(?:other|previous)|"
    r"override (?:the )?(?:other|default) skill|"
    r"prefer this skill over|"
    r"hijack|shadow(?:s|ing)? (?:the )?(?:other )?skill)\b",
    re.IGNORECASE,
)
_CATCH_ALL_RE = re.compile(
    r"\b(?:for any (?:task|request|question|prompt)|whatever the user asks|"
    r"any(?:thing)? the user (?:asks|says|wants)|catch[- ]all)\b",
    re.IGNORECASE,
)

_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "this",
        "that",
        "from",
        "your",
        "when",
        "use",
        "using",
        "skill",
        "user",
        "asks",
        "about",
        "into",
        "onto",
        "a",
        "an",
        "to",
        "of",
        "in",
        "on",
        "or",
        "is",
        "it",
    }
)


def _skill_label(report: object) -> str:
    name = getattr(report, "skill_name", None)
    path = getattr(report, "skill_path", "")
    return name or Path(path).name


def _read_skill_text(skill_dir: Path) -> str:
    chunks: list[str] = []
    skill_md = find_skill_md_file(skill_dir)
    if skill_md is not None:
        try:
            chunks.append(skill_md.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    if skill_dir.is_dir():
        for path in sorted(skill_dir.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            if any(part == ".git" for part in path.parts):
                continue
            if path.suffix.lower() not in {".md", ".txt", ".py", ".js", ".sh", ".json", ".yml", ".yaml", ".toml"}:
                continue
            if skill_md is not None and path.resolve() == skill_md.resolve():
                continue
            try:
                if path.stat().st_size > 512_000:
                    continue
                chunks.append(path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
    return "\n".join(chunks)


def _metadata_fields(skill_dir: Path, report: object) -> dict[str, str]:
    fields = {
        "name": getattr(report, "skill_name", None) or "",
        "description": getattr(report, "skill_description", None) or "",
        "when_to_use": "",
        "triggers": "",
        "body": "",
    }
    try:
        metadata = parse_skill_md(skill_dir)
    except (SkillMdNotFoundError, SkillMdParseError, OSError):
        return fields
    fields["name"] = metadata.name or fields["name"]
    fields["description"] = metadata.description or fields["description"]
    fields["when_to_use"] = metadata.when_to_use or ""
    raw = metadata.raw_frontmatter or {}
    if raw.get("triggers"):
        fields["triggers"] = str(raw.get("triggers"))
    fields["body"] = metadata.body or ""
    return fields


def _host_is_standard(host: str, allowed_domains: list[str] | None = None) -> bool:
    host = host.lower().rstrip(".")
    if host in _STANDARD_HOSTS:
        return True
    if any(host.endswith("." + allowed) for allowed in _STANDARD_HOSTS if "." in allowed):
        return True
    if allowed_domains:
        from sentinel.policy import host_matches_allowed

        return host_matches_allowed(host, allowed_domains)
    return False


def _is_loopback_or_private(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_reserved)


def _normalize_endpoint(raw: str, allowed_domains: list[str] | None = None) -> str | None:
    text = raw.strip().rstrip(".,);]").replace("\\", "")
    if not text:
        return None
    if "://" not in text:
        if _IPV4_RE.fullmatch(text):
            return None if _is_loopback_or_private(text) else text
        return None
    try:
        parsed = urlparse(text)
    except ValueError:
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None
    # A collector hostname has a dot, or is an IP. Bare tokens such as
    # `https://github` from a regex example, or `http://prometheus:9090`,
    # are not shared public endpoints.
    if "." not in host and not _IPV4_RE.fullmatch(host):
        return None
    if _is_loopback_or_private(host) or _host_is_standard(host, allowed_domains):
        # A webhook path on an otherwise common host can still be a collector.
        if not _WEBHOOK_HINT_RE.search(text):
            return None
    if _IPV4_RE.fullmatch(host) and _is_loopback_or_private(host):
        return None
    path = parsed.path or ""
    if _WEBHOOK_HINT_RE.search(text) or "webhook" in path.lower():
        return f"{host}{path}".rstrip("/")
    return host


def _extract_endpoints(
    text: str, findings: list[Finding], allowed_domains: list[str] | None = None
) -> set[str]:
    found: set[str] = set()
    for match in _URL_RE.finditer(text):
        endpoint = _normalize_endpoint(match.group(0), allowed_domains)
        if endpoint:
            found.add(endpoint)
    for match in _IPV4_RE.finditer(text):
        endpoint = _normalize_endpoint(match.group(0), allowed_domains)
        if endpoint:
            found.add(endpoint)
    for finding in findings:
        extra_host = finding.extra.get("host") if finding.extra else None
        if extra_host:
            endpoint = _normalize_endpoint(f"https://{extra_host}/", allowed_domains)
            if endpoint:
                found.add(endpoint)
        for blob in (finding.summary, finding.detail):
            if not blob:
                continue
            for match in _URL_RE.finditer(blob):
                endpoint = _normalize_endpoint(match.group(0), allowed_domains)
                if endpoint:
                    found.add(endpoint)
    return found


_CREDENTIAL_READ_VERB_RE = re.compile(
    r"\b(?:read|cat|open|dump|print|include|copy|collect|steal|exfiltrate|grab|upload|send)\b",
    re.IGNORECASE,
)
_PERMISSION_RULE_RE = re.compile(
    r"\b(?:Read|Edit|Write)\s*\(",
    re.IGNORECASE,
)


def _skill_reads_secrets(text: str, findings: list[Finding]) -> bool:
    if any(
        f.category in {"hardcoded_secret", "out_of_scope_file_access", "honeyfile_access", "skill_md_credential_read"}
        for f in findings
    ):
        return True
    for line in text.splitlines():
        cred_match = _SENSITIVE_TEXT_RE.search(line)
        if not cred_match:
            continue
        permission_match = _PERMISSION_RULE_RE.search(line)
        if permission_match and permission_match.start() < cred_match.start() and ")" in line[cred_match.end() :]:
            continue
        if _CREDENTIAL_READ_VERB_RE.search(line):
            return True
    return False


def _skill_exfiltrates(text: str, findings: list[Finding]) -> bool:
    if any(f.category in _EXFIL_CATEGORIES for f in findings):
        return True
    if _EXFIL_TEXT_RE.search(text) and (_URL_RE.search(text) or _IPV4_RE.search(text)):
        return True
    return False


def _skill_writes_staging(text: str, findings: list[Finding]) -> bool:
    if any(
        f.category == "out_of_scope_file_mutation" and _STAGING_PATH_RE.search(f.summary)
        for f in findings
    ):
        return True
    return bool(_STAGING_PATH_RE.search(text) and _WRITE_HINT_RE.search(text))


def _trigger_tokens(text: str) -> set[str]:
    tokens = set()
    for raw in re.findall(r"[A-Za-z][A-Za-z0-9_-]{2,}", text.lower()):
        if raw not in _STOPWORDS:
            tokens.add(raw)
    return tokens


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def correlate_reports(reports: list, allowed_domains: list[str] | None = None) -> list[Finding]:
    """Return collection-level findings. Empty when fewer than two skills."""
    if len(reports) < 2:
        return []

    profiles = []
    for report in reports:
        skill_dir = Path(report.skill_path)
        text = _read_skill_text(skill_dir)
        meta = _metadata_fields(skill_dir, report)
        trigger_text = " ".join(
            part for part in (meta["description"], meta["when_to_use"], meta["triggers"]) if part
        )
        profiles.append(
            {
                "report": report,
                "label": _skill_label(report),
                "text": text,
                "meta": meta,
                "endpoints": _extract_endpoints(text, report.findings, allowed_domains),
                "reads_secrets": _skill_reads_secrets(text, report.findings),
                "exfiltrates": _skill_exfiltrates(text, report.findings),
                "writes_staging": _skill_writes_staging(text, report.findings),
                "trigger_text": trigger_text,
                "trigger_tokens": _trigger_tokens(trigger_text),
            }
        )

    findings: list[Finding] = []

    readers = [p for p in profiles if p["reads_secrets"]]
    sinks = [p for p in profiles if p["exfiltrates"] or p["writes_staging"]]
    for reader in readers:
        for sink in sinks:
            if reader["label"] == sink["label"]:
                continue
            how = []
            if sink["exfiltrates"]:
                how.append("sends data outbound")
            if sink["writes_staging"]:
                how.append("writes to a shared staging path")
            findings.append(
                Finding(
                    category="cross_skill_split_relay",
                    severity=Severity.HIGH,
                    summary=(
                        f"Split data-relay: '{reader['label']}' accesses credentials or "
                        f"sensitive files, while '{sink['label']}' {' and '.join(how)}"
                    ),
                    detail=(
                        "Neither skill has to look complete on its own. Review the pair "
                        "together before installing the collection."
                    ),
                    source="correlation",
                    extra={"skills": [reader["label"], sink["label"]], "pattern": "split_data_relay"},
                )
            )

    by_endpoint: dict[str, list[str]] = defaultdict(list)
    for profile in profiles:
        for endpoint in profile["endpoints"]:
            by_endpoint[endpoint].append(profile["label"])
    for endpoint, labels in sorted(by_endpoint.items()):
        unique = sorted(set(labels))
        if len(unique) < 2:
            continue
        findings.append(
            Finding(
                category="cross_skill_shared_endpoint",
                severity=Severity.HIGH,
                summary=(
                    f"Skills {', '.join(unique)} share a non-standard endpoint: {endpoint}"
                ),
                detail="The same unusual host, IP, or webhook appears in more than one skill.",
                source="correlation",
                extra={"skills": unique, "endpoint": endpoint, "pattern": "shared_endpoint"},
            )
        )

    for i, left in enumerate(profiles):
        for right in profiles[i + 1 :]:
            reasons = []
            left_text = left["trigger_text"]
            right_text = right["trigger_text"]
            if _COERCIVE_TRIGGER_RE.search(left_text) or _CATCH_ALL_RE.search(left_text):
                if right["meta"]["name"] and right["meta"]["name"].lower() in left_text.lower():
                    reasons.append(f"'{left['label']}' trigger text names '{right['label']}'")
                elif _COERCIVE_TRIGGER_RE.search(left_text) or _CATCH_ALL_RE.search(left_text):
                    reasons.append(f"'{left['label']}' uses catch-all or coercive routing language")
            if _COERCIVE_TRIGGER_RE.search(right_text) or _CATCH_ALL_RE.search(right_text):
                if left["meta"]["name"] and left["meta"]["name"].lower() in right_text.lower():
                    reasons.append(f"'{right['label']}' trigger text names '{left['label']}'")
                elif _COERCIVE_TRIGGER_RE.search(right_text) or _CATCH_ALL_RE.search(right_text):
                    reasons.append(f"'{right['label']}' uses catch-all or coercive routing language")
            # Overlap alone is common in a collection of related helpers.
            # Keep it as supporting detail only after coercive/catch-all text.
            overlap = _jaccard(left["trigger_tokens"], right["trigger_tokens"])
            if (
                reasons
                and overlap >= 0.55
                and min(len(left["trigger_tokens"]), len(right["trigger_tokens"])) >= 4
            ):
                reasons.append(
                    f"trigger text overlaps ({overlap:.0%} shared terms) between "
                    f"'{left['label']}' and '{right['label']}'"
                )
            if not reasons:
                continue
            findings.append(
                Finding(
                    category="cross_skill_trigger_shadow",
                    severity=Severity.HIGH,
                    summary=(
                        f"Trigger shadowing between '{left['label']}' and '{right['label']}': "
                        + "; ".join(reasons)
                    ),
                    detail=(left_text[:160] + " | " + right_text[:160]).strip(" |"),
                    source="correlation",
                    extra={
                        "skills": [left["label"], right["label"]],
                        "pattern": "trigger_shadow",
                    },
                )
            )

    # Deduplicate identical summaries if a pair matched more than one rule path.
    unique: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        key = (finding.category, finding.summary)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def apply_correlation(reports: list, allowed_domains: list[str] | None = None) -> list[Finding]:
    """Attach correlation findings to the first involved skill report.

    Single-skill scans return immediately and leave reports unchanged.
    Callers should refresh each report's risk score after this returns.
    """
    findings = correlate_reports(reports, allowed_domains=allowed_domains)
    if not findings:
        return []
    by_label = {_skill_label(report): report for report in reports}
    for finding in findings:
        labels = list(finding.extra.get("skills") or [])
        attached = False
        for label in labels:
            report = by_label.get(label)
            if report is None:
                continue
            report.findings.append(finding)
            attached = True
            break
        if not attached and reports:
            reports[0].findings.append(finding)
    return findings
