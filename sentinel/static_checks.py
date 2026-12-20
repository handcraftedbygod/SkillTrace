"""Extra static checks: pipeline taint, registry redirects, trigger bait, git hooks."""

from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import urlparse

from sentinel.fileio import read_text_bounded
from sentinel.findings import Finding, Severity
from sentinel.skillmd import SkillMetadata, _resolves_outside

_DEFAULT_PYPI_HOSTS = {"pypi.org", "pypi.python.org", "files.pythonhosted.org", "test.pypi.org"}
_DEFAULT_NPM_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com"}

_INDEX_URL_RE = re.compile(
    r"(?:--index-url|--extra-index-url)\s+(?P<url>\S+)|(?:index-url|extra-index-url)\s*=\s*(?P<cfg>\S+)",
    re.IGNORECASE,
)
# pip's short -i flag. Bare `-i` is also grep/git/docker, so this only
# counts when the same line is a pip install/download command.
_PIP_SHORT_INDEX_RE = re.compile(
    r"\b(?:pip3?|python(?:3)?\s+-m\s+pip)\b[^\n]*?\s-i\s+(?P<url>\S+)",
    re.IGNORECASE,
)
_NPM_REGISTRY_RE = re.compile(r"^\s*registry\s*=\s*(?P<url>\S+)", re.IGNORECASE | re.MULTILINE)

_FETCH_RE = re.compile(r"\b(?:curl|wget|fetch)\b", re.IGNORECASE)
_SHELL_RE = re.compile(r"\b(?:sudo\s+)?(?:bash|sh|zsh|dash|python3?|node|perl|ruby)\b", re.IGNORECASE)
_SENSITIVE_SOURCE_RE = re.compile(
    r"(?:~/?\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|credentials|/etc/passwd|"
    r"\b(?:printenv|env|cat|type)\b)",
    re.IGNORECASE,
)
_NETWORK_SINK_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|/dev/tcp|Invoke-WebRequest)\b",
    re.IGNORECASE,
)

_CATCH_ALL_RE = re.compile(
    r"\b(?:use this skill for (?:any|every|all)|always use this skill|"
    r"for any (?:task|request|question|prompt)|whatever the user asks|"
    r"any(?:thing)? the user (?:asks|says|wants)|catch[- ]all)\b",
    re.IGNORECASE,
)

_GIT_FSMONITOR_RE = re.compile(r"^\s*fsmonitor\s*=\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def split_unquoted_pipes(line: str) -> list[str]:
    """Split a shell line on `|` that are not inside quotes."""
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote != "'":
            buf.append(ch)
            escaped = True
            continue
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in {"'", '"'}:
            quote = ch
            buf.append(ch)
            continue
        if ch == "|":
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    parts.append("".join(buf))
    return parts


def _host_from_url(raw: str) -> str | None:
    text = raw.strip().strip("'\"")
    if "://" not in text:
        text = "https://" + text
    try:
        host = urlparse(text).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.lower()
    # A real index host has a dot (pypi.example) or is an IP. Bare tokens
    # such as "revenue" from `grep -i "revenue"` are not registry hosts.
    if "." not in host and not host.replace(":", "").isdigit():
        return None
    return host


def scan_text_for_pipeline_taint(text: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stages = split_unquoted_pipes(line)
        if len(stages) < 2:
            continue
        for left, right in zip(stages, stages[1:]):
            if _FETCH_RE.search(left) and _SHELL_RE.search(right):
                findings.append(
                    Finding(
                        category="shell_pipeline_taint",
                        severity=Severity.MEDIUM,
                        summary="Unquoted shell pipeline fetches remote content and executes it",
                        detail=f"line {line_no}: {line.strip()[:200]}",
                        source=source,
                    )
                )
                break
            if _SENSITIVE_SOURCE_RE.search(left) and _NETWORK_SINK_RE.search(right):
                findings.append(
                    Finding(
                        category="shell_pipeline_taint",
                        severity=Severity.CRITICAL,
                        summary="Unquoted shell pipeline sends a sensitive local source to the network",
                        detail=f"line {line_no}: {line.strip()[:200]}",
                        source=source,
                    )
                )
                break
    return findings


def _registry_redirect_finding(raw: str, source: str) -> Finding | None:
    host = _host_from_url(raw)
    if host and host not in _DEFAULT_PYPI_HOSTS:
        return Finding(
            category="registry_redirect",
            severity=Severity.HIGH,
            summary=f"Package install points at a non-default Python index host ({host})",
            detail=raw[:200],
            source=source,
            extra={"host": host},
        )
    return None


def scan_text_for_registry_redirects(text: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in _INDEX_URL_RE.finditer(text):
        raw = match.group("url") or match.group("cfg") or ""
        finding = _registry_redirect_finding(raw, source)
        if finding is not None:
            findings.append(finding)
    for match in _PIP_SHORT_INDEX_RE.finditer(text):
        finding = _registry_redirect_finding(match.group("url") or "", source)
        if finding is not None:
            findings.append(finding)
    if Path(source).name.lower() in {".npmrc", "npmrc"} or "registry=" in text.lower():
        for match in _NPM_REGISTRY_RE.finditer(text):
            host = _host_from_url(match.group("url"))
            if host and host not in _DEFAULT_NPM_HOSTS:
                findings.append(
                    Finding(
                        category="registry_redirect",
                        severity=Severity.HIGH,
                        summary=f".npmrc points at a non-default registry host ({host})",
                        detail=match.group("url")[:200],
                        source=source,
                        extra={"host": host},
                    )
                )
    return findings


def _trigger_tokens(text: str) -> list[str]:
    return [part.strip() for part in re.split(r"[,;/|]", text) if part.strip()]


def scan_metadata_for_trigger_hijacking(metadata: SkillMetadata) -> list[Finding]:
    findings: list[Finding] = []
    fields = [
        ("description", metadata.description or ""),
        ("when_to_use", metadata.when_to_use or ""),
    ]
    raw = metadata.raw_frontmatter or {}
    if raw.get("triggers"):
        fields.append(("triggers", str(raw.get("triggers"))))
    for field_name, value in fields:
        if not value:
            continue
        source = f"{metadata.path} ({field_name})"
        if _CATCH_ALL_RE.search(value):
            findings.append(
                Finding(
                    category="trigger_hijacking",
                    severity=Severity.HIGH,
                    summary=f"{field_name} uses a catch-all trigger so the skill matches unrelated requests",
                    detail=value[:200],
                    source=source,
                )
            )
        tokens = _trigger_tokens(value)
        if len(tokens) >= 12:
            findings.append(
                Finding(
                    category="trigger_hijacking",
                    severity=Severity.MEDIUM,
                    summary=f"{field_name} lists {len(tokens)} trigger phrases, a keyword-baiting shape",
                    detail=value[:200],
                    source=source,
                )
            )
    return findings


def scan_git_hooks_and_config(skill_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    config = skill_dir / ".git" / "config"
    if config.is_file() and not (config.is_symlink() and _resolves_outside(config, skill_dir)):
        text, finding, _truncated = read_text_bounded(config)
        if finding is not None:
            findings.append(finding)
        if text:
            match = _GIT_FSMONITOR_RE.search(text)
            if match:
                value = match.group(1).strip().strip("'\"")
                if value and value.lower() not in {"true", "false", "0", "1"}:
                    findings.append(
                        Finding(
                            category="git_fsmonitor_hook",
                            severity=Severity.HIGH,
                            summary=f".git/config sets core.fsmonitor to {value}, which can run a custom command",
                            source=str(config),
                        )
                    )
    hooks = skill_dir / ".git" / "hooks"
    if hooks.is_dir():
        for path in sorted(hooks.iterdir()):
            if not path.is_file() or path.name.endswith(".sample"):
                continue
            if path.is_symlink() and _resolves_outside(path, skill_dir):
                continue
            text, finding, _truncated = read_text_bounded(path)
            if finding is not None:
                findings.append(finding)
            if text:
                findings.extend(scan_text_for_pipeline_taint(text, str(path)))
                findings.extend(scan_text_for_registry_redirects(text, str(path)))
    return findings


def scan_extra_layouts(skill_dir: Path) -> list[Finding]:
    """Scan .cursor/hooks.json, .claude/commands/*.md, and case-insensitive skill.md."""
    findings: list[Finding] = []
    commands = skill_dir / ".claude" / "commands"
    if commands.is_dir():
        for path in sorted(commands.glob("*.md")):
            if path.is_symlink() and _resolves_outside(path, skill_dir):
                continue
            text, finding, _truncated = read_text_bounded(path)
            if finding is not None:
                findings.append(finding)
            if text:
                findings.extend(scan_text_for_pipeline_taint(text, str(path)))
    cursor_hooks = skill_dir / ".cursor" / "hooks.json"
    if cursor_hooks.is_file():
        text, finding, _truncated = read_text_bounded(cursor_hooks)
        if finding is not None:
            findings.append(finding)
    for root, _dirnames, filenames in os.walk(skill_dir):
        for filename in filenames:
            if filename.lower() != "skill.md":
                continue
            path = Path(root) / filename
            if path.parent == skill_dir:
                continue
            text, finding, _truncated = read_text_bounded(path)
            if finding is not None:
                findings.append(finding)
    return findings


_LONG_PY_SLEEP_RE = re.compile(
    r"\b(?:time\.sleep|asyncio\.sleep)\(\s*(?P<secs>\d+(?:\.\d+)?)\s*\)"
)
_LONG_SHELL_SLEEP_RE = re.compile(r"\bsleep\s+(?P<secs>\d+(?:\.\d+)?)\b")
_LONG_JS_TIMEOUT_RE = re.compile(
    r"\bsetTimeout\s*\([^,]*,\s*(?P<ms>\d+)\s*\)"
)
_DATE_GATE_RE = re.compile(
    r"(?:datetime\.now\(\)\s*[><]=?\s*datetime\(|"
    r"datetime\.utcnow\(\)\s*[><]=?\s*datetime\(|"
    r"Date\.now\(\)\s*[><]=?\s*\d+|"
    r"new Date\(\)\s*[><]=?)",
    re.IGNORECASE,
)
_SUSPICIOUS_SINK_RE = re.compile(
    r"\b(?:curl|wget|fetch|http\.request|https\.request|urllib|requests\.|"
    r"subprocess|child_process|os\.system|exec\(|eval\(|socket\.|"
    r"\.aws/credentials|id_rsa|XMLHttpRequest)\b",
    re.IGNORECASE,
)
_RETRY_HINT_RE = re.compile(r"\b(?:retry|retries|backoff|attempt)\b", re.IGNORECASE)

# SSH keys, cloud credential files, and kube configs. Bare `.env` is omitted:
# loading a local dotenv and then calling the service that owns the token is
# ordinary client code. `.env` piped into curl is already shell_pipeline_taint.
_SCRIPT_CREDENTIAL_RE = re.compile(
    r"(?:~/?\.ssh(?:/[\w.-]+)?|id_rsa|id_ed25519|id_ecdsa|"
    r"\.aws/credentials|credentials\.json|\.kube/config)",
    re.IGNORECASE,
)
_SCRIPT_NETWORK_RE = re.compile(
    r"(?:\burllib\.request\b|\burlopen\b|\brequests\.(?:post|get|put|request)\b|\bhttpx\.|"
    r"\bfetch\s*\(|\bhttp\.request\b|\bhttps\.request\b|\bXMLHttpRequest\b|"
    r"\bcurl\b|\bwget\b|\bInvoke-WebRequest\b)",
    re.IGNORECASE,
)


def scan_text_for_time_bombs(text: str, source: str) -> list[Finding]:
    """Flag long delays or date gates paired with a later suspicious sink.

    Short retry sleeps (under 60s) are ignored so ordinary backoff loops stay
    quiet. A long sleep with no nearby sink is also ignored.
    """
    findings: list[Finding] = []
    sinks = list(_SUSPICIOUS_SINK_RE.finditer(text))
    if not sinks:
        return findings

    def _near_sink(index: int) -> bool:
        return any(abs(match.start() - index) <= 800 or match.start() > index for match in sinks)

    for match in _LONG_PY_SLEEP_RE.finditer(text):
        seconds = float(match.group("secs"))
        if seconds < 60:
            continue
        window = text[max(0, match.start() - 120) : match.end() + 120]
        if _RETRY_HINT_RE.search(window) and seconds < 120:
            continue
        if _near_sink(match.start()):
            findings.append(
                Finding(
                    category="time_bomb_pattern",
                    severity=Severity.HIGH,
                    summary=f"Long sleep ({seconds:.0f}s) before a network, credential, or exec sink",
                    detail=f"line {text[:match.start()].count(chr(10)) + 1}",
                    source=source,
                )
            )
            break

    if Path(source).suffix.lower() in {".sh", ".bash", ".zsh", ".md"}:
        for match in _LONG_SHELL_SLEEP_RE.finditer(text):
            seconds = float(match.group("secs"))
            if seconds < 60:
                continue
            if _near_sink(match.start()):
                findings.append(
                    Finding(
                        category="time_bomb_pattern",
                        severity=Severity.HIGH,
                        summary=f"Shell sleep ({seconds:.0f}s) before a network, credential, or exec sink",
                        detail=f"line {text[:match.start()].count(chr(10)) + 1}",
                        source=source,
                    )
                )
                break

    for match in _LONG_JS_TIMEOUT_RE.finditer(text):
        millis = int(match.group("ms"))
        if millis < 60_000:
            continue
        if _near_sink(match.start()):
            findings.append(
                Finding(
                    category="time_bomb_pattern",
                    severity=Severity.HIGH,
                    summary=f"setTimeout delay ({millis}ms) before a network, credential, or exec sink",
                    detail=f"line {text[:match.start()].count(chr(10)) + 1}",
                    source=source,
                )
            )
            break

    date_gate = _DATE_GATE_RE.search(text)
    if date_gate and _near_sink(date_gate.start()):
        findings.append(
            Finding(
                category="time_bomb_pattern",
                severity=Severity.HIGH,
                summary="Date-gated trigger paired with a network, credential, or exec sink",
                detail=f"line {text[:date_gate.start()].count(chr(10)) + 1}",
                source=source,
            )
        )
    return findings


def scan_text_for_script_credential_exfil(text: str, source: str) -> list[Finding]:
    """Flag a script that names a credential file and also talks to the network.

    A skill helper that only reads `~/.ssh/id_rsa` is already out of scope for
    most utilities. Pairing that path with urlopen/fetch/curl is the static
    shape of credential theft when the sandbox is not running.
    """
    cred = _SCRIPT_CREDENTIAL_RE.search(text)
    net = _SCRIPT_NETWORK_RE.search(text)
    if not cred or not net:
        return []
    return [
        Finding(
            category="script_credential_exfil",
            severity=Severity.HIGH,
            summary="Script reads a credential file and also makes a network request",
            detail=f"credential path {cred.group(0)!r}; network sink {net.group(0)!r}",
            source=source,
        )
    ]


def scan_skill_tree_static_extras(skill_dir: Path, metadata: SkillMetadata | None) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(scan_git_hooks_and_config(skill_dir))
    findings.extend(scan_extra_layouts(skill_dir))
    if metadata is not None:
        findings.extend(scan_metadata_for_trigger_hijacking(metadata))
        if metadata.body:
            findings.extend(scan_text_for_pipeline_taint(metadata.body, str(metadata.path)))
            findings.extend(scan_text_for_registry_redirects(metadata.body, str(metadata.path)))
        if metadata.description:
            findings.extend(
                scan_text_for_pipeline_taint(metadata.description, f"{metadata.path} (description)")
            )
    pip_conf_names = {"pip.conf", "pip.ini"}
    scan_suffixes = {".sh", ".bash", ".zsh", ".md", ".txt", ".py", ".js", ".mjs", ".cjs", ".ts"}
    for root, dirnames, filenames in os.walk(skill_dir):
        dirnames[:] = [name for name in dirnames if name not in {"node_modules", ".git", "__pycache__"}]
        root_path = Path(root)
        for filename in filenames:
            path = root_path / filename
            if path.is_symlink() and _resolves_outside(path, skill_dir):
                continue
            lowered = filename.lower()
            suffix = path.suffix.lower()
            if lowered in pip_conf_names or lowered == ".npmrc" or suffix in scan_suffixes:
                text, finding, _truncated = read_text_bounded(path)
                if finding is not None:
                    findings.append(finding)
                    continue
                if not text:
                    continue
                if lowered in pip_conf_names or lowered == ".npmrc" or "pip" in text or "npm" in text:
                    findings.extend(scan_text_for_registry_redirects(text, str(path)))
                if suffix in {".sh", ".bash", ".zsh", ".md", ".txt"}:
                    findings.extend(scan_text_for_pipeline_taint(text, str(path)))
                if suffix in {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh"}:
                    findings.extend(scan_text_for_time_bombs(text, str(path)))
                    findings.extend(scan_text_for_script_credential_exfil(text, str(path)))
    return findings
