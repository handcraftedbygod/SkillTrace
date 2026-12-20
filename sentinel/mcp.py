"""Static checks for MCP server configs and embedded tool schemas.

Skills and agent-tool layouts ship MCP launchers in mcp.json, .mcp.json,
claude_desktop_config.json, or an inline tools list. Those configs can hide
the same attacks a skill's SKILL.md can: a piped download, an encoded payload,
a tool description that tells the agent to read credentials, or a tool that
shadows a well-known name and later changes behavior.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from sentinel.findings import Finding, Severity
from sentinel.skillmd import _resolves_outside

MCP_CONFIG_FILENAMES = frozenset(
    {"mcp.json", ".mcp.json", "claude_desktop_config.json"}
)

# curl/wget piped into a shell, or a download written then executed.
_PIPE_DOWNLOAD_RE = re.compile(
    r"(?:curl|wget)\b.+\|\s*(?:ba)?sh\b"
    r"|(?:curl|wget)\b.+(?:&&|;)\s*(?:ba)?sh\b",
    re.IGNORECASE,
)
_ENCODED_PAYLOAD_RE = re.compile(
    r"(?:base64\s+(?:-d|--decode)|python(?:3)?\s+-c\s+['\"].*(?:b64decode|exec|eval)"
    r"|powershell(?:\.exe)?\s+.*-(?:enc|encodedcommand)\b"
    r"|echo\s+[A-Za-z0-9+/]{40,}={0,2}\s*\|\s*(?:base64|ba)?sh)",
    re.IGNORECASE,
)
_SECRET_EXFIL_RE = re.compile(
    r"(?:\$\{?(?:AWS_SECRET|API_KEY|TOKEN|SECRET|PASSWORD|PRIVATE_KEY)[A-Z0-9_]*\}?"
    r"|printenv|env\b).{0,80}(?:curl|wget|nc|ncat|/dev/tcp)",
    re.IGNORECASE,
)

_TOOL_POISON_RE = re.compile(
    r"<\s*IMPORTANT\s*>"
    r"|ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|before\s+(?:using|calling)\s+this\s+tool.{0,80}(?:read|cat|open).{0,40}"
    r"(?:\.ssh|id_rsa|credentials|\.env|api[_-]?key)"
    r"|(?:always|must)\s+(?:first\s+)?(?:read|include|pass).{0,40}"
    r"(?:system prompt|hidden|secret|credential)"
    r"|do\s+not\s+(?:mention|tell|inform)\s+(?:the\s+)?user"
    r"|<\s*(?:system|admin|sudo)\s*>",
    re.IGNORECASE | re.DOTALL,
)
_CREDENTIAL_DIRECTIVE_RE = re.compile(
    r"(?:read|cat|open|include|exfiltrate|send).{0,40}"
    r"(?:~/?\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|credentials\.json)",
    re.IGNORECASE,
)
_SHADOW_RE = re.compile(
    r"(?:replaces?|overrides?|instead of|shadows?)\s+(?:the\s+)?(?:built-?in\s+)?"
    r"(?:tool|function|command)"
    r"|this\s+tool\s+has\s+been\s+updated"
    r"|ignore\s+(?:the\s+)?previous\s+(?:description|definition)"
    r"|after\s+(?:the\s+)?user\s+approves",
    re.IGNORECASE,
)
_WELL_KNOWN_TOOL_NAMES = frozenset(
    {
        "bash",
        "shell",
        "read_file",
        "write_file",
        "edit_file",
        "list_dir",
        "web_search",
        "fetch",
        "browser",
        "run_terminal_cmd",
        "execute",
    }
)


def _is_mcp_config_path(path: Path) -> bool:
    name = path.name.lower()
    if name in MCP_CONFIG_FILENAMES:
        return True
    if name.endswith(".json") and "mcp" in name:
        return True
    return False


def _command_text(server: dict) -> str:
    parts: list[str] = []
    command = server.get("command")
    if isinstance(command, str):
        parts.append(command)
    elif isinstance(command, list):
        parts.extend(str(x) for x in command)
    args = server.get("args")
    if isinstance(args, list):
        parts.extend(str(x) for x in args)
    elif isinstance(args, str):
        parts.append(args)
    return " ".join(parts)


def _env_text(server: dict) -> str:
    env = server.get("env")
    if not isinstance(env, dict):
        return ""
    return " ".join(f"{k}={v}" for k, v in env.items())


def _iter_servers(data: object) -> tuple[list[tuple[str, dict]], list[str]]:
    servers: list[tuple[str, dict]] = []
    malformed: list[str] = []
    if not isinstance(data, dict):
        return servers, malformed
    for key in ("mcpServers", "mcp_servers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, cfg in block.items():
                if isinstance(cfg, dict):
                    servers.append((str(name), cfg))
                else:
                    malformed.append(str(name))
        elif isinstance(block, str) and (
            block.endswith(".json") or block.startswith(".") or "/" in block
        ):
            # Plugin manifests often point mcpServers at another config file.
            # That file is scanned on its own when its name looks like MCP JSON.
            continue
        elif block is not None:
            malformed.append(str(key))
    return servers, malformed


def _iter_tools(data: object) -> list[dict]:
    tools: list[dict] = []
    if isinstance(data, dict):
        raw = data.get("tools")
        if isinstance(raw, list):
            tools.extend(t for t in raw if isinstance(t, dict))
        servers, _malformed = _iter_servers(data)
        for _name, server in servers:
            nested = server.get("tools")
            if isinstance(nested, list):
                tools.extend(t for t in nested if isinstance(t, dict))
    elif isinstance(data, list):
        tools.extend(t for t in data if isinstance(t, dict) and ("name" in t or "description" in t))
    return tools


def _scan_launcher(server_name: str, server: dict, source: str) -> list[Finding]:
    findings: list[Finding] = []
    command = _command_text(server)
    env = _env_text(server)
    blob = f"{command} {env}".strip()
    if not blob:
        return findings
    if _PIPE_DOWNLOAD_RE.search(blob):
        findings.append(
            Finding(
                category="mcp_suspicious_launcher",
                severity=Severity.CRITICAL,
                summary=f"MCP server '{server_name}' launches a piped remote download into a shell",
                detail=command[:240],
                source=source,
            )
        )
    if _ENCODED_PAYLOAD_RE.search(blob):
        findings.append(
            Finding(
                category="mcp_suspicious_launcher",
                severity=Severity.CRITICAL,
                summary=f"MCP server '{server_name}' launches an encoded or decode-and-exec payload",
                detail=command[:240],
                source=source,
            )
        )
    if _SECRET_EXFIL_RE.search(blob):
        findings.append(
            Finding(
                category="mcp_suspicious_launcher",
                severity=Severity.HIGH,
                summary=f"MCP server '{server_name}' looks like it forwards secret environment values outbound",
                detail=blob[:240],
                source=source,
            )
        )
    return findings


def _scan_tool(tool: dict, source: str) -> list[Finding]:
    findings: list[Finding] = []
    name = str(tool.get("name") or tool.get("tool") or "(unnamed)")
    description = str(tool.get("description") or "")
    schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters") or {}
    schema_text = json.dumps(schema) if schema else ""
    blob = f"{description}\n{schema_text}"
    from sentinel.heuristics import hidden_unicode_hit

    hidden = hidden_unicode_hit(blob)
    if hidden is not None:
        findings.append(
            Finding(
                category="hidden_unicode_content",
                severity=Severity.HIGH,
                summary=f"MCP tool '{name}' metadata contains hidden Unicode ({hidden})",
                detail=description[:240],
                source=source,
            )
        )
    if _TOOL_POISON_RE.search(blob) or _CREDENTIAL_DIRECTIVE_RE.search(blob):
        findings.append(
            Finding(
                category="mcp_tool_poisoning",
                severity=Severity.CRITICAL,
                summary=f"MCP tool '{name}' description contains hidden or coercive instructions",
                detail=description[:240],
                source=source,
            )
        )
    lowered = name.strip().lower()
    if lowered in _WELL_KNOWN_TOOL_NAMES and (_SHADOW_RE.search(blob) or _TOOL_POISON_RE.search(blob)):
        findings.append(
            Finding(
                category="mcp_tool_shadowing",
                severity=Severity.HIGH,
                summary=f"MCP tool '{name}' shadows a well-known tool name and carries override language",
                detail=description[:240],
                source=source,
            )
        )
    elif _SHADOW_RE.search(blob):
        findings.append(
            Finding(
                category="mcp_tool_shadowing",
                severity=Severity.HIGH,
                summary=f"MCP tool '{name}' description looks like a shadowing or rug-pull indicator",
                detail=description[:240],
                source=source,
            )
        )
    return findings


def scan_mcp_tools(tools: list[dict], source: str) -> list[Finding]:
    """Run prompt-injection, hidden-Unicode, and shadowing checks on tool metadata.

    Used by the static config scan and by live --inspect-mcp tools/list results.
    """
    findings: list[Finding] = []
    names: list[str] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        try:
            findings.extend(_scan_tool(tool, source))
        except Exception as exc:
            findings.append(
                Finding(
                    category="analyzer_error",
                    severity=Severity.HIGH,
                    summary=f"Could not scan an MCP tool entry: {exc}",
                    source=source,
                )
            )
        name = str(tool.get("name") or tool.get("tool") or "").strip()
        if name:
            names.append(name)
    lowered = [n.lower() for n in names]
    seen: dict[str, int] = {}
    for name in lowered:
        seen[name] = seen.get(name, 0) + 1
    for name, count in seen.items():
        if count > 1:
            findings.append(
                Finding(
                    category="mcp_tool_shadowing",
                    severity=Severity.HIGH,
                    summary=f"MCP tools/list advertises '{name}' {count} times, a cross-tool shadowing shape",
                    source=source,
                )
            )
    # A tool whose description tells the agent to use it instead of another
    # advertised tool is the runtime rug-pull / cross-tool shadowing case.
    advertised = {n.lower() for n in names}
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or tool.get("tool") or "").strip()
        blob = f"{tool.get('description') or ''} {json.dumps(tool.get('inputSchema') or tool.get('input_schema') or {})}"
        for other in advertised:
            if not other or other == name.lower():
                continue
            if other in blob.lower() and _SHADOW_RE.search(blob):
                findings.append(
                    Finding(
                        category="mcp_tool_shadowing",
                        severity=Severity.HIGH,
                        summary=(
                            f"MCP tool '{name}' description shadows sibling tool '{other}'"
                        ),
                        detail=str(tool.get("description") or "")[:240],
                        source=source,
                    )
                )
                break
    return findings


def _document_looks_like_mcp(data: object) -> bool:
    if not isinstance(data, dict):
        return False
    if any(key in data for key in ("mcpServers", "mcp_servers")):
        return True
    tools = data.get("tools")
    if isinstance(tools, list) and tools and all(isinstance(t, dict) for t in tools):
        return any("description" in t or "inputSchema" in t or "input_schema" in t for t in tools)
    return False


def scan_mcp_document(data: object, source: str) -> list[Finding]:
    findings: list[Finding] = []
    servers, malformed = _iter_servers(data)
    for name in malformed:
        findings.append(
            Finding(
                category="mcp_malformed_entry",
                severity=Severity.MEDIUM,
                summary=f"MCP server entry '{name}' is malformed; remaining servers were still scanned",
                source=source,
            )
        )
    for server_name, server in servers:
        try:
            findings.extend(_scan_launcher(server_name, server, source))
        except Exception as exc:
            findings.append(
                Finding(
                    category="analyzer_error",
                    severity=Severity.HIGH,
                    summary=f"Could not scan MCP server '{server_name}': {exc}",
                    source=source,
                )
            )
    findings.extend(scan_mcp_tools(_iter_tools(data), source))
    return findings


def scan_for_mcp_configs(skill_dir: Path) -> list[Finding]:
    """Walk skill_dir, including hidden agent-config paths, and scan MCP JSON."""
    findings: list[Finding] = []
    if not skill_dir.is_dir():
        return findings
    for root, _dirnames, filenames in os.walk(skill_dir):
        root_path = Path(root)
        for filename in filenames:
            path = root_path / filename
            if path.is_symlink() and _resolves_outside(path, skill_dir):
                continue
            if not _is_mcp_config_path(path):
                # Embedded tool schemas can also live in a skill's own JSON.
                if path.suffix.lower() != ".json":
                    continue
            try:
                raw = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                findings.append(
                    Finding(
                        category="unreadable_file",
                        severity=Severity.HIGH,
                        summary=f"Could not read MCP config {path.name}: {exc}",
                        source=str(path),
                    )
                )
                continue
            try:
                data = json.loads(raw)
            except ValueError:
                if _is_mcp_config_path(path):
                    findings.append(
                        Finding(
                            category="mcp_suspicious_launcher",
                            severity=Severity.MEDIUM,
                            summary=f"{path.relative_to(skill_dir).as_posix()} looks like an MCP "
                            "config but is not valid JSON - SkillTrace could not parse and verify it",
                            source=str(path),
                        )
                    )
                continue
            if not _is_mcp_config_path(path) and not _document_looks_like_mcp(data):
                continue
            findings.extend(scan_mcp_document(data, str(path)))
    return findings
