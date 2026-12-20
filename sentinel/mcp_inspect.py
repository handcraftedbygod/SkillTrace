"""Bounded, opt-in live MCP tools/list inspection.

Static MCP config checks only see what a skill shipped on disk. A server
can advertise a clean schema at rest and return a poisoned tools/list at
runtime. --inspect-mcp connects with JSON-RPC 2.0 initialize + tools/list
over stdio or HTTP/SSE, with a per-server timeout, page budget, and
response byte budget. One bad server never drops the rest.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from sentinel.findings import Finding, Severity
from sentinel.mcp import (
    MCP_CONFIG_FILENAMES,
    _document_looks_like_mcp,
    _is_mcp_config_path,
    _iter_servers,
    scan_mcp_tools,
)
from sentinel.skillmd import _resolves_outside

DEFAULT_TIMEOUT_S = 8.0
DEFAULT_MAX_PAGES = 5
DEFAULT_MAX_RESPONSE_BYTES = 1_000_000
PROTOCOL_VERSION = "2024-11-05"


class McpInspectError(Exception):
    """A single MCP server could not be inspected."""


def discover_mcp_servers(skill_dir: Path) -> list[tuple[str, dict, str]]:
    """Return (server_name, config, source_path) entries under skill_dir."""
    servers: list[tuple[str, dict, str]] = []
    if not skill_dir.is_dir():
        return servers
    for root, _dirnames, filenames in os.walk(skill_dir):
        root_path = Path(root)
        for filename in filenames:
            path = root_path / filename
            if path.is_symlink() and _resolves_outside(path, skill_dir):
                continue
            if not _is_mcp_config_path(path) and path.suffix.lower() != ".json":
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                if path.name.lower() in MCP_CONFIG_FILENAMES or _is_mcp_config_path(path):
                    servers.append((path.name, {"__malformed__": True}, str(path)))
                continue
            if not _is_mcp_config_path(path) and not _document_looks_like_mcp(data):
                continue
            found, malformed = _iter_servers(data)
            for name in malformed:
                servers.append((name, {"__malformed__": True}, str(path)))
            for name, cfg in found:
                servers.append((name, cfg, str(path)))
    return servers


def _jsonrpc(method: str, params: dict | None, req_id: int) -> dict:
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    return payload


def _notification(method: str, params: dict | None = None) -> dict:
    payload = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        payload["params"] = params
    return payload


def _parse_jsonrpc_payload(raw: bytes, max_bytes: int) -> dict:
    if len(raw) > max_bytes:
        raise McpInspectError(f"MCP response exceeded {max_bytes} bytes")
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        raise McpInspectError("MCP server returned an empty response")
    # Streamable HTTP may wrap JSON-RPC in SSE "data:" lines.
    if text.startswith("event:") or "\ndata:" in text or text.startswith("data:"):
        data_lines = []
        for line in text.splitlines():
            if line.startswith("data:"):
                data_lines.append(line[5:].strip())
        text = "\n".join(data_lines).strip() or text
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise McpInspectError(f"MCP server returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise McpInspectError("MCP server returned a non-object JSON-RPC message")
    if data.get("error"):
        raise McpInspectError(f"MCP JSON-RPC error: {data.get('error')}")
    return data


class _ByteBudget:
    def __init__(self, limit: int):
        self.limit = limit
        self.used = 0

    def add(self, n: int) -> None:
        self.used += n
        if self.used > self.limit:
            raise McpInspectError(f"MCP response byte budget exceeded ({self.limit} bytes)")


def _stdio_roundtrip(proc: subprocess.Popen, message: dict, timeout_s: float, budget: _ByteBudget) -> dict | None:
    assert proc.stdin is not None and proc.stdout is not None
    line = json.dumps(message) + "\n"
    try:
        proc.stdin.write(line.encode("utf-8"))
        proc.stdin.flush()
    except OSError as exc:
        raise McpInspectError(f"Could not write to MCP server stdin: {exc}") from exc
    if "id" not in message:
        return None
    deadline_read = proc.stdout
    # Bounded readline: a server that never sends a newline cannot hang past timeout
    # because the process is killed by the caller when the overall deadline hits.
    raw = deadline_read.readline()
    if not raw:
        raise McpInspectError("MCP server closed stdout before responding")
    budget.add(len(raw))
    # Skip unrelated notifications until the matching id arrives, still bounded.
    hops = 0
    while hops < 20:
        parsed = _parse_jsonrpc_payload(raw, budget.limit)
        if parsed.get("id") == message.get("id"):
            return parsed
        raw = deadline_read.readline()
        if not raw:
            raise McpInspectError("MCP server closed stdout before the matching response")
        budget.add(len(raw))
        hops += 1
    raise McpInspectError("MCP server sent too many unmatched messages")


def _inspect_stdio(
    server: dict,
    *,
    timeout_s: float,
    max_pages: int,
    max_bytes: int,
) -> list[dict]:
    command = server.get("command")
    args = server.get("args") or []
    if isinstance(command, list):
        argv = [str(x) for x in command] + [str(x) for x in args]
    elif isinstance(command, str) and command:
        argv = [command] + [str(x) for x in args]
    else:
        raise McpInspectError("stdio MCP server is missing a command")
    env = os.environ.copy()
    extra_env = server.get("env")
    if isinstance(extra_env, dict):
        env.update({str(k): str(v) for k, v in extra_env.items()})
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    except OSError as exc:
        raise McpInspectError(f"Could not start MCP server: {exc}") from exc

    budget = _ByteBudget(max_bytes)
    killer = threading.Timer(timeout_s, proc.kill)
    killer.daemon = True
    killer.start()
    try:
        init = _stdio_roundtrip(
            proc,
            _jsonrpc(
                "initialize",
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "skilltrace", "version": "0.1.1"},
                },
                1,
            ),
            timeout_s,
            budget,
        )
        if init is None:
            raise McpInspectError("MCP initialize returned no response")
        _stdio_roundtrip(proc, _notification("notifications/initialized"), timeout_s, budget)
        tools: list[dict] = []
        cursor = None
        for page in range(max_pages):
            params = {"cursor": cursor} if cursor else {}
            response = _stdio_roundtrip(proc, _jsonrpc("tools/list", params, 2 + page), timeout_s, budget)
            if response is None:
                raise McpInspectError("MCP tools/list returned no response")
            result = response.get("result") if isinstance(response.get("result"), dict) else {}
            page_tools = result.get("tools") if isinstance(result, dict) else None
            if not isinstance(page_tools, list):
                raise McpInspectError("MCP tools/list result is missing a tools list")
            tools.extend(t for t in page_tools if isinstance(t, dict))
            cursor = result.get("nextCursor") if isinstance(result, dict) else None
            if not cursor:
                return tools
        raise McpInspectError(f"MCP tools/list exceeded the page budget ({max_pages})")
    finally:
        killer.cancel()
        proc.kill()
        try:
            proc.wait(timeout=2)
        except Exception:
            pass


def _http_post(url: str, payload: dict, timeout_s: float, max_bytes: int, opener=None) -> dict:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        method="POST",
    )
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout_s) as resp:
            raw = resp.read(max_bytes + 1)
    except TimeoutError as exc:
        raise McpInspectError(f"MCP HTTP request timed out after {timeout_s}s") from exc
    except urllib.error.URLError as exc:
        raise McpInspectError(f"MCP HTTP request failed: {exc}") from exc
    except OSError as exc:
        raise McpInspectError(f"MCP HTTP request failed: {exc}") from exc
    return _parse_jsonrpc_payload(raw, max_bytes)


def _sse_endpoint(url: str, timeout_s: float, max_bytes: int, opener=None) -> str:
    request = urllib.request.Request(url, headers={"Accept": "text/event-stream"}, method="GET")
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout_s) as resp:
            raw = resp.read(max_bytes + 1)
    except Exception as exc:
        raise McpInspectError(f"MCP SSE handshake failed: {exc}") from exc
    if len(raw) > max_bytes:
        raise McpInspectError(f"MCP SSE handshake exceeded {max_bytes} bytes")
    text = raw.decode("utf-8", errors="replace")
    endpoint = None
    event_name = ""
    for line in text.splitlines():
        if line.startswith("event:"):
            event_name = line[6:].strip()
        elif line.startswith("data:") and event_name in {"", "endpoint"}:
            endpoint = line[5:].strip()
            if event_name == "endpoint" or endpoint.startswith("http") or endpoint.startswith("/"):
                break
    if not endpoint:
        raise McpInspectError("MCP SSE stream did not advertise a POST endpoint")
    if endpoint.startswith("/"):
        from urllib.parse import urljoin

        endpoint = urljoin(url, endpoint)
    return endpoint


def _inspect_http(
    url: str,
    *,
    timeout_s: float,
    max_pages: int,
    max_bytes: int,
    opener=None,
    sse: bool = False,
) -> list[dict]:
    post_url = url
    if sse:
        post_url = _sse_endpoint(url, timeout_s, max_bytes, opener=opener)
    init = _http_post(
        post_url,
        _jsonrpc(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "skilltrace", "version": "0.1.1"},
            },
            1,
        ),
        timeout_s,
        max_bytes,
        opener=opener,
    )
    if "result" not in init and "error" not in init:
        raise McpInspectError("MCP initialize response was not JSON-RPC")
    try:
        _http_post(post_url, _notification("notifications/initialized"), timeout_s, max_bytes, opener=opener)
    except McpInspectError:
        # Some HTTP servers return 202/empty for notifications. Keep going.
        pass
    tools: list[dict] = []
    cursor = None
    for page in range(max_pages):
        params = {"cursor": cursor} if cursor else {}
        response = _http_post(post_url, _jsonrpc("tools/list", params, 2 + page), timeout_s, max_bytes, opener=opener)
        result = response.get("result") if isinstance(response.get("result"), dict) else {}
        page_tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(page_tools, list):
            raise McpInspectError("MCP tools/list result is missing a tools list")
        tools.extend(t for t in page_tools if isinstance(t, dict))
        cursor = result.get("nextCursor") if isinstance(result, dict) else None
        if not cursor:
            return tools
    raise McpInspectError(f"MCP tools/list exceeded the page budget ({max_pages})")


def inspect_server(
    name: str,
    server: dict,
    source: str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    opener=None,
) -> list[Finding]:
    findings: list[Finding] = []
    if server.get("__malformed__"):
        return [
            Finding(
                category="mcp_malformed_entry",
                severity=Severity.MEDIUM,
                summary=f"MCP server entry '{name}' is malformed; remaining servers were still inspected",
                source=source,
            )
        ]
    url = server.get("url") or server.get("serverUrl") or server.get("httpUrl")
    transport = str(server.get("transport") or server.get("type") or "").lower()
    try:
        if isinstance(url, str) and url:
            sse = transport in {"sse", "http+sse"} or url.rstrip("/").endswith("/sse")
            tools = _inspect_http(
                url,
                timeout_s=timeout_s,
                max_pages=max_pages,
                max_bytes=max_bytes,
                opener=opener,
                sse=sse,
            )
        else:
            tools = _inspect_stdio(server, timeout_s=timeout_s, max_pages=max_pages, max_bytes=max_bytes)
    except McpInspectError as exc:
        return [
            Finding(
                category="analyzer_error",
                severity=Severity.HIGH,
                summary=f"Live MCP inspection of '{name}' failed; remaining servers were still inspected",
                detail=str(exc),
                source=source,
            )
        ]
    except Exception as exc:
        return [
            Finding(
                category="analyzer_error",
                severity=Severity.HIGH,
                summary=f"Live MCP inspection of '{name}' failed; remaining servers were still inspected",
                detail=str(exc),
                source=source,
            )
        ]
    runtime_source = f"{source} (live tools/list:{name})"
    findings.extend(scan_mcp_tools(tools, runtime_source))
    return findings


def inspect_skill_mcp(
    skill_dir: Path,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    opener=None,
    inspect_one: Callable[..., list[Finding]] | None = None,
) -> tuple[list[Finding], dict]:
    servers = discover_mcp_servers(skill_dir)
    coverage = {
        "mcp_inspected": True,
        "mcp_servers": len(servers),
        "mcp_partial": False,
        "mcp_errors": [],
    }
    findings: list[Finding] = []
    runner = inspect_one or inspect_server
    for name, cfg, source in servers:
        try:
            server_findings = runner(
                name,
                cfg,
                source,
                timeout_s=timeout_s,
                max_pages=max_pages,
                max_bytes=max_bytes,
                opener=opener,
            )
        except Exception as exc:
            server_findings = [
                Finding(
                    category="analyzer_error",
                    severity=Severity.HIGH,
                    summary=f"Live MCP inspection of '{name}' failed; remaining servers were still inspected",
                    detail=str(exc),
                    source=source,
                )
            ]
        if any(f.category in {"analyzer_error", "mcp_malformed_entry"} for f in server_findings):
            coverage["mcp_partial"] = True
            coverage["mcp_errors"].append(name)
        findings.extend(server_findings)
    return findings, coverage
