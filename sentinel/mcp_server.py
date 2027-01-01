"""Local MCP server over stdio (JSON-RPC 2.0, newline-delimited).

stdout is reserved for protocol frames. Diagnostics go to stderr.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from sentinel import __version__
from sentinel.engine import FAIL_THRESHOLD_CHOICES, SCAN_MODES, reports_payload, run_scan_collecting
from sentinel.findings import Finding, Severity
from sentinel.mcp import scan_for_mcp_configs, scan_mcp_document
from sentinel.policy import (
    PolicyError,
    discover_config_path,
    load_config,
    utc_today,
)
from sentinel.remote import looks_like_remote_target

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}
SERVER_NAME = "skilltrace"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


def _log(message: str) -> None:
    sys.stderr.write(message.rstrip() + "\n")
    sys.stderr.flush()


def _tool_definitions() -> list[dict]:
    return [
        {
            "name": "scan_skill",
            "description": (
                "Scan a local skill path or remote Git/GitHub URL and return the verdict, "
                "risk score, findings, suppressions, and summary. Static mode is the default. "
                "Remote URL scans never load .skilltrace.yml from the cloned repository."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Local path, git URL, or github:owner/repo shorthand",
                    },
                    "ref": {
                        "type": "string",
                        "description": "Branch, tag, or commit SHA for a remote target",
                    },
                    "mode": {
                        "type": "string",
                        "enum": list(SCAN_MODES),
                        "default": "static",
                        "description": "static skips Docker; sandbox runs the skill in the sandbox",
                    },
                    "config": {
                        "type": "string",
                        "description": "Optional local .skilltrace.yml path. Never read from a remote clone",
                    },
                    "check_osv": {
                        "type": "boolean",
                        "default": False,
                        "description": "Query OSV.dev for pinned dependency CVEs",
                    },
                    "inspect_mcp": {
                        "type": "boolean",
                        "default": False,
                        "description": "Connect to configured MCP servers and scan live tools/list metadata",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": list(FAIL_THRESHOLD_CHOICES),
                        "description": "Severity threshold used to mark the scan as failing policy",
                    },
                },
                "required": ["target"],
                "additionalProperties": False,
            },
        },
        {
            "name": "inspect_mcp_config",
            "description": (
                "Inspect an MCP configuration file or a directory of MCP configs using "
                "SkillTrace's static MCP checks and return structured findings."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to an MCP JSON config or a directory that contains one",
                    }
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "check_policy",
            "description": (
                "Inspect the effective .skilltrace.yml policy for a local directory, "
                "including fail threshold, active and expired suppressions, and allow/ignore lists."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Local directory whose policy should be resolved",
                        "default": ".",
                    }
                },
                "additionalProperties": False,
            },
        },
    ]


def _jsonrpc_result(req_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def _tool_result(payload: dict, *, is_error: bool = False) -> dict:
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    result = {
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": is_error,
    }
    return result


def _require_object(params: Any) -> dict:
    if params is None:
        return {}
    if not isinstance(params, dict):
        raise ValueError("params must be an object")
    return params


def _optional_str(params: dict, key: str) -> str | None:
    if key not in params or params[key] is None:
        return None
    value = params[key]
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    return value


def _optional_bool(params: dict, key: str, default: bool = False) -> bool:
    if key not in params or params[key] is None:
        return default
    value = params[key]
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be a boolean")
    return value


def _scan_skill(arguments: dict) -> dict:
    target = arguments.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target is required and must be a non-empty string")
    target = target.strip()
    ref = _optional_str(arguments, "ref")
    mode = _optional_str(arguments, "mode") or "static"
    if mode not in SCAN_MODES:
        raise ValueError("mode must be 'static' or 'sandbox'")
    config = _optional_str(arguments, "config")
    check_osv = _optional_bool(arguments, "check_osv", False)
    inspect_mcp = _optional_bool(arguments, "inspect_mcp", False)
    fail_on = _optional_str(arguments, "fail_on")
    if fail_on is not None and fail_on not in FAIL_THRESHOLD_CHOICES:
        raise ValueError("fail_on must be one of low, medium, high, critical")

    if config and looks_like_remote_target(target):
        config_path = Path(config).expanduser()
        # Remote scans refuse a config that lives inside the clone; an explicit
        # local path is still allowed. Existence is checked by the scan pipeline.
        if not config_path.is_file() and not config_path.is_absolute():
            # Keep going; run_scan_collecting reports missing config as a failure.
            pass

    result = run_scan_collecting(
        target,
        static=(mode == "static"),
        ref=ref,
        config=config,
        check_osv=check_osv,
        inspect_mcp=inspect_mcp,
        fail_on=fail_on,
        trust_target_config=False,
    )
    if result.exit_code not in {0, 1} or not result.reports:
        message = result.stderr.strip() or f"scan failed with exit code {result.exit_code}"
        return _tool_result(
            {
                "error": message,
                "exit_code": result.exit_code,
                "target": target,
            },
            is_error=True,
        )

    payload = reports_payload(result.reports, fail_on=fail_on)
    payload["exit_code"] = result.exit_code
    payload["mode"] = mode
    payload["target"] = target
    if looks_like_remote_target(target):
        payload["remote"] = True
        payload["loaded_remote_config"] = False
    return _tool_result(payload, is_error=False)


def _finding_dicts(findings: list[Finding]) -> list[dict]:
    return [finding.to_dict() for finding in findings]


def _inspect_mcp_config(arguments: dict) -> dict:
    raw_path = arguments.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("path is required and must be a non-empty string")
    path = Path(raw_path).expanduser()
    if not path.exists():
        return _tool_result({"error": f"path not found: {path}", "path": str(path)}, is_error=True)

    findings: list[Finding] = []
    if path.is_dir():
        findings = scan_for_mcp_configs(path)
        source = str(path)
    else:
        source = str(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            return _tool_result({"error": f"could not read {path}: {exc}", "path": str(path)}, is_error=True)
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            findings = [
                Finding(
                    category="mcp_suspicious_launcher",
                    severity=Severity.MEDIUM,
                    summary=f"{path.name} looks like an MCP config but is not valid JSON",
                    detail=str(exc),
                    source=str(path),
                )
            ]
        else:
            findings = scan_mcp_document(data, str(path))

    payload = {
        "path": source,
        "findings": _finding_dicts(findings),
        "finding_count": len(findings),
        "summary": (
            f"{len(findings)} MCP finding(s) in {path.name}"
            if findings
            else f"No MCP findings in {path.name}"
        ),
    }
    return _tool_result(payload)


def _check_policy(arguments: dict) -> dict:
    raw_path = arguments.get("path") or "."
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("path must be a non-empty string")
    path = Path(raw_path).expanduser()
    if not path.exists():
        return _tool_result({"error": f"path not found: {path}", "path": str(path)}, is_error=True)
    target_root = path if path.is_dir() else path.parent
    in_target: list[Path] = []
    try:
        config_path = discover_config_path(
            explicit=None,
            no_config=False,
            remote=False,
            target_root=target_root,
            cwd=Path.cwd(),
            ignored=in_target,
        )
    except PolicyError as exc:
        return _tool_result({"error": str(exc), "path": str(path)}, is_error=True)

    if config_path is None and in_target:
        config_path = in_target[0]
    if config_path is None:
        payload = {
            "path": str(target_root),
            "config_path": None,
            "fail_on": None,
            "threshold": None,
            "allowed_domains": [],
            "ignore_paths": [],
            "allow_lists": {"allowed_domains": []},
            "deny_lists": {"ignore_paths": []},
            "suppressions": {"active": [], "expired": []},
            "summary": f"No .skilltrace.yml found for {target_root}",
        }
        return _tool_result(payload)

    try:
        policy = load_config(config_path, strict=True)
    except PolicyError as exc:
        return _tool_result({"error": str(exc), "config_path": str(config_path)}, is_error=True)

    today = utc_today()
    active = []
    expired = []
    for suppression in policy.suppressions:
        item = suppression.to_dict()
        if suppression.expires is not None and suppression.expires < today:
            expired.append(item)
        else:
            active.append(item)

    fail_on = policy.fail_on.value if policy.fail_on is not None else None
    payload = {
        "path": str(target_root),
        "config_path": str(config_path),
        # scan_skill never loads a config from inside its target
        "applied_to_scan_skill": not config_path.resolve().is_relative_to(target_root.resolve()),
        "fail_on": fail_on,
        "threshold": fail_on,
        "allowed_domains": list(policy.allowed_domains),
        "ignore_paths": list(policy.ignore_paths),
        "allow_lists": {
            "allowed_domains": list(policy.domain_patterns()),
        },
        "deny_lists": {
            "ignore_paths": list(policy.ignore_paths),
        },
        "suppressions": {
            "active": active,
            "expired": expired,
        },
        "summary": (
            f"Loaded {config_path.name} for {target_root}"
            + (f" with fail_on={fail_on}" if fail_on else "")
        ),
    }
    return _tool_result(payload)


def _call_tool(name: str, arguments: Any) -> dict:
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ValueError("tool arguments must be an object")
    if name == "scan_skill":
        return _scan_skill(arguments)
    if name == "inspect_mcp_config":
        return _inspect_mcp_config(arguments)
    if name == "check_policy":
        return _check_policy(arguments)
    raise KeyError(name)


class StdioMcpServer:
    def __init__(self) -> None:
        self._initialized = False

    def handle_message(self, message: Any) -> dict | None:
        if isinstance(message, list):
            return _jsonrpc_error(None, INVALID_REQUEST, "batch requests are not supported")
        if not isinstance(message, dict):
            return _jsonrpc_error(None, INVALID_REQUEST, "request must be a JSON object")
        if message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(message.get("id"), INVALID_REQUEST, "jsonrpc must be \"2.0\"")

        method = message.get("method")
        req_id = message.get("id", None)
        is_notification = "id" not in message

        if not isinstance(method, str) or not method:
            if is_notification:
                return None
            return _jsonrpc_error(req_id, INVALID_REQUEST, "method is required")

        try:
            params = _require_object(message.get("params"))
        except ValueError as exc:
            if is_notification:
                return None
            return _jsonrpc_error(req_id, INVALID_PARAMS, str(exc))

        if method == "notifications/initialized":
            self._initialized = True
            return None
        if method == "notifications/cancelled":
            return None
        if is_notification:
            return None

        if method == "initialize":
            return self._initialize(req_id, params)
        if method == "ping":
            return _jsonrpc_result(req_id, {})
        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": _tool_definitions()})
        if method == "tools/call":
            return self._tools_call(req_id, params)
        return _jsonrpc_error(req_id, METHOD_NOT_FOUND, f"method not found: {method}")

    def _initialize(self, req_id: Any, params: dict) -> dict:
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
        self._initialized = True
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": (
                    "SkillTrace scans agent skills. Use scan_skill before installing or running a skill, "
                    "inspect_mcp_config for MCP JSON, and check_policy for the local .skilltrace.yml."
                ),
            },
        )

    def _tools_call(self, req_id: Any, params: dict) -> dict:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return _jsonrpc_error(req_id, INVALID_PARAMS, "tools/call requires a tool name")
        arguments = params.get("arguments", {})
        try:
            result = _call_tool(name, arguments)
        except KeyError:
            return _jsonrpc_error(req_id, INVALID_PARAMS, f"unknown tool: {name}")
        except ValueError as exc:
            return _tool_error_result(req_id, str(exc))
        except Exception as exc:  # pragma: no cover - defensive; keep the loop alive
            _log(f"tool {name} failed: {exc}")
            return _tool_error_result(req_id, f"tool {name} failed: {exc}")
        return _jsonrpc_result(req_id, result)


def _tool_error_result(req_id: Any, message: str) -> dict:
    return _jsonrpc_result(req_id, _tool_result({"error": message}, is_error=True))


def _read_message(stdin) -> tuple[str | None, Any]:
    """Read one JSON-RPC message. Supports NDJSON and Content-Length framing.

    Returns (status, payload) where status is 'ok', 'eof', or 'parse_error'.
    """
    header_line = stdin.readline()
    if header_line == "":
        return "eof", None
    if isinstance(header_line, bytes):
        header_text = header_line.decode("utf-8", errors="replace")
    else:
        header_text = header_line

    stripped = header_text.strip()
    if not stripped:
        return _read_message(stdin)

    if stripped.lower().startswith("content-length:"):
        try:
            length = int(stripped.split(":", 1)[1].strip())
        except ValueError:
            return "parse_error", "invalid Content-Length"
        while True:
            line = stdin.readline()
            if line == "":
                return "eof", None
            text = line.decode("utf-8", errors="replace") if isinstance(line, bytes) else line
            if text.strip() == "":
                break
        body = stdin.read(length)
        if isinstance(body, bytes):
            body_text = body.decode("utf-8", errors="replace")
        else:
            body_text = body
        try:
            return "ok", json.loads(body_text)
        except json.JSONDecodeError as exc:
            return "parse_error", str(exc)

    try:
        return "ok", json.loads(stripped)
    except json.JSONDecodeError as exc:
        return "parse_error", str(exc)


def _write_message(stdout, message: dict) -> None:
    payload = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
    stdout.write(payload + "\n")
    stdout.flush()


def run_stdio_server(stdin=None, stdout=None) -> int:
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    server = StdioMcpServer()
    _log("skilltrace mcp: listening on stdio")
    while True:
        try:
            status, payload = _read_message(stdin)
        except Exception as exc:  # pragma: no cover
            _log(f"failed to read MCP message: {exc}")
            continue
        if status == "eof":
            return 0
        if status == "parse_error":
            _write_message(stdout, _jsonrpc_error(None, PARSE_ERROR, f"parse error: {payload}"))
            continue
        try:
            response = server.handle_message(payload)
        except Exception as exc:  # pragma: no cover
            _log(f"MCP handler crashed: {exc}")
            req_id = payload.get("id") if isinstance(payload, dict) else None
            response = _jsonrpc_error(req_id, INTERNAL_ERROR, "internal error")
        if response is not None:
            _write_message(stdout, response)
