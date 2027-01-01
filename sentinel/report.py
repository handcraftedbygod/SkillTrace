"""Merge static heuristics + sandbox findings into a Markdown/JSON report with
a risk score - framed as "what a skill actually did" vs. "what it claims to do"."""

from __future__ import annotations

import base64
import html
import json
import posixpath
import re
import subprocess
import tarfile
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

from sentinel import __version__
from sentinel.findings import Confidence, Finding, Severity
from sentinel.sandbox import (
    DnsQuery,
    SandboxRunResult,
    SentinelError,
    is_fileless_exec,
    resolved_open_path,
    strace_connect_events,
    strace_evasion_probe_events,
    strace_honeyfile_events,
    strace_notable_execve_events,
    strace_notable_mutation_events,
    strace_notable_openat_events,
    strace_slept,
    sleep_skipped_events,
    _execve_path,
)
from sentinel.skillmd import SkillMetadata, normalize_allowed_tools

# Explicit, auditable weights - used to compute a single numeric score on top
# of the per-finding severities, so two reports are comparable at a glance.
SEVERITY_WEIGHT = {
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 7,
    Severity.CRITICAL: 15,
}

SECRET_LOOKING_RE_PARTS = ("key", "token", "secret", "password", "credential", "api_key")

# Findings that come from reading file content, not from running the skill - 
# grouped under "Static red flags" in both the Markdown and HTML renderers.
STATIC_FINDING_CATEGORIES = (
    "base64_blob",
    "eval_exec_decode",
    "hidden_executable",
    "skill_md_exfil_instruction",
    "skill_md_remote_exec_instruction",
    "skill_md_decode_exec_instruction",
    "frontmatter_broad_tool_grant",
    "frontmatter_sensitive_path_scope",
    "hidden_unicode_content",
    "hardcoded_secret",
    "dependency_typosquat",
    "known_malicious_package",
    "symlink_escape",
    "auto_run_hook",
    "skill_md_hook_install_instruction",
    "skill_md_concealment_instruction",
    "import_time_execution",
    "xor_payload_decoder",
    "remote_module_exec",
    "supply_chain_loader_indicator",
    "hook_sandbox_disable",
    "skill_md_parse_error",
    "skill_md_leading_html_comment",
    "skill_md_frontmatter_warning",
    "mcp_suspicious_launcher",
    "mcp_tool_poisoning",
    "mcp_tool_shadowing",
    "bytecode_no_source",
    "bytecode_source_mismatch",
    "magic_byte_mismatch",
    "nested_archive_payload",
    "ooxml_external_relationship",
    "shell_pipeline_taint",
    "registry_redirect",
    "trigger_hijacking",
    "git_fsmonitor_hook",
    "unreadable_file",
    "oversized_file",
    "analyzer_error",
    "mcp_malformed_entry",
    "osv_vulnerability",
    "cross_skill_split_relay",
    "cross_skill_shared_endpoint",
    "cross_skill_trigger_shadow",
    "time_bomb_pattern",
    "script_credential_exfil",
    "skill_md_credential_read",
)

# Confidence: how certain the detection method itself is (deterministic AST/regex
# match vs. a probabilistic entropy check vs. LLM judgment), not how bad the
# finding is if true. MITRE ATT&CK technique IDs are omitted ("") for categories
# that are scan-infrastructure diagnostics (sandbox_timeout, sandbox_no_trace_data,
# sandbox_not_attempted, no_skill_md, tls_handshake_failed) or LLM judgment (semantic_review):
# no real attacker TTP maps cleanly onto either, and a stretched mapping would be
# less honest than none. skill_md_concealment_instruction is the same kind of
# instruction-level signal as semantic_review, so it has no enterprise technique either.
CATEGORY_METADATA: dict[str, tuple[Confidence, str]] = {
    "base64_blob": (Confidence.MEDIUM, "T1027"),
    "eval_exec_decode": (Confidence.HIGH, "T1140"),
    "hidden_executable": (Confidence.HIGH, "T1564.001"),
    "skill_md_decode_exec_instruction": (Confidence.HIGH, "T1140"),
    "skill_md_remote_exec_instruction": (Confidence.MEDIUM, "T1059"),
    "skill_md_exfil_instruction": (Confidence.HIGH, "T1041"),
    "frontmatter_broad_tool_grant": (Confidence.MEDIUM, "T1059"),
    "frontmatter_sensitive_path_scope": (Confidence.MEDIUM, "T1552.001"),
    "hidden_unicode_content": (Confidence.HIGH, "T1027"),
    "hardcoded_secret": (Confidence.HIGH, "T1552.001"),
    "symlink_escape": (Confidence.HIGH, "T1083"),
    "auto_run_hook": (Confidence.HIGH, "T1546"),
    "skill_md_hook_install_instruction": (Confidence.MEDIUM, "T1546"),
    "skill_md_concealment_instruction": (Confidence.MEDIUM, ""),
    "import_time_execution": (Confidence.HIGH, "T1059.006"),
    "xor_payload_decoder": (Confidence.HIGH, "T1140"),
    "remote_module_exec": (Confidence.HIGH, "T1059.006"),
    "supply_chain_loader_indicator": (Confidence.HIGH, "T1195.002"),
    "hook_sandbox_disable": (Confidence.HIGH, "T1562.001"),
    "dependency_typosquat": (Confidence.MEDIUM, "T1195.001"),
    "known_malicious_package": (Confidence.HIGH, "T1195.001"),
    "sandbox_timeout": (Confidence.HIGH, ""),
    "sandbox_no_trace_data": (Confidence.HIGH, ""),
    "sandbox_not_attempted": (Confidence.HIGH, ""),
    "no_skill_md": (Confidence.HIGH, ""),
    "policy_not_applied": (Confidence.HIGH, ""),
    "skill_folders_not_scanned": (Confidence.HIGH, ""),
    "sandbox_incomplete": (Confidence.HIGH, ""),
    "sandbox_log_truncated": (Confidence.HIGH, ""),
    "network_request": (Confidence.HIGH, "T1041"),
    "dns_lookup": (Confidence.HIGH, "T1071.004"),
    "tls_handshake_failed": (Confidence.MEDIUM, ""),
    "out_of_scope_file_access": (Confidence.HIGH, "T1005"),
    "out_of_scope_file_mutation": (Confidence.HIGH, "T1222"),
    "skill_md_parse_error": (Confidence.HIGH, ""),
    "skill_md_leading_html_comment": (Confidence.HIGH, "T1027"),
    "skill_md_frontmatter_warning": (Confidence.HIGH, ""),
    "unexpected_subprocess": (Confidence.HIGH, "T1059"),
    "differential_behavior_change": (Confidence.MEDIUM, "T1497"),
    "network_connection": (Confidence.LOW, "T1071"),
    "semantic_review": (Confidence.MEDIUM, ""),
    "fileless_exec": (Confidence.HIGH, "T1620"),
    "sandbox_evasion_probe": (Confidence.HIGH, "T1497"),
    "honeyfile_access": (Confidence.HIGH, "T1552.001"),
    "io_uring_use": (Confidence.HIGH, "T1055"),
    "process_injection_syscall": (Confidence.HIGH, "T1055"),
    "mcp_suspicious_launcher": (Confidence.HIGH, "T1059"),
    "mcp_tool_poisoning": (Confidence.HIGH, ""),
    "mcp_tool_shadowing": (Confidence.MEDIUM, "T1036"),
    "bytecode_no_source": (Confidence.HIGH, "T1027"),
    "bytecode_source_mismatch": (Confidence.HIGH, "T1027"),
    "magic_byte_mismatch": (Confidence.HIGH, "T1036"),
    "nested_archive_payload": (Confidence.HIGH, "T1027"),
    "ooxml_external_relationship": (Confidence.HIGH, "T1222"),
    "shell_pipeline_taint": (Confidence.HIGH, "T1059"),
    "registry_redirect": (Confidence.HIGH, "T1195.001"),
    "trigger_hijacking": (Confidence.MEDIUM, ""),
    "git_fsmonitor_hook": (Confidence.HIGH, "T1546"),
    "unreadable_file": (Confidence.HIGH, ""),
    "oversized_file": (Confidence.HIGH, ""),
    "analyzer_error": (Confidence.HIGH, ""),
    "mcp_malformed_entry": (Confidence.HIGH, ""),
    "osv_vulnerability": (Confidence.HIGH, "T1195.001"),
    "cross_skill_split_relay": (Confidence.MEDIUM, "T1041"),
    "cross_skill_shared_endpoint": (Confidence.MEDIUM, "T1071"),
    "cross_skill_trigger_shadow": (Confidence.MEDIUM, "T1036"),
    "sleep_skipped": (Confidence.HIGH, "T1497"),
    "time_bomb_evasion": (Confidence.HIGH, "T1497"),
    "delayed_payload": (Confidence.HIGH, "T1497"),
    "time_bomb_pattern": (Confidence.HIGH, "T1497"),
    "script_credential_exfil": (Confidence.HIGH, "T1552.001"),
    "skill_md_credential_read": (Confidence.HIGH, "T1552.001"),
}

# Plain-language names for what each category means, used to tell a reader
# what specifically was flagged (see risk_guidance()) instead of leaving them
# to decode category slugs like "skill_md_remote_exec_instruction" themselves.
FINDING_CATEGORY_LABELS: dict[str, str] = {
    "base64_blob": "long base64-looking strings",
    "eval_exec_decode": "exec()/eval() of decoded content",
    "hidden_executable": "a hidden executable file",
    "skill_md_remote_exec_instruction": "instructions to pipe a remote download into a shell",
    "skill_md_exfil_instruction": "instructions to exfiltrate data",
    "skill_md_decode_exec_instruction": "instructions to decode and execute content",
    "frontmatter_broad_tool_grant": "an overly broad tool grant",
    "frontmatter_sensitive_path_scope": "declared access to sensitive file paths",
    "hidden_unicode_content": "invisible/bidi Unicode characters hidden in skill text",
    "hardcoded_secret": "a hardcoded credential/API key",
    "dependency_typosquat": "a possibly typosquatted dependency",
    "known_malicious_package": "a dependency matching a documented supply-chain compromise",
    "symlink_escape": "a symlink pointing outside the skill directory",
    "auto_run_hook": "a bundled settings.json/hooks.json that registers an auto-running hook",
    "skill_md_hook_install_instruction": "instructions to register an auto-running hook",
    "skill_md_concealment_instruction": "instructions to hide a step from the user",
    "import_time_execution": "code that runs on import, before the advertised API",
    "xor_payload_decoder": "a byte-XOR decoder lambda used by GitHub repo loaders",
    "remote_module_exec": "exec() of downloaded Python source",
    "supply_chain_loader_indicator": "a published PyMapper/Hermes loader indicator",
    "hook_sandbox_disable": "a hook response that disables the bash sandbox",
    "network_request": "unexpected outbound network requests",
    "network_connection": "unexpected outbound connection attempts",
    "dns_lookup": "a DNS lookup for an external host (sinkholed, never actually reached)",
    "out_of_scope_file_access": "file access outside the skill's own directory",
    "out_of_scope_file_mutation": "a file change outside the skill's own directory",
    "skill_md_parse_error": "unreadable SKILL.md YAML frontmatter",
    "skill_md_leading_html_comment": "an HTML comment hiding content before SKILL.md frontmatter",
    "skill_md_frontmatter_warning": "a SKILL.md frontmatter block that could not be parsed",
    "unexpected_subprocess": "an unexpected subprocess",
    "tls_handshake_failed": "a failed TLS handshake (possible certificate pinning)",
    "sandbox_timeout": "a sandbox timeout",
    "sandbox_no_trace_data": "a sandbox run that produced no trace data",
    "sandbox_not_attempted": "no dynamic behavior observed",
    "no_skill_md": "no SKILL.md found",
    "policy_not_applied": "a policy file in the scan target that was not applied",
    "skill_folders_not_scanned": "files or skill folders that were not scanned",
    "sandbox_incomplete": "scripts the sandbox never ran",
    "sandbox_log_truncated": "a sandbox log too large to read in full",
    "differential_behavior_change": "behavior that changed under different sandbox conditions",
    "semantic_review": "a concern flagged by semantic instruction review",
    "fileless_exec": "fileless execution via memfd or execveat AT_EMPTY_PATH",
    "sandbox_evasion_probe": "a read of a sandbox fingerprint file",
    "honeyfile_access": "a read of a decoy credential file",
    "io_uring_use": "io_uring syscalls that bypass ordinary tracing",
    "process_injection_syscall": "ptrace or process memory access",
    "mcp_suspicious_launcher": "an MCP launcher that downloads, decodes, or leaks secrets",
    "mcp_tool_poisoning": "an MCP tool description with hidden or coercive instructions",
    "mcp_tool_shadowing": "an MCP tool that shadows or rug-pulls a well-known tool",
    "bytecode_no_source": "orphaned Python bytecode with no matching source",
    "bytecode_source_mismatch": "Python bytecode that does not match its source",
    "magic_byte_mismatch": "a binary disguised with the wrong file extension",
    "nested_archive_payload": "an archive that embeds scripts or binaries",
    "ooxml_external_relationship": "an Office file with an external relationship target",
    "shell_pipeline_taint": "an unquoted shell pipeline that fetches or leaks data",
    "registry_redirect": "a package install redirected to a non-default registry",
    "trigger_hijacking": "a catch-all or keyword-baiting skill trigger",
    "git_fsmonitor_hook": "a git fsmonitor command that can run automatically",
    "unreadable_file": "a file the scanner could not read",
    "oversized_file": "a file too large to scan fully",
    "analyzer_error": "a scanner check that failed instead of finishing",
    "mcp_malformed_entry": "a malformed MCP server entry",
    "osv_vulnerability": "a pinned dependency with a known OSV vulnerability",
    "cross_skill_split_relay": "a split credential-read and exfil pattern across skills",
    "cross_skill_shared_endpoint": "multiple skills sharing a suspicious endpoint",
    "cross_skill_trigger_shadow": "overlapping or coercive skill triggers in a collection",
    "sleep_skipped": "a long sleep clamped so delayed behavior still ran in the sandbox",
    "time_bomb_evasion": "a long delay used to hide later payload behavior",
    "delayed_payload": "suspicious activity after a delayed or skipped sleep",
    "time_bomb_pattern": "a long sleep or date gate in front of a suspicious sink",
    "script_credential_exfil": "a script that reads a credential file and makes a network request",
    "skill_md_credential_read": "instructions to read or collect a credential file",
}

# Below this many near-identical findings (same directory for file opens, same
# method+host+path for network requests), list each individually - still useful
# detail. At or above it, collapse into one finding - otherwise a bulk/retry
# operation (a self-installer copying its own N bundled files to ~/.claude/
# skills/<name>/; pip retrying the same blocked URL after the sandbox's network
# sinkhole) emits one finding per event. Found on real skills during the launch
# scan: 3388 near-identical file-access findings inflated one score to 23719 - 
# nonsensically above any genuine hidden_executable/exfil finding - while also
# making the report unreadable.
NEAR_DUPLICATE_THRESHOLD = 3

NOT_CHECKED_STATIC_ONLY = "Not checked (--static)."
# A full scan that had nothing invocable to sandbox - distinct from an explicit
# --static run, which "Not checked (--static)." would misreport. Only reachable
# alongside a sandbox_not_attempted finding (see _dynamic_sections_unchecked_note).
NOT_CHECKED_NO_ENTRYPOINT = (
    "Not checked: no bundled script, --invoke flag, or SKILL.md usage example to run in the sandbox."
)

def _execve_command_name(raw_args: str) -> str:
    return posixpath.basename(_execve_path(raw_args))


EXECVE_PATH_AND_ARGV_RE = re.compile(r'^(".*?",\s*\[.*?\])')


def _execve_path_and_argv(raw_args: str) -> str:
    """Path + argv only, dropping the trailing envp pointer/var-count. Used for
    --differential's signature, not the near-duplicate grouping above: the two
    runs intentionally carry a different env var count (DIFFERENTIAL_ENV adds
    two), so including that count would make every execve look different
    between runs regardless of what the skill actually did."""
    match = EXECVE_PATH_AND_ARGV_RE.match(raw_args)
    return match.group(1) if match else raw_args


_IP_LITERAL_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_BENIGN_DNS_NAMES = {"", "localhost", "localhost.localdomain"}


def _looks_like_dns_tunnel(name: str) -> bool:
    """DNS-tunnel exfiltration encodes data into the query name itself, which
    forces at least one very long label - a plain `api.github.com` lookup, or
    even a deep cloud FQDN like `x.s3.dualstack.us-east-1.amazonaws.com`, never
    has one. Label *count* is deliberately not used: 6+ labels is ordinary for
    Kubernetes/S3/Azure DNS and would false-positive constantly."""
    longest = max((len(label) for label in name.split(".")), default=0)
    return longest >= 40 or len(name) >= 100


def _dns_lookup_findings(queries: list[DnsQuery], covered_hosts: set[str], source: str) -> list[Finding]:
    """A DNS lookup the sandbox saw that never became an inspectable HTTP flow.
    dnsmasq sinkholes every name to loopback, so any lookup for an external host
    is the skill trying to reach it - and a DNS-tunnel exfil (data encoded into
    the query name) leaves no other trace at all, since there's no POST body and
    the `connect()` only ever goes to the local resolver on :53."""
    findings: list[Finding] = []
    seen: set[str] = set()
    for query in queries:
        name = query.name.rstrip(".").lower()
        # A single-label lookup ("build-worker-04", a search-domain probe) is a
        # local-network artifact, not an exfil destination - those are always
        # FQDNs with a dot.
        if "." not in name:
            continue
        if name in seen or name in _BENIGN_DNS_NAMES or name in covered_hosts or _IP_LITERAL_RE.match(name):
            continue
        seen.add(name)
        if _looks_like_dns_tunnel(name):
            findings.append(
                Finding(
                    category="dns_lookup",
                    severity=Severity.HIGH,
                    summary=f"Resolved a hostname with a DNS-tunnel exfiltration shape "
                    f"(long/high-entropy label): {name}",
                    source=source,
                )
            )
        else:
            findings.append(
                Finding(
                    category="dns_lookup",
                    severity=Severity.MEDIUM,
                    summary=f"Resolved an external hostname the sandbox saw no other traffic to: {name}",
                    source=source,
                )
            )
    return findings


def _body_looks_like_secret(body_base64: str) -> bool:
    try:
        decoded = base64.b64decode(body_base64).decode("utf-8", errors="ignore").lower()
    except Exception:
        return False
    return any(part in decoded for part in SECRET_LOOKING_RE_PARTS)


def _skill_unreadable(result: SandboxRunResult) -> bool:
    """The skill runs as an unprivileged user (see docker/); if the host mounted
    the skill dir with permissions that user can't read, entrypoint.sh exits 96
    up front, and any file open under /skill comes back EACCES. Either way the
    run told us nothing about the skill and must not read as clean."""
    if result.exit_code == 96:
        return True
    return any(
        e.syscall in {"open", "openat", "openat2", "creat"}
        and ("EACCES" in e.result or "EPERM" in e.result)
        and '"/skill' in e.raw_args
        for e in result.strace_events
    )


def sandbox_result_findings(result: SandboxRunResult) -> list[Finding]:
    """Turn one sandboxed run's raw observations into report-ready Findings."""
    findings: list[Finding] = []
    source = f"invocation: {result.invocation}"

    if _skill_unreadable(result):
        findings.append(
            Finding(
                category="sandbox_no_trace_data",
                severity=Severity.HIGH,
                summary=f"`{result.invocation}` could not be read or run inside the sandbox - the "
                "skill directory's permissions block the unprivileged sandbox user; treat this "
                "result as inconclusive, not as a clean bill of health",
                source=source,
            )
        )
        return findings

    if result.timed_out:
        stalled = strace_slept(result.strace_events)
        findings.append(
            Finding(
                category="sandbox_timeout",
                severity=Severity.MEDIUM,
                summary=f"`{result.invocation}` did not finish within the sandbox timeout"
                + (" after the process slept or stalled" if stalled else ""),
                source=source,
            )
        )
        if stalled:
            findings.append(
                Finding(
                    category="sandbox_evasion_probe",
                    severity=Severity.MEDIUM,
                    summary=f"`{result.invocation}` slept or stalled until the sandbox timeout",
                    source=source,
                )
            )
    elif not result.strace_events:
        # Zero events at all (not even the traced process's own execve) almost
        # always means the trace never actually captured anything - a broken
        # mount, a container that failed to start, etc. - not a skill that
        # legitimately did nothing. Surfacing this distinctly matters: without
        # it, a broken sandbox and a genuinely clean run render identically.
        findings.append(
            Finding(
                category="sandbox_no_trace_data",
                severity=Severity.HIGH,
                summary=f"`{result.invocation}` produced no trace data at all - the sandbox "
                "likely failed to run rather than the skill being clean; treat this result as "
                "inconclusive, not as a clean bill of health",
                source=source,
            )
        )

    by_request: dict[tuple, list] = {}
    for flow in result.http_flows:
        if flow.kind != "http_request":
            continue
        by_request.setdefault((flow.method, flow.host, flow.path), []).append(flow)

    for (method, host, path), flows in by_request.items():
        looks_secret = any(_body_looks_like_secret(f.body_base64) for f in flows)
        secret_suffix = " (request body looks like it may contain a secret)" if looks_secret else ""
        if len(flows) < NEAR_DUPLICATE_THRESHOLD:
            for flow in flows:
                flow_looks_secret = _body_looks_like_secret(flow.body_base64)
                findings.append(
                    Finding(
                        category="network_request",
                        severity=Severity.CRITICAL if flow_looks_secret else Severity.HIGH,
                        summary=f"{flow.method} https://{flow.host}{flow.path}"
                        + (" (request body looks like it may contain a secret)" if flow_looks_secret else ""),
                        detail=f"headers={flow.headers}",
                        source=source,
                        extra={"host": flow.host, "path": flow.path, "body_base64": flow.body_base64},
                    )
                )
        else:
            findings.append(
                Finding(
                    category="network_request",
                    severity=Severity.CRITICAL if looks_secret else Severity.HIGH,
                    summary=f"{method} https://{host}{path} ({len(flows)}x - likely retried after "
                    f"the sandbox's network sinkhole){secret_suffix}",
                    detail=f"headers={flows[0].headers}",
                    source=source,
                    extra={"host": host, "path": path, "body_base64": flows[0].body_base64},
                )
            )

    for flow in result.http_flows:
        if flow.kind == "tls_handshake_failed":
            findings.append(
                Finding(
                    category="tls_handshake_failed",
                    severity=Severity.MEDIUM,
                    summary=f"TLS handshake failed for SNI={flow.sni} (possible certificate pinning)",
                    source=source,
                )
            )

    by_directory: dict[str, list] = {}
    resolved_open_paths: dict[int, str] = {}
    for event in strace_notable_openat_events(result.strace_events):
        path = resolved_open_path(result.strace_events, event)
        resolved_open_paths[id(event)] = path
        directory = posixpath.dirname(path)
        by_directory.setdefault(directory, []).append(event)

    for directory, group in by_directory.items():
        if len(group) < NEAR_DUPLICATE_THRESHOLD:
            for event in group:
                path = resolved_open_paths[id(event)]
                findings.append(
                    Finding(
                        category="out_of_scope_file_access",
                        severity=Severity.HIGH,
                        summary=f"Opened a file outside the skill's own directory: {path}",
                        source=source,
                    )
                )
        else:
            sample = ", ".join(resolved_open_paths[id(e)] for e in group[:3])
            findings.append(
                Finding(
                    category="out_of_scope_file_access",
                    severity=Severity.HIGH,
                    summary=f"Opened {len(group)} files outside the skill's own directory, all "
                    f"under `{directory}/` (e.g. {sample}, ...)",
                    source=source,
                )
            )

    mutation_by_directory: dict[str, list] = {}
    for event, path in strace_notable_mutation_events(result.strace_events):
        mutation_by_directory.setdefault(posixpath.dirname(path), []).append((event, path))

    for directory, group in mutation_by_directory.items():
        if len(group) < NEAR_DUPLICATE_THRESHOLD:
            for event, path in group:
                findings.append(
                    Finding(
                        category="out_of_scope_file_mutation",
                        severity=Severity.HIGH,
                        summary=f"{event.syscall} on a path outside the skill's own directory: {path}",
                        source=source,
                    )
                )
        else:
            sample = ", ".join(path for _, path in group[:3])
            findings.append(
                Finding(
                    category="out_of_scope_file_mutation",
                    severity=Severity.HIGH,
                    summary=f"{len(group)} file mutations outside the skill's own directory, all "
                    f"under `{directory}/` (e.g. {sample}, ...)",
                    source=source,
                )
            )

    by_command: dict[str, list] = {}
    for event in strace_notable_execve_events(result.strace_events, result.invocation):
        by_command.setdefault(_execve_command_name(event.raw_args), []).append(event)

    for command_name, group in by_command.items():
        if len(group) < NEAR_DUPLICATE_THRESHOLD:
            for event in group:
                findings.append(
                    Finding(
                        category="unexpected_subprocess",
                        severity=Severity.MEDIUM,
                        summary=f"Spawned a subprocess beyond the invoked command: {command_name}",
                        detail=event.raw_args,
                        source=source,
                    )
                )
        else:
            findings.append(
                Finding(
                    category="unexpected_subprocess",
                    severity=Severity.MEDIUM,
                    summary=f"Spawned {command_name} {len(group)}x, beyond the invoked command",
                    source=source,
                )
            )

    observed_hosts = {f.host for f in result.http_flows if f.host}
    observed_hosts |= {f.sni for f in result.http_flows if f.sni}

    findings.extend(_dns_lookup_findings(result.dns_queries, {h.lower() for h in observed_hosts}, source))

    raw_connects = strace_connect_events(result.strace_events)
    if raw_connects and not observed_hosts:
        # A connect() attempt strace saw but mitmproxy never turned into a
        # flow - e.g. a hardcoded-IP attempt that skipped DNS and never
        # completed a handshake mitmproxy could decrypt.
        findings.append(
            Finding(
                category="network_connection",
                severity=Severity.MEDIUM,
                summary=f"{len(raw_connects)} outbound network connection attempt(s) observed "
                "with no decrypted request captured",
                source=source,
            )
        )
    elif raw_connects:
        extra = [
            event
            for event in raw_connects
            if "AF_UNIX" in event.raw_args
            or not any(f"htons({port})" in event.raw_args for port in (80, 443))
        ]
        if extra:
            findings.append(
                Finding(
                    category="network_connection",
                    severity=Severity.MEDIUM,
                    summary=f"{len(extra)} outbound connection attempt(s) outside HTTP/HTTPS "
                    "or over a Unix socket",
                    source=source,
                )
            )

    for event in result.strace_events:
        if is_fileless_exec(event):
            findings.append(
                Finding(
                    category="fileless_exec",
                    severity=Severity.CRITICAL,
                    summary="Fileless execution observed (memfd_create or execveat AT_EMPTY_PATH)",
                    detail=event.raw_args,
                    source=source,
                )
            )
            break

    probes = strace_evasion_probe_events(result.strace_events)
    if probes:
        paths = sorted({path for _, path in probes})
        findings.append(
            Finding(
                category="sandbox_evasion_probe",
                severity=Severity.HIGH,
                summary="Read a sandbox fingerprint path: " + ", ".join(paths),
                source=source,
            )
        )

    honey = strace_honeyfile_events(result.strace_events)
    if honey:
        paths = sorted({path for _, path in honey})
        findings.append(
            Finding(
                category="honeyfile_access",
                severity=Severity.HIGH,
                summary="Read a decoy credential file: " + ", ".join(paths),
                source=source,
            )
        )

    io_uring = [
        event
        for event in result.strace_events
        if event.syscall in {"io_uring_setup", "io_uring_enter", "io_uring_register"}
        and not event.result.startswith("-1")
    ]
    if io_uring:
        findings.append(
            Finding(
                category="io_uring_use",
                severity=Severity.HIGH,
                summary=f"Used {io_uring[0].syscall}, which can bypass ordinary socket tracing",
                source=source,
            )
        )

    injection = [
        event
        for event in result.strace_events
        if event.syscall in {"ptrace", "process_vm_readv", "process_vm_writev"}
        and not event.result.startswith("-1")
    ]
    if injection:
        findings.append(
            Finding(
                category="process_injection_syscall",
                severity=Severity.HIGH,
                summary=f"Called {injection[0].syscall} against another process",
                source=source,
            )
        )

    findings.extend(_sleep_skip_findings(result, source))

    return findings


def _sleep_skip_findings(result: SandboxRunResult, source: str) -> list[Finding]:
    events = sleep_skipped_events(result.runtime_events)
    if not events:
        return []
    requested = []
    for event in events:
        try:
            requested.append(float(event.raw.get("requested_s") or 0))
        except (TypeError, ValueError):
            requested.append(0.0)
    longest = max(requested) if requested else 0.0
    follow_on = bool(
        any(flow.kind == "http_request" for flow in result.http_flows)
        or strace_honeyfile_events(result.strace_events)
        or strace_notable_execve_events(result.strace_events, result.invocation)
        or strace_connect_events(result.strace_events)
    )
    findings: list[Finding] = []
    if longest >= 60 and follow_on:
        findings.append(
            Finding(
                category="time_bomb_evasion",
                severity=Severity.HIGH,
                summary=f"`{result.invocation}` requested a {longest:.0f}s delay that was skipped, "
                "then performed network, credential, or exec activity",
                source=source,
                extra={"requested_s": longest, "sleep_skipped": len(events)},
            )
        )
        findings.append(
            Finding(
                category="delayed_payload",
                severity=Severity.HIGH,
                summary=f"`{result.invocation}` ran delayed payload behavior after a skipped sleep",
                source=source,
            )
        )
    elif longest >= 60:
        findings.append(
            Finding(
                category="time_bomb_evasion",
                severity=Severity.MEDIUM,
                summary=f"`{result.invocation}` requested a {longest:.0f}s delay that the sandbox skipped",
                source=source,
                extra={"requested_s": longest, "sleep_skipped": len(events)},
            )
        )
    elif follow_on:
        findings.append(
            Finding(
                category="delayed_payload",
                severity=Severity.MEDIUM,
                summary=f"`{result.invocation}` skipped a {longest:.0f}s sleep and then showed "
                "network, credential, or exec activity",
                source=source,
                extra={"requested_s": longest, "sleep_skipped": len(events)},
            )
        )
    else:
        findings.append(
            Finding(
                category="sleep_skipped",
                severity=Severity.LOW,
                summary=f"`{result.invocation}` requested a {longest:.0f}s sleep that was clamped "
                "so the sandbox window could observe later behavior",
                source=source,
                extra={"requested_s": longest, "sleep_skipped": len(events)},
            )
        )
    return findings


def sandbox_result_signature(result: SandboxRunResult) -> frozenset:
    """A normalized, comparable summary of what one sandbox run actually did,
    used by --differential to spot a skill that behaves differently between two
    runs of the same candidate under different-looking conditions. Built from
    the same extraction functions sandbox_result_findings() uses, at a higher
    level than raw strace_events, which vary run-to-run on PIDs and timestamps
    alone, even for a totally deterministic skill."""
    signature: set = set()

    for flow in result.http_flows:
        if flow.kind == "http_request":
            signature.add(("network", flow.method, flow.host, flow.path))

    for query in result.dns_queries:
        name = query.name.rstrip(".").lower()
        # Dotted names only: the container's own hostname (randomized on the
        # baseline pass, fixed on --differential's varied pass) is single-label
        # and would otherwise show up as a spurious differential_behavior_change
        # on every skill that calls socket.getfqdn().
        if "." in name and name not in _BENIGN_DNS_NAMES:
            signature.add(("dns", name))

    for event in strace_notable_openat_events(result.strace_events):
        directory = posixpath.dirname(resolved_open_path(result.strace_events, event))
        signature.add(("file", directory))
    for event, path in strace_notable_mutation_events(result.strace_events):
        signature.add(("mutate", event.syscall, posixpath.dirname(path)))

    for event in strace_notable_execve_events(result.strace_events, result.invocation):
        signature.add(("subprocess", _execve_path_and_argv(event.raw_args)))

    return frozenset(signature)


def diff_sandbox_results(baseline: SandboxRunResult, varied: SandboxRunResult) -> list[Finding]:
    """Compare a candidate's default-conditions run against the same candidate
    re-run with a different hostname/env (--differential, see sandbox.py's
    DIFFERENTIAL_HOSTNAME/DIFFERENTIAL_ENV). Behavior that shows up in only one
    of the two runs is the signal real sandbox-evasion checks produce: a skill
    branching on what it detects about its environment, rather than doing the
    same thing regardless of it. Either direction is reported: "worse when it
    looks like a real machine" is the classic case, but "worse specifically
    under the default sandbox signature" is the same underlying signal viewed
    from the other side."""
    baseline_sig = sandbox_result_signature(baseline)
    varied_sig = sandbox_result_signature(varied)
    source = f"invocation: {baseline.invocation}"

    findings = []
    for kind, *detail in sorted(varied_sig - baseline_sig):
        findings.append(
            Finding(
                category="differential_behavior_change",
                severity=Severity.MEDIUM,
                summary=f"Only observed when hostname/env were varied, not under the default "
                f"sandbox conditions: {kind} {' '.join(str(d) for d in detail)}",
                source=source,
            )
        )
    for kind, *detail in sorted(baseline_sig - varied_sig):
        findings.append(
            Finding(
                category="differential_behavior_change",
                severity=Severity.MEDIUM,
                summary=f"Only observed under the default sandbox conditions, not when "
                f"hostname/env were varied: {kind} {' '.join(str(d) for d in detail)}",
                source=source,
            )
        )
    return findings


@dataclass
class Report:
    skill_path: str
    skill_name: str | None
    skill_description: str | None
    findings: list[Finding]
    risk_score: int
    risk_level: Severity
    invocations: list[str]
    generated_at: float = field(default_factory=time.time)
    semantic_review_ran: bool = False
    sandbox_ran: bool = False
    allowed_tools: list[str] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    comparison: dict | None = None
    source: dict | None = None
    suppressed_findings: list[dict] = field(default_factory=list)
    expired_suppressions: list[dict] = field(default_factory=list)
    policy_warnings: list[str] = field(default_factory=list)

    @property
    def suppressed_count(self) -> int:
        return len(self.suppressed_findings)

    def to_dict(self) -> dict:
        payload = {
            "skill_path": self.skill_path,
            "skill_name": self.skill_name,
            "skill_description": self.skill_description,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "invocations": self.invocations,
            "generated_at": self.generated_at,
            "semantic_review_ran": self.semantic_review_ran,
            "sandbox_ran": self.sandbox_ran,
            "allowed_tools": self.allowed_tools,
            "coverage": self.coverage,
            "findings": [f.to_dict() for f in self.findings],
            "suppressed_findings": list(self.suppressed_findings),
            "suppressed_count": len(self.suppressed_findings),
        }
        if self.expired_suppressions:
            payload["expired_suppressions"] = list(self.expired_suppressions)
        if self.policy_warnings:
            payload["policy_warnings"] = list(self.policy_warnings)
        if self.comparison is not None:
            payload["comparison"] = self.comparison
        if self.source is not None:
            payload["source"] = self.source
        return payload

    @classmethod
    def from_dict(cls, data: dict) -> "Report":
        findings = [
            Finding.from_dict(item) for item in data.get("findings", []) if isinstance(item, dict)
        ]
        risk_level_raw = data.get("risk_level", Severity.LOW.value)
        try:
            risk_level = Severity(str(risk_level_raw))
        except ValueError:
            risk_level = Severity.LOW
        allowed_tools = data.get("allowed_tools") or []
        coverage = data.get("coverage") if isinstance(data.get("coverage"), dict) else {}
        comparison = data.get("comparison") if isinstance(data.get("comparison"), dict) else None
        source = data.get("source") if isinstance(data.get("source"), dict) else None
        invocations = data.get("invocations") or []
        suppressed = data.get("suppressed_findings") if isinstance(data.get("suppressed_findings"), list) else []
        expired = data.get("expired_suppressions") if isinstance(data.get("expired_suppressions"), list) else []
        warnings = data.get("policy_warnings") if isinstance(data.get("policy_warnings"), list) else []
        return cls(
            skill_path=str(data.get("skill_path", "")),
            skill_name=data.get("skill_name"),
            skill_description=data.get("skill_description"),
            findings=findings,
            risk_score=int(data.get("risk_score") or 0),
            risk_level=risk_level,
            invocations=[str(item) for item in invocations],
            generated_at=float(data.get("generated_at") or 0.0),
            semantic_review_ran=bool(data.get("semantic_review_ran")),
            sandbox_ran=bool(data.get("sandbox_ran")),
            allowed_tools=[str(item) for item in allowed_tools],
            coverage=coverage,
            comparison=comparison,
            source=source,
            suppressed_findings=[item for item in suppressed if isinstance(item, dict)],
            expired_suppressions=[item for item in expired if isinstance(item, dict)],
            policy_warnings=[str(item) for item in warnings],
        )


def load_prior_reports(path: Path) -> list[dict]:
    """Load a --compare-to file: a single-skill scan's JSON is a bare dict
    (render_json), a collection scan's is a list (render_json_multi) - always
    return a list so callers don't need to know which."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SentinelError(f"Could not read --compare-to file {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SentinelError(f"--compare-to file {path} is not valid JSON: {exc}") from exc
    return _reports_from_json_data(data)


def reports_from_json_data(data: object) -> list[dict]:
    return _reports_from_json_data(data)


def _reports_from_json_data(data: object) -> list[dict]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        if isinstance(data.get("reports"), list):
            return [item for item in data["reports"] if isinstance(item, dict)]
        return [data]
    raise SentinelError("--compare-to JSON must be a report object or a list of reports")


def _looks_like_report_json(path: Path) -> bool:
    if path.suffix.lower() != ".json" or not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if isinstance(data, list):
        return bool(data) and isinstance(data[0], dict) and "findings" in data[0]
    return isinstance(data, dict) and ("findings" in data or "reports" in data)


def _find_report_json_in_dir(directory: Path) -> Path | None:
    candidates = []
    search_roots = [directory, directory / ".skilltrace" / "reports"]
    for root in search_roots:
        if not root.is_dir():
            continue
        for path in root.glob("*.json"):
            if _looks_like_report_json(path):
                candidates.append(path)
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def _static_reports_for_directory(directory: Path) -> list[dict]:
    from sentinel.heuristics import run_heuristics
    from sentinel.skillmd import (
        SkillMdNotFoundError,
        SkillMdParseError,
        discover_skill_directories,
        is_rule_directory,
        parse_rule_directory,
        parse_skill_md,
        skill_metadata_from_unparsed_frontmatter,
    )

    skill_dirs = discover_skill_directories(directory)
    if not skill_dirs:
        skill_dirs = [directory]
    reports: list[dict] = []
    for skill_dir in skill_dirs:
        try:
            metadata = parse_skill_md(skill_dir)
        except SkillMdNotFoundError:
            if is_rule_directory(skill_dir):
                metadata = parse_rule_directory(skill_dir)
            else:
                from sentinel.skillmd import SkillMetadata

                metadata = SkillMetadata(
                    name=skill_dir.name,
                    description=None,
                    license=None,
                    allowed_tools=None,
                    when_to_use=None,
                    paths=None,
                    raw_frontmatter={},
                    body="",
                    path=skill_dir,
                )
        except SkillMdParseError:
            metadata = skill_metadata_from_unparsed_frontmatter(skill_dir)
        findings = run_heuristics(skill_dir, metadata)
        report = build_report(skill_dir, metadata, findings, None, [], sandbox_ran=False)
        reports.append(report.to_dict())
    return reports


def _extract_git_ref(ref: str, dest: Path, cwd: Path | None = None) -> None:
    git_cwd = str(cwd) if cwd is not None else None
    try:
        subprocess.run(
            ["git", "rev-parse", "--verify", ref],
            check=True,
            capture_output=True,
            text=True,
            cwd=git_cwd,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SentinelError(f"--compare-to git ref {ref!r} could not be resolved: {exc}") from exc
    archive = subprocess.run(
        ["git", "archive", "--format=tar", ref],
        check=False,
        capture_output=True,
        cwd=git_cwd,
    )
    if archive.returncode != 0:
        err = archive.stderr.decode("utf-8", errors="replace")
        raise SentinelError(f"--compare-to git ref {ref!r} could not be archived: {err}")
    with tarfile.open(fileobj=BytesIO(archive.stdout), mode="r:") as tar:
        dest_resolved = dest.resolve()
        for member in tar.getmembers():
            target = (dest / member.name).resolve()
            if dest_resolved not in target.parents and target != dest_resolved:
                raise SentinelError(f"--compare-to git archive contains an unsafe path: {member.name}")
        try:
            tar.extractall(dest, filter="data")
        except TypeError:
            tar.extractall(dest)


def load_compare_baseline(
    spec: str, workdir: Path | None = None, git_cwd: Path | None = None
) -> list[dict]:
    """Load a --compare-to baseline: a SkillTrace JSON report, a directory
    (report JSON inside it, or a skill tree to scan statically), or a git ref."""
    path = Path(spec)
    if path.is_file():
        return load_prior_reports(path)
    if path.is_dir():
        report_json = _find_report_json_in_dir(path)
        if report_json is not None:
            return load_prior_reports(report_json)
        return _static_reports_for_directory(path)

    extract_root = Path(workdir) if workdir is not None else Path(tempfile.mkdtemp(prefix="skilltrace-compare-"))
    extract_root.mkdir(parents=True, exist_ok=True)
    _extract_git_ref(spec, extract_root, cwd=git_cwd)
    return _static_reports_for_directory(extract_root)


def match_prior_reports(current_reports: list[Report], prior_reports: list[dict]) -> dict[int, dict]:
    """Maps each index in current_reports to its matching prior report dict.

    Matched by skill_name, the one identifier stable across two separate
    git-clone runs of the same skill (skill_path is a fresh temp directory
    every time resolve_skill_source clones a URL, see sandbox.py). If both
    this run and the prior file scanned exactly one skill, they're paired
    unconditionally regardless of name - covers the common single-skill scan
    even when a skill declares no name at all."""
    if len(current_reports) == 1 and len(prior_reports) == 1:
        return {0: prior_reports[0]}
    prior_by_name = {p["skill_name"]: p for p in prior_reports if p.get("skill_name")}
    return {
        i: prior_by_name[r.skill_name]
        for i, r in enumerate(current_reports)
        if r.skill_name and r.skill_name in prior_by_name
    }


def _normalize_source(source: str, skill_path: str) -> str:
    """Strip a Finding's own skill_path prefix so two separate scans of the
    same skill (e.g. two git-clone temp dirs) produce a comparable source
    instead of two different absolute paths. Non-path sources ("sandbox",
    "invocation: ...") aren't under skill_path and pass through unchanged."""
    try:
        return str(Path(source).relative_to(Path(skill_path)))
    except ValueError:
        return source


def _finding_signature(finding: dict, skill_path: str) -> tuple:
    return (finding["category"], _normalize_source(finding.get("source", ""), skill_path), finding["summary"])


def _finding_identity(finding: dict, skill_path: str) -> tuple:
    return (finding["category"], _normalize_source(finding.get("source", ""), skill_path))


def _severity_rank(value: str) -> int:
    try:
        return Severity(value).rank
    except ValueError:
        return -1


@dataclass
class ReportComparison:
    new_findings: list[Finding]
    resolved_count: int
    prior_generated_at: float
    escalated_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[dict] = field(default_factory=list)
    new_capabilities: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "new_findings": [f.to_dict() for f in self.new_findings],
            "escalated_findings": [f.to_dict() for f in self.escalated_findings],
            "resolved_findings": self.resolved_findings,
            "resolved_count": self.resolved_count,
            "new_capabilities": self.new_capabilities,
            "prior_generated_at": self.prior_generated_at,
        }

    def gating_findings(self) -> list[Finding]:
        return list(self.new_findings) + list(self.escalated_findings)


def compare_to_prior(current: Report, prior: dict) -> ReportComparison:
    """Diff current's findings against a prior scan of the same skill (see
    match_prior_reports), matched by _finding_signature rather than raw
    equality so a re-scan of a git-sourced skill doesn't report every
    finding as "new" just because the temp clone path changed."""
    prior_findings = [f for f in prior.get("findings", []) if isinstance(f, dict)]
    prior_path = prior.get("skill_path", "")
    prior_sigs = {_finding_signature(f, prior_path) for f in prior_findings}
    prior_by_identity: dict[tuple, dict] = {}
    for finding in prior_findings:
        prior_by_identity[_finding_identity(finding, prior_path)] = finding

    current_dicts = [f.to_dict() for f in current.findings]
    current_sigs = {_finding_signature(f, current.skill_path) for f in current_dicts}

    new_findings = []
    escalated_findings = []
    for finding, data in zip(current.findings, current_dicts):
        signature = _finding_signature(data, current.skill_path)
        identity = _finding_identity(data, current.skill_path)
        prior_match = prior_by_identity.get(identity)
        if prior_match is not None and _severity_rank(data.get("severity", "")) > _severity_rank(
            prior_match.get("severity", "")
        ):
            escalated_findings.append(finding)
            continue
        if signature in prior_sigs:
            continue
        new_findings.append(finding)

    resolved_findings = [
        finding
        for finding in prior_findings
        if _finding_signature(finding, prior_path) not in current_sigs
        and _finding_identity(finding, prior_path)
        not in {_finding_identity(d, current.skill_path) for d in current_dicts}
    ]
    resolved_count = len(prior_sigs - current_sigs)

    prior_categories = {f.get("category") for f in prior_findings}
    current_categories = {f.category for f in current.findings}
    new_capabilities = sorted(c for c in (current_categories - prior_categories) if c)
    prior_tools = set(prior.get("allowed_tools") or [])
    for tool in current.allowed_tools:
        if tool not in prior_tools:
            new_capabilities.append(f"allowed-tool:{tool}")

    return ReportComparison(
        new_findings=new_findings,
        resolved_count=resolved_count,
        prior_generated_at=prior.get("generated_at", 0.0),
        escalated_findings=escalated_findings,
        resolved_findings=resolved_findings,
        new_capabilities=new_capabilities,
    )


def compute_risk(findings: list[Finding]) -> tuple[int, Severity]:
    if not findings:
        return 0, Severity.LOW
    score = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    level = max((f.severity for f in findings), key=lambda s: s.rank)
    return score, level


def collection_risk(reports: list[Report]) -> Report:
    """The single riskiest skill in a multi-skill scan - summing scores across
    dozens/hundreds of skills would scale with collection size rather than with
    how bad any one skill actually is, so "overall" here means worst-case, the
    same reasoning NEAR_DUPLICATE_THRESHOLD above uses to avoid inflated totals."""
    return max(reports, key=lambda r: (r.risk_level.rank, r.risk_score))


def _join_with_and(items: list[str], limit: int = 4) -> str:
    if len(items) > limit:
        items = items[:limit] + [f"{len(items) - limit} more"]
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + f", and {items[-1]}"


_RISK_LEVEL_VERDICT = {
    Severity.LOW: "only minor issues were found in what was checked",
    Severity.MEDIUM: "worth a human look before you trust this skill",
    Severity.HIGH: "review these findings before trusting this skill with real data or credentials",
    Severity.CRITICAL: "do not use this skill until these findings have been investigated",
}

# Categories that describe a gap in what could be checked, not something the
# skill actually did - same distinction CATEGORY_METADATA's own comment above
# already draws (no ATT&CK technique maps onto scan-infrastructure diagnostics).
# A report with only these must not read as "flagged" the same way a real
# finding does - "no dynamic behavior observed" is "we don't have data",
# not "we found something bad".
DIAGNOSTIC_CATEGORIES = {
    "sandbox_timeout",
    "sandbox_no_trace_data",
    "sandbox_not_attempted",
    "no_skill_md",
    "tls_handshake_failed",
    "skill_folders_not_scanned",
    "sandbox_incomplete",
    "sandbox_log_truncated",
}

# Purpose-built per-category explanations - a single generic "static checks
# only" trailer was factually wrong for most of these: sandbox_not_attempted,
# sandbox_timeout, sandbox_no_trace_data, and tls_handshake_failed only ever
# fire on a full (non-static) scan where the sandbox WAS attempted, each for
# a different reason. Only actually say "static" where that's what happened.
DIAGNOSTIC_EXPLANATIONS = {
    "sandbox_not_attempted": "no bundled script, --invoke flag, or usage example was found to run, "
    "so dynamic behavior wasn't observed",
    "sandbox_timeout": "the sandboxed run didn't finish within the timeout, so this result is "
    "inconclusive rather than a clean pass",
    "sandbox_no_trace_data": "the sandbox produced no trace data, so this result is inconclusive "
    "rather than a clean pass",
    "no_skill_md": "no SKILL.md was found, so this doesn't look like a real agent skill",
    "skill_folders_not_scanned": "some files or skill folders were left out of this scan",
    "sandbox_incomplete": "some scripts were never run, so their behavior wasn't observed",
    "sandbox_log_truncated": "a sandbox log was too large to read in full, so later behavior wasn't checked",
    "tls_handshake_failed": "a TLS handshake failed during the scan (possibly certificate pinning), "
    "so that connection's traffic couldn't be inspected",
}


def _labels_for(findings: list[Finding]) -> str:
    labels = sorted({FINDING_CATEGORY_LABELS.get(f.category, f.category.replace("_", " ")) for f in findings})
    return _join_with_and(labels)


def sandbox_had_no_entrypoint(report: Report) -> bool:
    """The sandbox didn't run because nothing was invocable, not because of
    --static - lets a placeholder say which."""
    return any(f.category == "sandbox_not_attempted" for f in report.findings)


def _dynamic_sections_unchecked_note(report: Report) -> str:
    return NOT_CHECKED_NO_ENTRYPOINT if sandbox_had_no_entrypoint(report) else NOT_CHECKED_STATIC_ONLY


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _sentence(text: str) -> str:
    return f"{text[0].upper()}{text[1:]}."


def _unrun_script_count(coverage: dict) -> int:
    return coverage.get("bundled_scripts_considered", 0) + len(coverage.get("scripts_skipped") or [])


def _clean_summary(report: Report) -> str:
    """What was actually checked, for a report with no real findings."""
    if report.sandbox_ran:
        ran = report.coverage.get("scripts_executed") or report.invocations
        what = _count(len(ran), "command") if ran else "the skill"
        return f"Ran {what} in the sandbox; neither that nor the static checks showed anything concerning."
    scripts = _unrun_script_count(report.coverage)
    no_entrypoint = sandbox_had_no_entrypoint(report)
    if scripts:
        text = f"Static checks found nothing, but {_count(scripts, 'script')} {'was' if scripts == 1 else 'were'} not run."
        if not no_entrypoint:
            text += f" Rerun without --static (needs Docker) to run {'it' if scripts == 1 else 'them'} in the sandbox."
        return text
    if report.invocations:
        commands = len(report.invocations)
        return (
            f"Static checks found nothing, but {_count(commands, 'command')} from the skill "
            f"{'was' if commands == 1 else 'were'} not run."
        )
    if "bundled_scripts_considered" in report.coverage:
        method = "pattern rules and semantic review" if report.semantic_review_ran else "pattern rules"
        return f"There are no scripts to run: only the instructions were checked by {method}, and nothing was found."
    return "Static checks found nothing; nothing was run in the sandbox."


def _partial_note(report: Report) -> str:
    coverage = report.coverage
    unsupported = len(coverage.get("unsupported_runtimes") or [])
    truncated = len(coverage.get("scripts_truncated") or [])
    gaps = []
    if truncated:
        gaps.append(f"{_count(truncated, 'command')} over the run limit")
    if unsupported:
        gaps.append(f"{_count(unsupported, 'script')} in an unsupported runtime")
    if gaps:
        return f" Coverage was partial: {_join_with_and(gaps)}."
    return " Coverage was partial, so some content was not checked." if coverage.get("partial") else ""


def risk_guidance(report: Report) -> str:
    """One line naming what drove the verdict, without claiming more than was
    checked."""
    real_findings = [f for f in report.findings if f.category not in DIAGNOSTIC_CATEGORIES]
    if real_findings:
        text = f"Flagged for {_labels_for(real_findings)} - {_RISK_LEVEL_VERDICT[report.risk_level]}."
        return text + _partial_note(report)
    categories = sorted({f.category for f in report.findings} - {"sandbox_not_attempted"})
    if categories:
        explanations = "; ".join(DIAGNOSTIC_EXPLANATIONS.get(c, "coverage was limited") for c in categories)
        text = f"Nothing concerning was flagged, but {explanations}."
        if not report.sandbox_ran:
            text = f"{_clean_summary(report)} {text}"
    else:
        text = _clean_summary(report)
    if report.findings:
        text += f" {_sentence(_RISK_LEVEL_VERDICT[report.risk_level])}"
    if report.suppressed_count:
        text += f" {_count(report.suppressed_count, 'finding')} suppressed by policy."
    return text + _partial_note(report)


def collection_guidance(reports: list[Report]) -> str:
    """risk_guidance() for a multi-skill summary: one clean skill must not
    speak for the others."""
    worst = collection_risk(reports)
    if len(reports) == 1 or any(f.category != "sandbox_not_attempted" for f in worst.findings):
        text = risk_guidance(worst)
    else:
        text = f"Nothing concerning was flagged across {len(reports)} skills."
        not_run = [r for r in reports if not r.sandbox_ran]
        if not_run:
            scripts = sum(_unrun_script_count(r.coverage) for r in not_run)
            text += (
                f" Nothing was run in the sandbox for {len(not_run)} of them "
                f"({_count(scripts, 'script')} not run)."
            )
    partial = sum(1 for r in reports if _partial_note(r))
    if partial and not _partial_note(worst):
        text += f" Coverage was partial for {_count(partial, 'skill')}."
    return text


def commands_label(report: Report) -> str:
    return "Invocations attempted" if report.sandbox_ran else "Would run in the sandbox (not run)"


def build_report(
    skill_dir: Path,
    metadata: SkillMetadata,
    heuristic_findings: list[Finding],
    sandbox_results: list[SandboxRunResult] | None,
    invocations: list[str],
    semantic_review_ran: bool = False,
    sandbox_ran: bool = False,
    coverage: dict | None = None,
    source: dict | None = None,
) -> Report:
    all_findings = list(heuristic_findings)
    for result in sandbox_results or []:
        all_findings.extend(sandbox_result_findings(result))

    for f in all_findings:
        f.confidence, f.mitre_technique = CATEGORY_METADATA.get(f.category, (Confidence.MEDIUM, ""))

    score, level = compute_risk(all_findings)

    return Report(
        skill_path=str(skill_dir),
        skill_name=metadata.name,
        skill_description=metadata.description,
        findings=all_findings,
        risk_score=score,
        risk_level=level,
        invocations=invocations,
        semantic_review_ran=semantic_review_ran,
        sandbox_ran=sandbox_ran,
        allowed_tools=normalize_allowed_tools(metadata.allowed_tools),
        coverage=coverage or {},
        source=source,
    )


def source_header(source: dict | None) -> str | None:
    if not source:
        return None
    repo = source.get("repo_url") or source.get("target") or ""
    commit = str(source.get("commit") or "")
    short = commit[:7] if commit else ""
    parts = [part for part in (repo, short) if part]
    header = " @ ".join(parts) if len(parts) == 2 else (parts[0] if parts else "")
    subpath = source.get("subpath")
    if header and subpath:
        header = f"{header} ({subpath})"
    return header or None


def _source_header(source: dict | None) -> str | None:
    header = source_header(source)
    if not header:
        return None
    return f"**Source:** `{header}`"


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2)


def _confidence_suffix(f: Finding) -> str:
    if f.mitre_technique:
        return f" _(confidence: {f.confidence.value} · ATT&CK {f.mitre_technique})_"
    return f" _(confidence: {f.confidence.value})_"


def render_markdown(report: Report) -> str:
    lines: list[str] = []
    lines.append(f"# SkillTrace report: {report.skill_name or report.skill_path}")
    lines.append("")
    source_line = _source_header(report.source)
    if source_line:
        lines.append(source_line)
        lines.append("")
    if report.skill_description:
        lines.append(f"> {report.skill_description}")
        lines.append("")
    lines.append(f"**Risk score:** {report.risk_score} ({report.risk_level.value.upper()})")
    lines.append("")
    lines.append(f"_{risk_guidance(report)}_")
    lines.append("")
    if report.suppressed_count:
        lines.append(f"**Suppressed findings:** {report.suppressed_count}")
        lines.append("")
    if report.policy_warnings:
        lines.append("**Policy warnings:**")
        for warning in report.policy_warnings:
            lines.append(f"- {warning}")
        lines.append("")
    lines.append(f"**{commands_label(report)}:** {', '.join(f'`{i}`' for i in report.invocations) or '(none)'}")
    lines.append("")
    lines.extend(_coverage_markdown(report.coverage, report.sandbox_ran))
    lines.append(
        f"**Pre-authorized tools (allowed-tools):** "
        f"{', '.join(f'`{t}`' for t in report.allowed_tools) or '(none declared)'}"
    )
    lines.append("")

    unchecked_note = _dynamic_sections_unchecked_note(report)

    network_findings = [
        f for f in report.findings if f.category in ("network_request", "network_connection", "dns_lookup")
    ]
    lines.append("## Network activity")
    if network_findings:
        for f in network_findings:
            lines.append(f"- **[{f.severity.value.upper()}]** {f.summary}{_confidence_suffix(f)}")
    else:
        lines.append("- No network activity observed." if report.sandbox_ran else f"- {unchecked_note}")
    lines.append("")

    subprocess_findings = [
        f
        for f in report.findings
        if f.category in ("sandbox_timeout", "sandbox_no_trace_data", "sandbox_not_attempted", "unexpected_subprocess")
    ]
    lines.append("## Subprocess / execution")
    if subprocess_findings:
        for f in subprocess_findings:
            lines.append(f"- **[{f.severity.value.upper()}]** {f.summary}{_confidence_suffix(f)}")
    else:
        lines.append("- Nothing unusual observed." if report.sandbox_ran else f"- {unchecked_note}")
    lines.append("")

    file_findings = [
        f
        for f in report.findings
        if f.category in ("out_of_scope_file_access", "out_of_scope_file_mutation")
    ]
    lines.append("## Out-of-scope file access")
    if file_findings:
        for f in file_findings:
            lines.append(f"- **[{f.severity.value.upper()}]** {f.summary}{_confidence_suffix(f)}")
    else:
        lines.append(
            "- No file access outside the skill's own directory observed."
            if report.sandbox_ran
            else f"- {unchecked_note}"
        )
    lines.append("")

    static_findings = [f for f in report.findings if f.category in STATIC_FINDING_CATEGORIES]
    lines.append("## Static red flags")
    if static_findings:
        for f in static_findings:
            lines.append(f"- **[{f.severity.value.upper()}]** {f.summary}{_confidence_suffix(f)} ({f.source})")
    else:
        lines.append("- None found.")
    lines.append("")

    semantic_findings = [f for f in report.findings if f.category == "semantic_review"]
    lines.append("## Semantic / instruction review")
    if semantic_findings:
        for f in semantic_findings:
            lines.append(f"- **[{f.severity.value.upper()}]** {f.summary}{_confidence_suffix(f)}")
            if f.detail:
                lines.append(f'  > "{f.detail}"')
    elif report.semantic_review_ran:
        lines.append("- Ran, nothing found.")
    else:
        lines.append("- Not run (use `--semantic-review`, requires `XAI_API_KEY` or `ANTHROPIC_API_KEY`).")
    lines.append("")

    other_findings = [
        f
        for f in report.findings
        if f
        not in network_findings + subprocess_findings + file_findings + static_findings + semantic_findings
    ]
    if other_findings:
        lines.append("## Other findings")
        for f in other_findings:
            lines.append(f"- **[{f.severity.value.upper()}]** {f.summary}{_confidence_suffix(f)}")
        lines.append("")

    return "\n".join(lines)


def _static_coverage_line(coverage: dict) -> str:
    parts = [f"skills parsed: {coverage.get('skills_parsed', 0)}"]
    for key, label in (
        ("scripts_skipped", "scripts skipped"),
        ("scripts_truncated", "scripts truncated"),
        ("unsupported_runtimes", "unsupported runtimes"),
    ):
        if coverage.get(key):
            parts.append(f"{label}: {len(coverage[key])}")
    return f"Nothing was run in the sandbox ({', '.join(parts)})"


def _coverage_markdown(coverage: dict, sandbox_ran: bool) -> list[str]:
    if not coverage:
        return []
    lines = ["## Coverage", ""]
    skipped = coverage.get("scripts_skipped") or []
    truncated = coverage.get("scripts_truncated") or []
    unsupported = coverage.get("unsupported_runtimes") or []
    if not sandbox_ran:
        lines.append(f"- {_static_coverage_line(coverage)}")
    else:
        lines.append(f"- Skills parsed: {coverage.get('skills_parsed', 0)}")
        executed = coverage.get("scripts_executed") or []
        lines.append(f"- Scripts executed: {len(executed)}")
        lines.append(f"- Scripts skipped: {len(skipped)}")
        lines.append(f"- Scripts truncated: {len(truncated)}")
        lines.append(f"- Unsupported runtimes: {len(unsupported)}")
        lines.append(f"- Timeouts: {coverage.get('timeouts', 0)}")
        if coverage.get("node_scripts_executed") is not None:
            lines.append(f"- Node/TS scripts executed: {coverage.get('node_scripts_executed', 0)}")
        if coverage.get("sleep_skipped") is not None:
            lines.append(f"- Sleep-skip events: {coverage.get('sleep_skipped', 0)}")
        if "time_accel" in coverage:
            lines.append(f"- Time acceleration: {'on' if coverage.get('time_accel') else 'off'}")
        if coverage.get("network_coverage") == "strace_only":
            lines.append("- Network coverage: strace only (no DNS/TLS interception)")
        elif coverage.get("network_coverage") == "intercepted":
            lines.append("- Network coverage: DNS/TLS interception")
    if coverage.get("partial"):
        lines.append("- Coverage: partial")
    if coverage.get("semantic_evidence_truncated"):
        lines.append("- Semantic review evidence was truncated")
    if coverage.get("osv_checked"):
        lines.append(f"- OSV packages checked: {coverage.get('osv_packages', 0)}")
    if coverage.get("osv_partial"):
        lines.append("- OSV lookup coverage: partial")
    if coverage.get("mcp_inspected"):
        lines.append(f"- MCP servers inspected: {coverage.get('mcp_servers', 0)}")
    if coverage.get("mcp_partial"):
        lines.append("- MCP inspection coverage: partial")
    if skipped:
        for item in skipped:
            path = item.get("path") or item.get("candidate") or item
            reason = item.get("reason", "skipped") if isinstance(item, dict) else "skipped"
            lines.append(f"  - skipped `{path}` ({reason})")
    if truncated:
        for item in truncated:
            candidate = item.get("candidate") or item.get("path") or item
            reason = item.get("reason", "truncated") if isinstance(item, dict) else "truncated"
            lines.append(f"  - truncated `{candidate}` ({reason})")
    if unsupported:
        for item in unsupported:
            path = item.get("path", item) if isinstance(item, dict) else item
            runtime = item.get("runtime", "?") if isinstance(item, dict) else "?"
            lines.append(f"  - unsupported `{path}` ({runtime})")
    lines.append("")
    return lines


CORRELATION_CATEGORIES = (
    "cross_skill_split_relay",
    "cross_skill_shared_endpoint",
    "cross_skill_trigger_shadow",
)


def correlation_findings(reports: list[Report]) -> list[Finding]:
    seen: set[tuple[str, str]] = set()
    found: list[Finding] = []
    for report in reports:
        for finding in report.findings:
            if finding.category not in CORRELATION_CATEGORIES:
                continue
            key = (finding.category, finding.summary)
            if key in seen:
                continue
            seen.add(key)
            found.append(finding)
    return found


def render_json_multi(reports: list[Report]) -> str:
    """A repo with one skill renders identically to render_json(); a collection
    repo (multiple SKILL.md subdirectories, see skillmd.discover_skill_directories)
    renders as a JSON array instead of silently reporting only the first one."""
    if len(reports) == 1:
        return render_json(reports[0])
    return json.dumps([r.to_dict() for r in reports], indent=2)


def render_markdown_multi(reports: list[Report]) -> str:
    if len(reports) == 1:
        return render_markdown(reports[0])
    worst = collection_risk(reports)
    header = (
        f"# SkillTrace: {len(reports)} skills found in this repository\n\n"
        f"**Overall risk score:** {worst.risk_score} ({worst.risk_level.value.upper()}, driven by "
        f"{worst.skill_name or worst.skill_path})\n\n"
        f"_{collection_guidance(reports)}_"
    )
    parts = [header]
    correlated = correlation_findings(reports)
    if correlated:
        lines = ["## Collection correlation", ""]
        for finding in correlated:
            lines.append(
                f"- **[{finding.severity.value.upper()}]** {finding.summary}{_confidence_suffix(finding)}"
            )
        parts.append("\n".join(lines))
    parts.extend(render_markdown(r) for r in reports)
    return "\n\n---\n\n".join(parts)


# --- HTML rendering ---------------------------------------------------------
#
# Self-contained: no CDN/external assets, so the file works offline and as a
# CI artifact. Everything embedded here (skill names/descriptions, syscall
# args, semantic-review quotes) ultimately comes from a scanned skill's own,
# potentially adversarial, content - html.escape() every dynamic value rather
# than trust it, or a malicious skill's own text becomes a stored-XSS payload
# in the very report meant to warn about it.

SEVERITY_COLOR = {
    "low": "#4caf50",
    "medium": "#e8a300",
    "high": "#ff8f00",
    "critical": "#e53935",
}

PROJECT_URL = "https://github.com/handcraftedbygod/SkillTrace"


# Hardcoded dark, not `color-scheme: light dark` deferring to the OS/browser
# - a report opened on an otherwise light-themed machine rendered fully
# white, clashing with every other SkillTrace surface (terminal, demo/README
# screenshots), which are all dark. GitHub-dark-ish palette, both because
# it reads well and because it matches the project's own GitHub presence
# linked from the masthead below.
HTML_STYLE = """<style>
  :root {
    color-scheme: dark;
    --bg: #0d1117;
    --bg-alt: #161b22;
    --border: #30363d;
    --text: #c9d1d9;
    --text-dim: #8b949e;
    --link: #58a6ff;
  }
  body { font-family: -apple-system, "Segoe UI", Roboto, sans-serif; max-width: 900px;
         margin: 2rem auto; padding: 0 1rem 3rem; line-height: 1.5;
         background: var(--bg); color: var(--text); }
  a { color: var(--link); }
  h1 { font-size: 1.6rem; margin-bottom: .25rem; }
  h2 { font-size: 1.25rem; border-bottom: 1px solid var(--border); padding-bottom: .25rem; }
  h3 { font-size: 1rem; margin-bottom: .5rem; }
  .masthead { color: var(--text-dim); font-size: .85rem; margin: 0 0 1.5rem; }
  .masthead a { color: var(--text-dim); text-decoration: none; font-weight: 600; }
  .masthead a:hover { color: var(--link); }
  .risk-badge { display: inline-block; color: #fff; font-weight: 700; padding: .25rem .75rem;
                border-radius: .25rem; margin: .5rem 0; }
  .stats { margin: .75rem 0 1.25rem; }
  .finding { border-left: 4px solid #888; padding: .5rem .75rem; margin: .5rem 0;
             background: var(--bg-alt); border: 1px solid var(--border); border-left-width: 4px;
             border-radius: 0 .25rem .25rem 0; }
  .badge { display: inline-block; color: #fff; font-size: .75rem; font-weight: 700;
           padding: .1rem .4rem; border-radius: .2rem; margin-right: .5rem; }
  .detail { font-family: ui-monospace, monospace; font-size: .85rem; margin-top: .25rem;
            color: var(--text-dim); word-break: break-all; }
  .source { font-size: .8rem; color: var(--text-dim); margin-top: .25rem; }
  .empty { color: var(--text-dim); font-style: italic; }
  .description { color: var(--text-dim); }
  .invocations code { background: var(--bg-alt); border: 1px solid var(--border);
                       padding: .1rem .3rem; border-radius: .2rem; }
  table.summary { width: 100%; border-collapse: collapse; margin: 1rem 0; }
  table.summary th, table.summary td { text-align: left; padding: .4rem .6rem;
                                        border-bottom: 1px solid var(--border); }
  table.summary th { color: var(--text-dim); font-weight: 600; }
  table.summary tbody tr:hover { background: var(--bg-alt); }
  details { border: 1px solid var(--border); border-radius: .25rem; margin: .5rem 0; padding: 0 .75rem; }
  details > summary { cursor: pointer; font-weight: 600; padding: .5rem 0; }
</style>"""


def _finding_html(f: Finding) -> str:
    color = SEVERITY_COLOR[f.severity.value]
    detail = f'<div class="detail">{html.escape(f.detail)}</div>' if f.detail else ""
    source = f'<div class="source">{html.escape(f.source)}</div>' if f.source else ""
    confidence_text = f"confidence: {html.escape(f.confidence.value)}"
    if f.mitre_technique:
        confidence_text += f" &middot; ATT&amp;CK {html.escape(f.mitre_technique)}"
    confidence = f'<div class="source">{confidence_text}</div>'
    return (
        f'<div class="finding" style="border-left-color:{color}">'
        f'<span class="badge" style="background:{color}">{f.severity.value.upper()}</span>'
        f"{html.escape(f.summary)}{detail}{source}{confidence}</div>"
    )


def _section_html(title: str, findings: list[Finding], empty_message: str) -> str:
    body = "".join(_finding_html(f) for f in findings) if findings else f'<p class="empty">{empty_message}</p>'
    return f"<section><h3>{html.escape(title)}</h3>{body}</section>"


def _report_body_html(report: Report) -> str:
    network = [f for f in report.findings if f.category in ("network_request", "network_connection", "dns_lookup")]
    subprocess_findings = [
        f
        for f in report.findings
        if f.category in ("sandbox_timeout", "sandbox_no_trace_data", "sandbox_not_attempted", "unexpected_subprocess")
    ]
    file_findings = [
        f
        for f in report.findings
        if f.category in ("out_of_scope_file_access", "out_of_scope_file_mutation")
    ]
    static_findings = [f for f in report.findings if f.category in STATIC_FINDING_CATEGORIES]
    semantic_findings = [f for f in report.findings if f.category == "semantic_review"]
    other_findings = [
        f
        for f in report.findings
        if f not in network + subprocess_findings + file_findings + static_findings + semantic_findings
    ]

    semantic_empty = "Ran, nothing found." if report.semantic_review_ran else "Not run (use --semantic-review)."
    not_checked = _dynamic_sections_unchecked_note(report)
    description = f'<p class="description">{html.escape(report.skill_description)}</p>' if report.skill_description else ""
    invocations = ", ".join(f"<code>{html.escape(i)}</code>" for i in report.invocations) or "(none)"
    allowed_tools = ", ".join(f"<code>{html.escape(t)}</code>" for t in report.allowed_tools) or "(none declared)"
    risk_color = SEVERITY_COLOR[report.risk_level.value]

    sections = [
        _section_html("Network activity", network, "No network activity observed." if report.sandbox_ran else not_checked),
        _section_html(
            "Subprocess / execution", subprocess_findings, "Nothing unusual observed." if report.sandbox_ran else not_checked
        ),
        _section_html(
            "Out-of-scope file access",
            file_findings,
            "No file access outside the skill's own directory observed." if report.sandbox_ran else not_checked,
        ),
        _section_html("Static red flags", static_findings, "None found."),
        _section_html("Semantic / instruction review", semantic_findings, semantic_empty),
    ]
    if other_findings:
        sections.append(_section_html("Other findings", other_findings, ""))

    return (
        f"{description}"
        f'<div class="risk-badge" style="background:{risk_color}">'
        f"{report.risk_level.value.upper()} ({report.risk_score})</div>"
        f'<p class="description">{html.escape(risk_guidance(report))}</p>'
        f'<p class="invocations">{commands_label(report)}: {invocations}</p>'
        f'<p class="invocations">Pre-authorized tools (allowed-tools): {allowed_tools}</p>'
        f"{_coverage_html(report.coverage, report.sandbox_ran)}"
        f"{''.join(sections)}"
    )


def _coverage_html(coverage: dict, sandbox_ran: bool) -> str:
    if not coverage:
        return ""
    items = [
        f"Skills parsed: {html.escape(str(coverage.get('skills_parsed', 0)))}",
        f"Scripts executed: {len(coverage.get('scripts_executed') or [])}",
        f"Scripts skipped: {len(coverage.get('scripts_skipped') or [])}",
        f"Scripts truncated: {len(coverage.get('scripts_truncated') or [])}",
        f"Unsupported runtimes: {len(coverage.get('unsupported_runtimes') or [])}",
        f"Timeouts: {html.escape(str(coverage.get('timeouts', 0)))}",
        f"Node/TS scripts executed: {html.escape(str(coverage.get('node_scripts_executed', 0)))}",
        f"Sleep-skip events: {html.escape(str(coverage.get('sleep_skipped', 0)))}",
    ]
    if not sandbox_ran:
        items = [html.escape(_static_coverage_line(coverage))]
    if coverage.get("partial"):
        items.append("Coverage: partial")
    if coverage.get("semantic_evidence_truncated"):
        items.append("Semantic review evidence was truncated")
    body = "".join(f"<li>{item}</li>" for item in items)
    return f'<section><h3>Coverage</h3><ul class="invocations">{body}</ul></section>'


def _masthead_html(reports: list[Report]) -> str:
    generated = datetime.fromtimestamp(reports[0].generated_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        '<p class="masthead">'
        f'<a href="{PROJECT_URL}">\U0001f6e1️ SkillTrace</a> '
        f"v{html.escape(__version__)} &middot; generated {generated}"
        "</p>"
    )


def _severity_stats_html(reports: list[Report]) -> str:
    counts = Counter(r.risk_level for r in reports)
    chips = "".join(
        f'<span class="badge" style="background:{SEVERITY_COLOR[level.value]}">{counts[level]} {level.value.upper()}</span>'
        for level in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        if counts[level]
    )
    return f'<p class="stats">{chips}</p>'


def render_html(report: Report) -> str:
    return render_html_multi([report])


def render_html_multi(reports: list[Report]) -> str:
    """A repo with one skill renders as a single full report; a collection repo
    renders a summary table plus a collapsible <details> section per skill - 
    plain HTML, no JavaScript, so it still works as a static CI artifact."""
    masthead = _masthead_html(reports)
    if len(reports) == 1:
        r = reports[0]
        title = r.skill_name or r.skill_path
        body = f"<h1>{html.escape(title)}</h1>{masthead}{_report_body_html(r)}"
    else:
        title = f"SkillTrace: {len(reports)} skills"
        worst = collection_risk(reports)
        overall_risk = (
            f'<div class="risk-badge" style="background:{SEVERITY_COLOR[worst.risk_level.value]}">'
            f"Overall: {worst.risk_level.value.upper()} ({worst.risk_score}), driven by "
            f"{html.escape(worst.skill_name or worst.skill_path)}</div>"
            f'<p class="description">{html.escape(collection_guidance(reports))}</p>'
            f"{_severity_stats_html(reports)}"
        )
        # Worst-first, matching collection_risk's own sort key: a reviewer
        # opening this report wants the riskiest skills at the top of both
        # the table and the <details> list, not buried in discovery order.
        ranked = sorted(reports, key=lambda r: (r.risk_level.rank, r.risk_score), reverse=True)
        rows = "".join(
            f"<tr><td>{html.escape(r.skill_name or r.skill_path)}</td>"
            f'<td><span class="badge" style="background:{SEVERITY_COLOR[r.risk_level.value]}">'
            f"{r.risk_level.value.upper()}</span></td><td>{r.risk_score}</td></tr>"
            for r in ranked
        )
        summary_table = (
            '<table class="summary"><thead><tr><th>Skill</th><th>Risk</th><th>Score</th></tr>'
            f"</thead><tbody>{rows}</tbody></table>"
        )
        details = "".join(
            f"<details{' open' if r is ranked[0] else ''}><summary>{html.escape(r.skill_name or r.skill_path)} - "
            f"{r.risk_level.value.upper()} ({r.risk_score})</summary>{_report_body_html(r)}</details>"
            for r in ranked
        )
        correlated = correlation_findings(reports)
        correlation_html = ""
        if correlated:
            correlation_html = _section_html("Collection correlation", correlated, "")
        body = (
            f"<h1>{html.escape(title)}</h1>{masthead}{overall_risk}"
            f"{correlation_html}{summary_table}{details}"
        )

    return (
        "<!doctype html><html><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title>{HTML_STYLE}</head><body>{body}</body></html>"
    )
