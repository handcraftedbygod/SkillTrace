"""Programmatic scan entry point used by pre-commit and the MCP server.

The CLI's `_run_scan` owns cloning, policy, heuristics, and the sandbox.
This module builds a matching argument namespace, suppresses CLI presentation
and auto-written reports, and returns the structured reports.
"""

from __future__ import annotations

import argparse
import io
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, field
from pathlib import Path

from sentinel.remote import DEFAULT_CLONE_TIMEOUT_S
from sentinel.report import Report, collection_risk


FAIL_THRESHOLD_CHOICES = ("low", "medium", "high", "critical")
SCAN_MODES = ("static", "sandbox")


@dataclass
class ScanRun:
    exit_code: int
    reports: list[Report] = field(default_factory=list)
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.exit_code in {0, 1} and bool(self.reports)


def build_scan_args(
    target: str,
    *,
    static: bool = True,
    ref: str | None = None,
    config: str | None = None,
    no_config: bool = False,
    check_osv: bool = False,
    inspect_mcp: bool = False,
    fail_on: str | None = None,
    trust_target_config: bool = True,
    quiet: bool = True,
    no_color: bool = True,
) -> argparse.Namespace:
    return argparse.Namespace(
        command="scan",
        path_or_url=target,
        invoke=None,
        allow_network=False,
        timeout=60,
        ref=ref,
        clone_timeout=DEFAULT_CLONE_TIMEOUT_S,
        no_time_accel=False,
        no_sandbox=static,
        fail_threshold=fail_on,
        config=config,
        no_config=no_config,
        trust_target_config=trust_target_config,
        json=False,
        sarif=False,
        output=None,
        json_output=None,
        pr_comment=None,
        html=None,
        semantic_review=False,
        provider=None,
        semantic_model=None,
        differential=False,
        compare_to=None,
        policy=None,
        check_osv=check_osv,
        inspect_mcp=inspect_mcp,
        quiet=quiet,
        no_color=no_color,
        emit_output=False,
        write_artifacts=False,
        reports_out=[],
    )


def run_scan_collecting(
    target: str,
    *,
    static: bool = True,
    ref: str | None = None,
    config: str | None = None,
    no_config: bool = False,
    check_osv: bool = False,
    inspect_mcp: bool = False,
    fail_on: str | None = None,
    trust_target_config: bool = True,
) -> ScanRun:
    """Run the existing scan pipeline and return reports without CLI output."""
    from sentinel.cli import _run_scan

    args = build_scan_args(
        target,
        static=static,
        ref=ref,
        config=config,
        no_config=no_config,
        check_osv=check_osv,
        inspect_mcp=inspect_mcp,
        fail_on=fail_on,
        trust_target_config=trust_target_config,
    )
    reports: list[Report] = []
    args.reports_out = reports
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        exit_code = _run_scan(args)
    leaked = stdout_buf.getvalue()
    stderr = stderr_buf.getvalue()
    if leaked:
        stderr = (stderr + "\n" + leaked).strip() + ("\n" if stderr or leaked else "")
    return ScanRun(exit_code=exit_code, reports=reports, stderr=stderr)


def reports_payload(reports: list[Report], *, fail_on: str | None = None) -> dict:
    """Shape reports into the JSON object MCP tools and hooks return."""
    if not reports:
        return {
            "verdict": "low",
            "risk_score": 0,
            "findings": [],
            "suppressed_count": 0,
            "expired_suppressions": [],
            "summary": "No skills were scanned.",
            "skills": [],
            "fail_on": fail_on,
        }
    worst = collection_risk(reports) if len(reports) > 1 else reports[0]
    findings = [finding.to_dict() for report in reports for finding in report.findings]
    suppressed_count = sum(report.suppressed_count for report in reports)
    expired = [item for report in reports for item in report.expired_suppressions]
    names = [report.skill_name or Path(report.skill_path).name for report in reports]
    if len(reports) == 1:
        summary = (
            f"{names[0]} scored {worst.risk_level.value} ({worst.risk_score}) "
            f"with {len(findings)} finding(s)"
        )
    else:
        summary = (
            f"{len(reports)} skills scanned; worst is {names[reports.index(worst)]} "
            f"at {worst.risk_level.value} ({worst.risk_score})"
        )
    if suppressed_count:
        summary += f"; {suppressed_count} finding(s) suppressed"
    return {
        "verdict": worst.risk_level.value,
        "risk_score": worst.risk_score,
        "findings": findings,
        "suppressed_count": suppressed_count,
        "expired_suppressions": expired,
        "summary": summary,
        "skills": [report.to_dict() for report in reports],
        "fail_on": fail_on,
    }
