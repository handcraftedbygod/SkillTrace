"""Markdown PR summaries and sticky GitHub comment updates."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

from sentinel.findings import Severity
from sentinel.report import reports_from_json_data

MARKER = "<!-- skilltrace-pr-comment -->"
TOP_FINDINGS_LIMIT = 8
_LINE_RE = re.compile(r"\bline (\d+)\b")
_SEVERITY_RANK = {level.value: level.rank for level in Severity}


def load_report_payload(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return reports_from_json_data(data)


def _worst_verdict(reports: list[dict]) -> str:
    worst = Severity.LOW
    for report in reports:
        raw = str(report.get("risk_level", Severity.LOW.value))
        try:
            level = Severity(raw)
        except ValueError:
            continue
        if level.rank > worst.rank:
            worst = level
    return worst.value


def _all_findings(reports: list[dict]) -> list[tuple[dict, dict]]:
    rows: list[tuple[dict, dict]] = []
    for report in reports:
        for finding in report.get("findings", []):
            if isinstance(finding, dict):
                rows.append((report, finding))
    return rows


def summarize_reports(reports: list[dict]) -> dict[str, int | str]:
    findings = _all_findings(reports)
    compared = any(isinstance(report.get("comparison"), dict) for report in reports)
    new_count = 0
    resolved_count = 0
    escalated_count = 0
    unchanged_count = 0
    if compared:
        for report in reports:
            comparison = report.get("comparison") if isinstance(report.get("comparison"), dict) else {}
            new_findings = comparison.get("new_findings") or []
            escalated = comparison.get("escalated_findings") or []
            new_count += len(new_findings)
            escalated_count += len(escalated)
            resolved_count += int(comparison.get("resolved_count") or 0)
            current = [f for f in report.get("findings", []) if isinstance(f, dict)]
            unchanged_count += max(0, len(current) - len(new_findings) - len(escalated))
    return {
        "verdict": _worst_verdict(reports),
        "findings_count": len(findings),
        "new_findings_count": new_count if compared else len(findings),
        "resolved_count": resolved_count,
        "escalated_count": escalated_count,
        "unchanged_count": unchanged_count,
        "compared": compared,
        "skills_scanned": len(reports),
    }


def _escape_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").strip()


def _location(finding: dict) -> str:
    source = str(finding.get("source") or "").strip()
    if not source or source in {"sandbox", "cli", "semantic review"} or source.startswith("invocation:"):
        return source or "—"
    line_match = _LINE_RE.search(str(finding.get("detail") or ""))
    if line_match:
        return f"{source}:{line_match.group(1)}"
    return source


def _top_findings(reports: list[dict], *, compared: bool) -> list[tuple[dict, dict]]:
    rows = _all_findings(reports)
    if compared:
        selected: list[tuple[dict, dict]] = []
        for report in reports:
            comparison = report.get("comparison") if isinstance(report.get("comparison"), dict) else {}
            interesting = list(comparison.get("new_findings") or []) + list(
                comparison.get("escalated_findings") or []
            )
            for finding in interesting:
                if isinstance(finding, dict):
                    selected.append((report, finding))
        if selected:
            rows = selected
    rows.sort(
        key=lambda item: (
            -_SEVERITY_RANK.get(str(item[1].get("severity", "")), -1),
            str(item[1].get("category", "")),
            str(item[1].get("summary", "")),
        )
    )
    return rows[:TOP_FINDINGS_LIMIT]


def render_pr_comment(reports: list[dict], *, compare_to: str | None = None) -> str:
    summary = summarize_reports(reports)
    compared = bool(summary["compared"])
    lines = [
        MARKER,
        "## SkillTrace scan",
        "",
        f"**Verdict:** {str(summary['verdict']).upper()}",
        "",
    ]
    if compared:
        baseline = f" against `{compare_to}`" if compare_to else ""
        lines.extend(
            [
                f"Compared with the previous scan{baseline}:",
                "",
                f"- New: {summary['new_findings_count']}",
                f"- Escalated: {summary['escalated_count']}",
                f"- Resolved: {summary['resolved_count']}",
                f"- Unchanged: {summary['unchanged_count']}",
                "",
            ]
        )
    else:
        lines.extend(
            [
                f"- Skills scanned: {summary['skills_scanned']}",
                f"- Findings: {summary['findings_count']}",
                "",
            ]
        )

    not_run = sum(1 for report in reports if not report.get("sandbox_ran"))
    partial = sum(1 for report in reports if (report.get("coverage") or {}).get("partial"))
    if not_run:
        lines.extend([f"Nothing was run in the sandbox for {not_run} of {len(reports)} skill(s).", ""])
    if partial:
        lines.extend([f"Coverage was partial for {partial} of {len(reports)} skill(s).", ""])

    top = _top_findings(reports, compared=compared)
    if not top:
        lines.append("No findings to highlight.")
        lines.append("")
        return "\n".join(lines)

    heading = "Top new or escalated findings" if compared else "Top findings"
    lines.extend(
        [
            f"### {heading}",
            "",
            "| Severity | Rule | Location | Message |",
            "| --- | --- | --- | --- |",
        ]
    )
    for _report, finding in top:
        severity = str(finding.get("severity", "")).upper()
        rule = str(finding.get("category", ""))
        location = _location(finding)
        message = str(finding.get("summary", ""))
        lines.append(
            "| "
            + " | ".join(
                _escape_cell(part) for part in (severity, f"`{rule}`", location, message)
            )
            + " |"
        )
    lines.append("")
    return "\n".join(lines)


def write_github_outputs(summary: dict[str, int | str], *, sarif_file: str, report_file: str) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    lines = [
        f"verdict={summary['verdict']}",
        f"findings-count={summary['findings_count']}",
        f"new-findings-count={summary['new_findings_count']}",
        f"sarif-file={sarif_file}",
        f"report-file={report_file}",
    ]
    text = "\n".join(lines) + "\n"
    if output_path:
        with open(output_path, "a", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)


def _github_request(
    url: str,
    *,
    token: str,
    method: str = "GET",
    payload: dict | None = None,
    opener=urllib.request.urlopen,
) -> tuple[int, object, str]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "skilltrace",
            "Content-Type": "application/json",
        },
    )
    try:
        with opener(request) as response:
            body = response.read().decode("utf-8")
            link = response.headers.get("Link", "")
            parsed = json.loads(body) if body else None
            return response.status, parsed, link
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GitHub API {method} {url} failed: {exc.code} {detail}") from exc


def _next_link(link_header: str) -> str | None:
    for part in link_header.split(","):
        if 'rel="next"' in part:
            start = part.find("<")
            end = part.find(">")
            if start != -1 and end != -1:
                return part[start + 1 : end]
    return None


def find_existing_comment_id(
    *,
    repo: str,
    issue_number: int,
    token: str,
    marker: str = MARKER,
    api_root: str = "https://api.github.com",
    opener=urllib.request.urlopen,
) -> int | None:
    url = f"{api_root}/repos/{repo}/issues/{issue_number}/comments?per_page=100"
    while url:
        _status, payload, link = _github_request(url, token=token, opener=opener)
        comments = payload if isinstance(payload, list) else []
        for comment in comments:
            if isinstance(comment, dict) and marker in str(comment.get("body", "")):
                return int(comment["id"])
        url = _next_link(link) or ""
    return None


def upsert_pr_comment(
    *,
    repo: str,
    issue_number: int,
    token: str,
    body: str,
    marker: str = MARKER,
    api_root: str = "https://api.github.com",
    opener=urllib.request.urlopen,
) -> str:
    if marker not in body:
        body = marker + "\n" + body
    existing = find_existing_comment_id(
        repo=repo,
        issue_number=issue_number,
        token=token,
        marker=marker,
        api_root=api_root,
        opener=opener,
    )
    if existing is None:
        _github_request(
            f"{api_root}/repos/{repo}/issues/{issue_number}/comments",
            token=token,
            method="POST",
            payload={"body": body},
            opener=opener,
        )
        return "created"
    _github_request(
        f"{api_root}/repos/{repo}/issues/comments/{existing}",
        token=token,
        method="PATCH",
        payload={"body": body},
        opener=opener,
    )
    return "updated"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render or post a SkillTrace PR comment")
    parser.add_argument("--report", type=Path, required=True, help="SkillTrace JSON report")
    parser.add_argument("--markdown", type=Path, help="Write the Markdown comment to this file")
    parser.add_argument("--compare-to", default="", help="Baseline label to mention in the comment")
    parser.add_argument("--outputs", action="store_true", help="Write GitHub Action outputs")
    parser.add_argument("--sarif-file", default="skilltrace.sarif")
    parser.add_argument("--report-file", default="")
    parser.add_argument("--post", action="store_true", help="Create or update the sticky PR comment")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--issue", type=int, default=0)
    parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN", ""))
    args = parser.parse_args(argv)

    reports = load_report_payload(args.report)
    markdown = render_pr_comment(reports, compare_to=args.compare_to or None)
    if args.markdown:
        args.markdown.write_text(markdown, encoding="utf-8")
    summary = summarize_reports(reports)
    if args.outputs:
        write_github_outputs(
            summary,
            sarif_file=args.sarif_file,
            report_file=args.report_file or str(args.report),
        )
    if args.post:
        if not args.repo or not args.issue or not args.token:
            print("posting a PR comment needs --repo, --issue, and --token", file=sys.stderr)
            return 1
        action = upsert_pr_comment(
            repo=args.repo,
            issue_number=args.issue,
            token=args.token,
            body=markdown,
        )
        print(f"PR comment {action}")
    elif not args.markdown and not args.outputs:
        sys.stdout.write(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
