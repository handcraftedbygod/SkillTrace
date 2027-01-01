"""Unit tests for the Markdown PR comment renderer and sticky-comment helper."""

from __future__ import annotations

import json

from sentinel.cli import main
from sentinel.pr_comment import (
    MARKER,
    find_existing_comment_id,
    load_report_payload,
    render_pr_comment,
    summarize_reports,
    upsert_pr_comment,
)


def _report(**overrides) -> dict:
    payload = {
        "skill_path": "/tmp/skill",
        "skill_name": "demo",
        "risk_level": "high",
        "risk_score": 7,
        "findings": [
            {
                "category": "hidden_executable",
                "severity": "high",
                "summary": "hidden helper binary",
                "detail": "line 12",
                "source": "SKILL.md",
            },
            {
                "category": "base64_blob",
                "severity": "medium",
                "summary": "long encoded blob",
                "detail": "",
                "source": "scripts/run.py",
            },
        ],
    }
    payload.update(overrides)
    return payload


def test_render_pr_comment_includes_marker_verdict_and_top_findings():
    text = render_pr_comment([_report()])
    assert text.startswith(MARKER)
    assert "**Verdict:** HIGH" in text
    assert "- Findings: 2" in text
    assert "`hidden_executable`" in text
    assert "SKILL.md:12" in text
    assert "hidden helper binary" in text


def test_render_pr_comment_states_what_was_not_run_or_checked():
    text = render_pr_comment([_report(findings=[], sandbox_ran=False, coverage={"partial": True})])
    assert "Nothing was run in the sandbox for 1 of 1 skill(s)." in text
    assert "Coverage was partial for 1 of 1 skill(s)." in text
    assert "Nothing was run" not in render_pr_comment([_report(sandbox_ran=True)])


def test_render_pr_comment_shows_compare_counts():
    report = _report(
        comparison={
            "new_findings": [
                {
                    "category": "dependency_typosquat",
                    "severity": "medium",
                    "summary": "reqeusts looks like requests",
                    "source": "scripts/run.py",
                    "detail": "",
                }
            ],
            "escalated_findings": [],
            "resolved_count": 1,
            "resolved_findings": [],
        }
    )
    text = render_pr_comment([report], compare_to="origin/main")
    assert "Compared with the previous scan against `origin/main`:" in text
    assert "- New: 1" in text
    assert "- Resolved: 1" in text
    assert "- Unchanged: 1" in text
    assert "Top new or escalated findings" in text
    assert "dependency_typosquat" in text


def test_summarize_reports_without_compare_uses_total_as_new_count():
    summary = summarize_reports([_report()])
    assert summary["verdict"] == "high"
    assert summary["findings_count"] == 2
    assert summary["new_findings_count"] == 2
    assert summary["compared"] is False


def test_render_escapes_markdown_table_pipes():
    report = _report(
        findings=[
            {
                "category": "base64_blob",
                "severity": "low",
                "summary": "value | with pipe",
                "source": "a.py",
                "detail": "",
            }
        ]
    )
    text = render_pr_comment([report])
    assert "value \\| with pipe" in text


def test_cli_writes_pr_comment_and_json_sidecar(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nname: demo\ndescription: demo\n---\n\nBody.\n", encoding="utf-8"
    )
    comment = tmp_path / "comment.md"
    report = tmp_path / "report.json"
    sarif = tmp_path / "out.sarif"
    exit_code = main(
        [
            "scan",
            str(skill),
            "--static",
            "--quiet",
            "--sarif",
            "-o",
            str(sarif),
            "--json-output",
            str(report),
            "--pr-comment",
            str(comment),
        ]
    )
    assert exit_code == 0
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["skill_name"] == "demo"
    text = comment.read_text(encoding="utf-8")
    assert MARKER in text
    assert "Verdict:" in text
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_load_report_payload_accepts_collection_json(tmp_path):
    path = tmp_path / "reports.json"
    path.write_text(json.dumps([_report(), _report(skill_name="other")]), encoding="utf-8")
    reports = load_report_payload(path)
    assert len(reports) == 2


class _FakeResponse:
    def __init__(self, payload, status=200, link=""):
        self._payload = payload
        self.status = status
        self.headers = {"Link": link}

    def read(self):
        return json.dumps(self._payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_upsert_pr_comment_creates_then_updates():
    calls = []
    comments = []

    def opener(request):
        calls.append((request.get_method(), request.full_url, request.data))
        if request.get_method() == "GET":
            return _FakeResponse(list(comments))
        body = json.loads(request.data.decode("utf-8"))
        if request.get_method() == "POST":
            comments.append({"id": 17, "body": body["body"]})
            return _FakeResponse(comments[-1], status=201)
        comments[0]["body"] = body["body"]
        return _FakeResponse(comments[0])

    first = upsert_pr_comment(
        repo="owner/repo",
        issue_number=3,
        token="token",
        body=f"{MARKER}\nfirst",
        opener=opener,
    )
    second = upsert_pr_comment(
        repo="owner/repo",
        issue_number=3,
        token="token",
        body=f"{MARKER}\nsecond",
        opener=opener,
    )
    assert first == "created"
    assert second == "updated"
    assert comments[0]["body"].endswith("second")
    assert find_existing_comment_id(
        repo="owner/repo", issue_number=3, token="token", opener=opener
    ) == 17
    methods = [method for method, _url, _data in calls]
    assert methods.count("POST") == 1
    assert methods.count("PATCH") == 1


def test_cli_compare_comment_includes_new_finding(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nname: demo\ndescription: demo\n---\n\nBody.\n", encoding="utf-8"
    )
    prior = tmp_path / "prior.json"
    assert main(["scan", str(skill), "--static", "--json", "-o", str(prior), "--quiet"]) == 0
    (skill / "scripts").mkdir()
    (skill / "scripts" / "run.py").write_text("print('hello')\n# pip install reqeusts\n", encoding="utf-8")
    comment = tmp_path / "comment.md"
    assert (
        main(
            [
                "scan",
                str(skill),
                "--static",
                "--quiet",
                "--compare-to",
                str(prior),
                "--pr-comment",
                str(comment),
            ]
        )
        == 0
    )
    text = comment.read_text(encoding="utf-8")
    assert "- New:" in text
    assert "dependency_typosquat" in text
