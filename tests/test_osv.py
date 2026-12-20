"""Offline --check-osv coverage with mocked OSV HTTP."""

from __future__ import annotations

import io
import json
from pathlib import Path
from urllib.error import URLError

from sentinel.cli import main
from sentinel.findings import Severity
from sentinel.osv import check_skill_osv, collect_pinned_dependencies, lookup_pinned_dependencies


class _FakeResponse:
    def __init__(self, payload: dict | bytes, status: int = 200):
        if isinstance(payload, bytes):
            self._raw = payload
        else:
            self._raw = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self, n: int = -1):
        if n is None or n < 0:
            return self._raw
        return self._raw[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _write_skill(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    (path / "SKILL.md").write_text(
        "---\nname: deps\ndescription: Has pinned deps.\n---\n\nInstall from the manifests.\n",
        encoding="utf-8",
    )
    return path


def test_collects_pinned_versions_from_three_manifests(tmp_path):
    skill = _write_skill(tmp_path / "skill")
    (skill / "requirements.txt").write_text("requests==2.19.0\nflask>=2\n", encoding="utf-8")
    (skill / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["jinja2==2.4.1", "rich>=13"]\n',
        encoding="utf-8",
    )
    (skill / "package.json").write_text(
        json.dumps({"dependencies": {"lodash": "4.17.20", "leftpad": "^1.0.0"}}),
        encoding="utf-8",
    )
    deps = collect_pinned_dependencies(skill)
    pinned = {(d["ecosystem"], d["name"], d["version"]) for d in deps}
    assert ("PyPI", "requests", "2.19.0") in pinned
    assert ("PyPI", "jinja2", "2.4.1") in pinned
    assert ("npm", "lodash", "4.17.20") in pinned
    assert not any(d["name"] == "flask" for d in deps)
    assert not any(d["name"] == "leftpad" for d in deps)


def test_osv_findings_include_cve_and_severity(tmp_path):
    skill = _write_skill(tmp_path / "skill")
    (skill / "requirements.txt").write_text("jinja2==2.4.1\n", encoding="utf-8")

    def opener(request, timeout=0):
        url = request.full_url
        if url.endswith("/querybatch"):
            body = json.loads(request.data.decode("utf-8"))
            assert body["queries"][0]["package"]["name"] == "jinja2"
            assert body["queries"][0]["version"] == "2.4.1"
            return _FakeResponse({"results": [{"vulns": [{"id": "GHSA-462w-v97r-4m45"}]}]})
        if "/vulns/" in url:
            return _FakeResponse(
                {
                    "id": "GHSA-462w-v97r-4m45",
                    "aliases": ["CVE-2019-10906"],
                    "summary": "Sandbox escape in jinja2",
                    "database_specific": {"severity": "HIGH"},
                }
            )
        raise AssertionError(url)

    findings, coverage = check_skill_osv(skill, opener=opener)
    assert coverage["osv_checked"] is True
    assert coverage["osv_partial"] is False
    vulns = [f for f in findings if f.category == "osv_vulnerability"]
    assert vulns
    assert vulns[0].severity == Severity.HIGH
    assert "CVE-2019-10906" in vulns[0].summary
    assert "GHSA-462w-v97r-4m45" in vulns[0].summary
    assert vulns[0].extra["ids"]


def test_osv_timeout_is_fail_closed(tmp_path):
    skill = _write_skill(tmp_path / "skill")
    (skill / "requirements.txt").write_text("jinja2==2.4.1\n", encoding="utf-8")

    def opener(request, timeout=0):
        raise TimeoutError("slow")

    findings, coverage = check_skill_osv(skill, opener=opener)
    assert coverage["osv_partial"] is True
    assert any(f.category == "analyzer_error" for f in findings)
    assert not any(f.category == "osv_vulnerability" for f in findings)


def test_osv_http_error_is_fail_closed(tmp_path):
    skill = _write_skill(tmp_path / "skill")
    (skill / "package.json").write_text(
        json.dumps({"dependencies": {"lodash": "4.17.20"}}), encoding="utf-8"
    )

    def opener(request, timeout=0):
        raise URLError("no route")

    findings, coverage = lookup_pinned_dependencies(
        collect_pinned_dependencies(skill), opener=opener
    )
    assert coverage["osv_partial"] is True
    assert findings[0].category == "analyzer_error"


def test_cli_check_osv_off_by_default_does_not_call_network(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    skill = _write_skill(tmp_path / "skill")
    (skill / "requirements.txt").write_text("jinja2==2.4.1\n", encoding="utf-8")
    called = {"n": 0}

    def boom(*args, **kwargs):
        called["n"] += 1
        raise AssertionError("OSV should not be queried unless --check-osv is set")

    monkeypatch.setattr("sentinel.osv.urllib.request.urlopen", boom)
    out = tmp_path / "out.json"
    assert main(["scan", str(skill), "--static", "--json", "-o", str(out), "--quiet"]) == 0
    assert called["n"] == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["coverage"].get("osv_checked") is False


def test_cli_check_osv_records_partial_coverage_on_failure(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    skill = _write_skill(tmp_path / "skill")
    (skill / "requirements.txt").write_text("jinja2==2.4.1\n", encoding="utf-8")

    def boom(*args, **kwargs):
        raise URLError("offline")

    monkeypatch.setattr("sentinel.osv.urllib.request.urlopen", boom)
    out = tmp_path / "out.json"
    assert main(["scan", str(skill), "--static", "--check-osv", "--json", "-o", str(out), "--quiet"]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["coverage"]["osv_checked"] is True
    assert report["coverage"]["osv_partial"] is True
    assert report["coverage"]["partial"] is True
    assert any(f["category"] == "analyzer_error" for f in report["findings"])


def test_querybatch_is_chunked(tmp_path):
    deps = [
        {"name": f"pkg{i}", "version": "1.0.0", "ecosystem": "PyPI", "source": "requirements.txt"}
        for i in range(3)
    ]
    calls = []

    def opener(request, timeout=0):
        url = request.full_url
        if url.endswith("/querybatch"):
            body = json.loads(request.data.decode("utf-8"))
            calls.append(len(body["queries"]))
            return _FakeResponse({"results": [{} for _ in body["queries"]]})
        raise AssertionError(url)

    findings, coverage = lookup_pinned_dependencies(deps, opener=opener)
    assert coverage["osv_partial"] is False
    assert findings == []
    assert calls == [3]
