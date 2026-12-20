"""Opt-in OSV.dev CVE lookups for pinned skill dependencies.

Offline scans stay deterministic: this module is only used when the CLI
passes --check-osv. Lookups use stdlib urllib against the public
querybatch endpoint. A timeout or transport error is recorded as an
analyzer warning and partial coverage, never as a silent pass.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from sentinel.findings import Finding, Severity
from sentinel.heuristics import (
    _parse_package_json,
    _parse_pyproject_toml,
    _parse_requirements_txt,
)

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
DEFAULT_TIMEOUT_S = 15
BATCH_SIZE = 100
MAX_VULN_DETAIL_FETCHES = 40
MAX_RESPONSE_BYTES = 2_000_000

_MANIFEST_NAMES = {
    "requirements.txt": ("PyPI", _parse_requirements_txt),
    "pyproject.toml": ("PyPI", _parse_pyproject_toml),
    "package.json": ("npm", _parse_package_json),
}


class OsvLookupError(Exception):
    """Raised when an OSV request fails or times out."""


def collect_pinned_dependencies(skill_dir: Path) -> list[dict]:
    """Return pinned {name, version, ecosystem, source} entries under skill_dir."""
    found: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    if not skill_dir.is_dir():
        return found
    for root, dirnames, filenames in os.walk(skill_dir):
        dirnames[:] = [name for name in dirnames if name not in {".git", "node_modules", "__pycache__"}]
        root_path = Path(root)
        for filename in filenames:
            parser_info = _MANIFEST_NAMES.get(filename.lower())
            if parser_info is None:
                continue
            path = root_path / filename
            if path.is_symlink():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            ecosystem, parser = parser_info
            for name, version in parser(text):
                if not name or not version:
                    continue
                key = (ecosystem, name.lower(), version)
                if key in seen:
                    continue
                seen.add(key)
                found.append(
                    {
                        "name": name,
                        "version": version,
                        "ecosystem": ecosystem,
                        "source": str(path),
                    }
                )
    return found


def _read_response(resp, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise OsvLookupError(f"OSV response exceeded {limit} bytes")
    return data


def _post_json(url: str, payload: dict, timeout_s: float, opener=None) -> dict:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout_s) as resp:
            raw = _read_response(resp)
    except TimeoutError as exc:
        raise OsvLookupError(f"OSV request timed out after {timeout_s}s") from exc
    except urllib.error.URLError as exc:
        raise OsvLookupError(f"OSV request failed: {exc}") from exc
    except OSError as exc:
        raise OsvLookupError(f"OSV request failed: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OsvLookupError(f"OSV returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise OsvLookupError("OSV returned a non-object JSON body")
    return data


def _get_json(url: str, timeout_s: float, opener=None) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout_s) as resp:
            raw = _read_response(resp)
    except TimeoutError as exc:
        raise OsvLookupError(f"OSV request timed out after {timeout_s}s") from exc
    except urllib.error.URLError as exc:
        raise OsvLookupError(f"OSV request failed: {exc}") from exc
    except OSError as exc:
        raise OsvLookupError(f"OSV request failed: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OsvLookupError(f"OSV returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise OsvLookupError("OSV returned a non-object JSON body")
    return data


def _cvss_score(vector_or_score: str) -> float | None:
    text = vector_or_score.strip()
    try:
        return float(text)
    except ValueError:
        pass
    # CVSS v3 vectors do not include the numeric score; leave mapping to labels.
    return None


def severity_from_osv(vuln: dict) -> Severity:
    labels = []
    db = vuln.get("database_specific")
    if isinstance(db, dict) and db.get("severity"):
        labels.append(str(db.get("severity")).upper())
    eco = vuln.get("ecosystem_specific")
    if isinstance(eco, dict) and eco.get("severity"):
        labels.append(str(eco.get("severity")).upper())
    for item in vuln.get("severity") or []:
        if not isinstance(item, dict):
            continue
        score = item.get("score")
        if isinstance(score, (int, float)):
            numeric = float(score)
        elif isinstance(score, str):
            numeric = _cvss_score(score)
        else:
            numeric = None
        if numeric is None:
            continue
        if numeric >= 9.0:
            return Severity.CRITICAL
        if numeric >= 7.0:
            return Severity.HIGH
        if numeric >= 4.0:
            return Severity.MEDIUM
        return Severity.LOW
    for label in labels:
        if "CRITICAL" in label:
            return Severity.CRITICAL
        if label in {"HIGH", "IMPORTANT"}:
            return Severity.HIGH
        if label in {"MEDIUM", "MODERATE"}:
            return Severity.MEDIUM
        if label == "LOW":
            return Severity.LOW
    return Severity.MEDIUM


def _ids_from_vuln(vuln: dict) -> list[str]:
    ids = []
    primary = vuln.get("id")
    if primary:
        ids.append(str(primary))
    for alias in vuln.get("aliases") or []:
        alias_s = str(alias)
        if alias_s not in ids:
            ids.append(alias_s)
    return ids


def _query_batch(queries: list[dict], timeout_s: float, opener=None) -> list[dict]:
    results: list[dict] = []
    pending = list(queries)
    # Follow per-query next_page_token until every query is exhausted or a
    # hard page budget is hit, so a huge advisory list cannot loop forever.
    pages = 0
    while pending and pages < 5:
        pages += 1
        payload = {"queries": pending}
        data = _post_json(OSV_QUERYBATCH_URL, payload, timeout_s, opener=opener)
        batch_results = data.get("results")
        if not isinstance(batch_results, list) or len(batch_results) != len(pending):
            raise OsvLookupError("OSV querybatch returned a mismatched results list")
        next_pending = []
        for query, result in zip(pending, batch_results):
            if not isinstance(result, dict):
                result = {}
            results.append({"query": query, "result": result})
            token = result.get("next_page_token")
            if token:
                follow = dict(query)
                follow["page_token"] = token
                next_pending.append(follow)
        pending = next_pending
    if pending:
        raise OsvLookupError("OSV querybatch pagination exceeded the page budget")
    return results


def lookup_pinned_dependencies(
    deps: list[dict],
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    opener=None,
) -> tuple[list[Finding], dict]:
    """Query OSV for pinned deps. Returns (findings, coverage extras)."""
    coverage = {
        "osv_checked": True,
        "osv_packages": len(deps),
        "osv_partial": False,
        "osv_error": "",
    }
    if not deps:
        return [], coverage

    findings: list[Finding] = []
    queries = [
        {
            "package": {"name": dep["name"], "ecosystem": dep["ecosystem"]},
            "version": dep["version"],
        }
        for dep in deps
    ]
    paired: list[tuple[dict, dict]] = []
    try:
        for start in range(0, len(queries), BATCH_SIZE):
            chunk_queries = queries[start : start + BATCH_SIZE]
            chunk_deps = deps[start : start + BATCH_SIZE]
            batch = _query_batch(chunk_queries, timeout_s, opener=opener)
            # _query_batch may append pagination follow-ups; map by original query identity.
            by_key: dict[tuple[str, str, str], list[dict]] = {}
            for item in batch:
                query = item["query"]
                package = query.get("package") or {}
                key = (
                    str(package.get("ecosystem") or ""),
                    str(package.get("name") or ""),
                    str(query.get("version") or ""),
                )
                by_key.setdefault(key, []).append(item["result"])
            for dep in chunk_deps:
                key = (dep["ecosystem"], dep["name"], dep["version"])
                merged = {"vulns": []}
                for result in by_key.get(key, []):
                    merged["vulns"].extend(result.get("vulns") or [])
                paired.append((dep, merged))
    except OsvLookupError as exc:
        coverage["osv_partial"] = True
        coverage["osv_error"] = str(exc)
        findings.append(
            Finding(
                category="analyzer_error",
                severity=Severity.HIGH,
                summary="OSV lookup failed or timed out; dependency CVE coverage is incomplete",
                detail=str(exc),
                source="osv",
            )
        )
        return findings, coverage

    detail_fetches = 0
    detail_cache: dict[str, dict] = {}
    for dep, result in paired:
        for vuln_stub in result.get("vulns") or []:
            if not isinstance(vuln_stub, dict):
                continue
            vuln_id = str(vuln_stub.get("id") or "")
            if not vuln_id:
                continue
            vuln = dict(vuln_stub)
            if vuln_id not in detail_cache and detail_fetches < MAX_VULN_DETAIL_FETCHES:
                try:
                    detail_cache[vuln_id] = _get_json(
                        OSV_VULN_URL.format(id=urllib.parse.quote(vuln_id, safe="")),
                        timeout_s,
                        opener=opener,
                    )
                    detail_fetches += 1
                    vuln = detail_cache[vuln_id]
                except OsvLookupError as exc:
                    coverage["osv_partial"] = True
                    coverage["osv_error"] = str(exc)
                    findings.append(
                        Finding(
                            category="analyzer_error",
                            severity=Severity.HIGH,
                            summary=(
                                f"OSV detail lookup failed for {vuln_id}; "
                                "severity and aliases may be incomplete"
                            ),
                            detail=str(exc),
                            source=dep["source"],
                        )
                    )
                    detail_cache[vuln_id] = vuln
            elif vuln_id in detail_cache:
                vuln = detail_cache[vuln_id]
            else:
                coverage["osv_partial"] = True
                coverage["osv_error"] = "OSV detail fetch budget exhausted"
            ids = _ids_from_vuln(vuln if vuln.get("aliases") or vuln.get("id") else vuln_stub)
            cve_ghsa = [i for i in ids if i.startswith("CVE-") or i.startswith("GHSA-")]
            shown = ", ".join(cve_ghsa or ids)
            severity = severity_from_osv(vuln)
            findings.append(
                Finding(
                    category="osv_vulnerability",
                    severity=severity,
                    summary=(
                        f"Pinned dependency {dep['name']}=={dep['version']} "
                        f"({dep['ecosystem']}) matches {shown}"
                    ),
                    detail=str(vuln.get("summary") or vuln_stub.get("modified") or ""),
                    source=dep["source"],
                    extra={
                        "package": dep["name"],
                        "version": dep["version"],
                        "ecosystem": dep["ecosystem"],
                        "ids": ids,
                        "osv_id": vuln_id,
                    },
                )
            )
    return findings, coverage


def check_skill_osv(
    skill_dir: Path,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    opener=None,
) -> tuple[list[Finding], dict]:
    deps = collect_pinned_dependencies(skill_dir)
    return lookup_pinned_dependencies(deps, timeout_s=timeout_s, opener=opener)
