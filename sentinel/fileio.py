"""Bounded, encoding-aware file reads for the static pass.

Unreadable or oversized files must surface as findings or partial coverage
instead of disappearing from the scan.
"""

from __future__ import annotations

import tokenize
from pathlib import Path

from sentinel.findings import Finding, Severity

MAX_SCAN_BYTES = 2 * 1024 * 1024


def file_size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def coverage_finding(category: str, path: Path, summary: str, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        category=category,
        severity=severity,
        summary=summary,
        source=str(path),
    )


def read_bytes_bounded(path: Path, limit: int = MAX_SCAN_BYTES) -> tuple[bytes | None, Finding | None, bool]:
    """Return (data, finding, truncated). data is None when the file could not be read."""
    size = file_size(path)
    if size is None:
        return None, coverage_finding(
            "unreadable_file",
            path,
            f"Could not stat {path.name}; treating this file as unscanned rather than clean",
        ), False
    try:
        with path.open("rb") as fh:
            data = fh.read(limit + 1)
    except OSError as exc:
        return None, coverage_finding(
            "unreadable_file",
            path,
            f"Could not read {path.name}: {exc}",
        ), False
    truncated = len(data) > limit or size > limit
    if truncated:
        data = data[:limit]
        finding = coverage_finding(
            "oversized_file",
            path,
            f"{path.name} is larger than {limit} bytes; only a prefix was scanned",
            severity=Severity.MEDIUM,
        )
        return data, finding, True
    return data, None, False


def read_text_bounded(path: Path, limit: int = MAX_SCAN_BYTES) -> tuple[str | None, Finding | None, bool]:
    data, finding, truncated = read_bytes_bounded(path, limit=limit)
    if data is None:
        return None, finding, truncated
    return data.decode("utf-8", errors="replace"), finding, truncated


def read_python_source(path: Path) -> tuple[str | None, Finding | None]:
    """Decode a Python file with PEP 263 encoding cookies via tokenize.open().

    Falls back to Latin-1 when the file is not valid UTF-8 and has no cookie,
    so a Latin-1 script is still analyzed instead of being skipped.
    """
    try:
        with tokenize.open(path) as fh:
            return fh.read(), None
    except (OSError, SyntaxError, UnicodeDecodeError):
        pass
    try:
        return path.read_text(encoding="latin-1"), None
    except OSError as exc:
        return None, coverage_finding(
            "unreadable_file",
            path,
            f"Could not decode Python file {path.name}: {exc}",
        )
