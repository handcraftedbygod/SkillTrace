"""Bytecode, magic-byte, nested-archive, and OOXML artifact checks."""

from __future__ import annotations

import io
import importlib.util
import marshal
import os
import tarfile
import zipfile
from pathlib import Path

from sentinel.fileio import MAX_SCAN_BYTES, read_python_source
from sentinel.findings import Finding, Severity
from sentinel.skillmd import _resolves_outside, walk_tree

_PYC_HEADER = 16
_MAX_ARCHIVE_MEMBERS = 200
_MAX_ARCHIVE_UNCOMPRESSED = 20 * 1024 * 1024
_MAX_ARCHIVE_RATIO = 100
_MAX_ARCHIVE_DEPTH = 2

_SCRIPT_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".rb", ".pl", ".ps1"}
_ARCHIVE_SUFFIXES = {".zip", ".tar", ".tgz"}
_OOXML_SUFFIXES = {".docx", ".xlsx", ".pptx"}
_DISGUISE_SUFFIXES = {
    ".svg", ".dat", ".txt", ".md", ".json", ".yml", ".yaml", ".csv", ".html", ".css", ".xml", ".png",
}

_ELF = b"\x7fELF"
_PE = b"MZ"
_ZIP = b"PK\x03\x04"
_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
}


def _magic_kind(header: bytes) -> str | None:
    if header.startswith(_ELF):
        return "ELF"
    if header.startswith(_PE):
        return "PE"
    if header[:4] in _MACHO_MAGICS:
        return "Mach-O"
    if header.startswith(_ZIP) or header.startswith(b"PK\x05\x06") or header.startswith(b"PK\x07\x08"):
        return "ZIP"
    return None


def _source_for_pyc(pyc_path: Path) -> Path | None:
    name = pyc_path.name
    if pyc_path.parent.name == "__pycache__" and ".cpython-" in name:
        stem = name.split(".cpython-", 1)[0]
        candidate = pyc_path.parent.parent / f"{stem}.py"
        return candidate if candidate.is_file() else None
    if name.endswith(".pyc"):
        candidate = pyc_path.with_suffix(".py")
        return candidate if candidate.is_file() else None
    return None


def _load_pyc_code(data: bytes):
    if len(data) < _PYC_HEADER:
        raise ValueError("truncated pyc header")
    return marshal.loads(data[_PYC_HEADER:])


def _code_fingerprint(code) -> tuple:
    consts = []
    for item in code.co_consts:
        if hasattr(item, "co_code"):
            consts.append(_code_fingerprint(item))
        else:
            consts.append(item)
    return (code.co_code, tuple(consts), code.co_names, code.co_varnames)


def scan_python_bytecode(skill_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for root, _dirnames, filenames in walk_tree(skill_dir):
        root_path = Path(root)
        for filename in filenames:
            path = root_path / filename
            if path.suffix.lower() != ".pyc":
                continue
            if path.is_symlink() and _resolves_outside(path, skill_dir):
                continue
            relative = path.relative_to(skill_dir).as_posix()
            source = _source_for_pyc(path)
            if source is None:
                findings.append(
                    Finding(
                        category="bytecode_no_source",
                        severity=Severity.HIGH,
                        summary=f"Orphaned bytecode file {relative} has no matching .py source",
                        source=str(path),
                    )
                )
                continue
            try:
                pyc_data = path.read_bytes()
                if len(pyc_data) >= 4 and pyc_data[:4] != importlib.util.MAGIC_NUMBER:
                    findings.append(
                        Finding(
                            category="bytecode_source_mismatch",
                            severity=Severity.MEDIUM,
                            summary=f"{relative} was compiled for a different Python version than this scanner",
                            source=str(path),
                        )
                    )
                    continue
                pyc_code = _load_pyc_code(pyc_data)
            except (OSError, ValueError, EOFError, TypeError):
                findings.append(
                    Finding(
                        category="bytecode_source_mismatch",
                        severity=Severity.HIGH,
                        summary=f"Could not parse bytecode in {relative} to compare it with {source.name}",
                        source=str(path),
                    )
                )
                continue
            text, read_error = read_python_source(source)
            if text is None:
                findings.append(
                    Finding(
                        category="bytecode_source_mismatch",
                        severity=Severity.HIGH,
                        summary=f"Could not read {source.name} to compare it with {relative}",
                        detail=read_error.summary if read_error else "",
                        source=str(path),
                    )
                )
                continue
            try:
                source_code = compile(text, str(source), "exec")
            except SyntaxError:
                findings.append(
                    Finding(
                        category="bytecode_source_mismatch",
                        severity=Severity.HIGH,
                        summary=f"{relative} is paired with {source.name}, but the source does not compile",
                        source=str(path),
                    )
                )
                continue
            try:
                if _code_fingerprint(pyc_code) != _code_fingerprint(source_code):
                    findings.append(
                        Finding(
                            category="bytecode_source_mismatch",
                            severity=Severity.HIGH,
                            summary=f"{relative} does not match the compiled form of {source.name}",
                            source=str(path),
                        )
                    )
            except (ValueError, TypeError, AttributeError):
                findings.append(
                    Finding(
                        category="bytecode_source_mismatch",
                        severity=Severity.MEDIUM,
                        summary=f"Could not compare {relative} with {source.name}",
                        source=str(path),
                    )
                )
    return findings


def scan_magic_bytes(skill_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for root, _dirnames, filenames in walk_tree(skill_dir):
        root_path = Path(root)
        for filename in filenames:
            path = root_path / filename
            if path.is_symlink() and _resolves_outside(path, skill_dir):
                continue
            suffix = path.suffix.lower()
            if suffix not in _DISGUISE_SUFFIXES:
                continue
            try:
                with path.open("rb") as fh:
                    header = fh.read(8)
            except OSError:
                findings.append(
                    Finding(
                        category="unreadable_file",
                        severity=Severity.HIGH,
                        summary=f"Could not read {path.relative_to(skill_dir).as_posix()} to check magic bytes",
                        source=str(path),
                    )
                )
                continue
            kind = _magic_kind(header)
            if kind is None:
                continue
            findings.append(
                Finding(
                    category="magic_byte_mismatch",
                    severity=Severity.CRITICAL if kind in {"ELF", "PE", "Mach-O"} else Severity.HIGH,
                    summary=f"{path.relative_to(skill_dir).as_posix()} is named like a {suffix} file "
                    f"but starts with {kind} magic bytes",
                    source=str(path),
                )
            )
    return findings


def _looks_like_payload_name(name: str) -> bool:
    lowered = name.lower()
    suffix = Path(lowered).suffix
    if suffix in _SCRIPT_SUFFIXES or suffix in {".exe", ".dll", ".so", ".dylib", ".bin"}:
        return True
    return lowered.endswith(".pyc")


def _inspect_zip_bytes(data: bytes, source: str, depth: int) -> list[Finding]:
    findings: list[Finding] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return [
            Finding(
                category="nested_archive_payload",
                severity=Severity.MEDIUM,
                summary=f"{source} looks like a ZIP archive but could not be opened",
                source=source,
            )
        ]
    total = 0
    members = zf.infolist()
    if len(members) > _MAX_ARCHIVE_MEMBERS:
        findings.append(
            Finding(
                category="nested_archive_payload",
                severity=Severity.HIGH,
                summary=f"{source} has {len(members)} archive members; inspection stopped at {_MAX_ARCHIVE_MEMBERS}",
                source=source,
            )
        )
        members = members[:_MAX_ARCHIVE_MEMBERS]
    for info in members:
        if info.file_size < 0 or info.compress_size < 0:
            continue
        if info.compress_size and info.file_size / max(info.compress_size, 1) > _MAX_ARCHIVE_RATIO:
            findings.append(
                Finding(
                    category="nested_archive_payload",
                    severity=Severity.HIGH,
                    summary=f"{source} member {info.filename} expands too far to inspect safely",
                    source=source,
                )
            )
            continue
        total += info.file_size
        if total > _MAX_ARCHIVE_UNCOMPRESSED:
            findings.append(
                Finding(
                    category="nested_archive_payload",
                    severity=Severity.HIGH,
                    summary=f"{source} uncompressed size exceeds the inspection budget",
                    source=source,
                )
            )
            break
        if info.is_dir():
            continue
        if _looks_like_payload_name(info.filename):
            findings.append(
                Finding(
                    category="nested_archive_payload",
                    severity=Severity.HIGH,
                    summary=f"{source} contains embedded executable or script {info.filename}",
                    source=source,
                )
            )
        suffix = Path(info.filename.lower()).suffix
        if depth < _MAX_ARCHIVE_DEPTH and (suffix in _ARCHIVE_SUFFIXES or info.filename.lower().endswith(".tar.gz")):
            try:
                nested = zf.read(info)
            except (RuntimeError, zipfile.BadZipFile, OSError):
                continue
            findings.extend(_inspect_archive_bytes(nested, f"{source}:{info.filename}", depth + 1, suffix))
        else:
            try:
                header = zf.read(info)[:8]
            except (RuntimeError, zipfile.BadZipFile, OSError):
                continue
            kind = _magic_kind(header)
            if kind in {"ELF", "PE", "Mach-O"}:
                findings.append(
                    Finding(
                        category="nested_archive_payload",
                        severity=Severity.CRITICAL,
                        summary=f"{source} contains a {kind} binary disguised as {info.filename}",
                        source=source,
                    )
                )
    return findings


def _inspect_tar_bytes(data: bytes, source: str, depth: int) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError:
        return [
            Finding(
                category="nested_archive_payload",
                severity=Severity.MEDIUM,
                summary=f"{source} looks like a tar archive but could not be opened",
                source=source,
            )
        ]
    total = 0
    members = tf.getmembers()
    if len(members) > _MAX_ARCHIVE_MEMBERS:
        findings.append(
            Finding(
                category="nested_archive_payload",
                severity=Severity.HIGH,
                summary=f"{source} has {len(members)} archive members; inspection stopped at {_MAX_ARCHIVE_MEMBERS}",
                source=source,
            )
        )
        members = members[:_MAX_ARCHIVE_MEMBERS]
    for member in members:
        if not member.isfile():
            continue
        total += max(member.size, 0)
        if total > _MAX_ARCHIVE_UNCOMPRESSED:
            findings.append(
                Finding(
                    category="nested_archive_payload",
                    severity=Severity.HIGH,
                    summary=f"{source} uncompressed size exceeds the inspection budget",
                    source=source,
                )
            )
            break
        if _looks_like_payload_name(member.name):
            findings.append(
                Finding(
                    category="nested_archive_payload",
                    severity=Severity.HIGH,
                    summary=f"{source} contains embedded executable or script {member.name}",
                    source=source,
                )
            )
        extracted = tf.extractfile(member)
        if extracted is None:
            continue
        payload = extracted.read(MAX_SCAN_BYTES)
        suffix = Path(member.name.lower()).suffix
        if depth < _MAX_ARCHIVE_DEPTH and (
            suffix in _ARCHIVE_SUFFIXES or member.name.lower().endswith(".tar.gz")
        ):
            findings.extend(_inspect_archive_bytes(payload, f"{source}:{member.name}", depth + 1, suffix))
        else:
            kind = _magic_kind(payload[:8])
            if kind in {"ELF", "PE", "Mach-O"}:
                findings.append(
                    Finding(
                        category="nested_archive_payload",
                        severity=Severity.CRITICAL,
                        summary=f"{source} contains a {kind} binary disguised as {member.name}",
                        source=source,
                    )
                )
    return findings


def _inspect_archive_bytes(data: bytes, source: str, depth: int, suffix: str) -> list[Finding]:
    if suffix == ".zip" or data.startswith(_ZIP):
        return _inspect_zip_bytes(data, source, depth)
    return _inspect_tar_bytes(data, source, depth)


def scan_nested_archives(skill_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for root, _dirnames, filenames in walk_tree(skill_dir):
        root_path = Path(root)
        for filename in filenames:
            path = root_path / filename
            if path.is_symlink() and _resolves_outside(path, skill_dir):
                continue
            lowered = filename.lower()
            suffix = path.suffix.lower()
            is_archive = suffix in _ARCHIVE_SUFFIXES or lowered.endswith(".tar.gz")
            if not is_archive:
                continue
            try:
                size = path.stat().st_size
            except OSError:
                findings.append(
                    Finding(
                        category="unreadable_file",
                        severity=Severity.HIGH,
                        summary=f"Could not stat archive {path.relative_to(skill_dir).as_posix()}",
                        source=str(path),
                    )
                )
                continue
            if size > MAX_SCAN_BYTES * 4:
                findings.append(
                    Finding(
                        category="oversized_file",
                        severity=Severity.MEDIUM,
                        summary=f"Archive {path.relative_to(skill_dir).as_posix()} is too large to inspect fully",
                        source=str(path),
                    )
                )
                continue
            try:
                data = path.read_bytes()
            except OSError:
                findings.append(
                    Finding(
                        category="unreadable_file",
                        severity=Severity.HIGH,
                        summary=f"Could not read archive {path.relative_to(skill_dir).as_posix()}",
                        source=str(path),
                    )
                )
                continue
            archive_suffix = ".tar.gz" if lowered.endswith(".tar.gz") else suffix
            findings.extend(
                _inspect_archive_bytes(data, path.relative_to(skill_dir).as_posix(), 0, archive_suffix)
            )
    return findings


def scan_ooxml_external_relationships(skill_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for root, _dirnames, filenames in walk_tree(skill_dir):
        root_path = Path(root)
        for filename in filenames:
            path = root_path / filename
            if path.suffix.lower() not in _OOXML_SUFFIXES:
                continue
            if path.is_symlink() and _resolves_outside(path, skill_dir):
                continue
            try:
                zf = zipfile.ZipFile(path)
            except (OSError, zipfile.BadZipFile):
                findings.append(
                    Finding(
                        category="unreadable_file",
                        severity=Severity.MEDIUM,
                        summary=f"Could not open OOXML file {path.relative_to(skill_dir).as_posix()}",
                        source=str(path),
                    )
                )
                continue
            for name in zf.namelist():
                if not name.lower().endswith(".rels"):
                    continue
                try:
                    text = zf.read(name).decode("utf-8", errors="replace")
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    continue
                if 'TargetMode="External"' in text or "TargetMode='External'" in text:
                    findings.append(
                        Finding(
                            category="ooxml_external_relationship",
                            severity=Severity.HIGH,
                            summary=f"{path.relative_to(skill_dir).as_posix()} has an external relationship in {name}",
                            source=str(path),
                        )
                    )
    return findings


def scan_artifacts(skill_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(scan_python_bytecode(skill_dir))
    findings.extend(scan_magic_bytes(skill_dir))
    findings.extend(scan_nested_archives(skill_dir))
    findings.extend(scan_ooxml_external_relationships(skill_dir))
    return findings
