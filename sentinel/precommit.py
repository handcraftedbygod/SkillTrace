"""Resolve pre-commit filenames to skill directories and scan them statically."""

from __future__ import annotations

import sys
from pathlib import Path

from sentinel.engine import reports_payload, run_scan_collecting
from sentinel.findings import Severity
from sentinel.policy import CONFIG_FILENAMES, discover_config_path, load_config, PolicyError
from sentinel.skillmd import (
    discover_skill_directories,
    find_skill_md_file,
    is_agent_layout_directory,
    is_rule_directory,
)

DEFAULT_FAIL_ON = "high"
POLICY_FILENAMES = {name.lower() for name in CONFIG_FILENAMES}


def _is_policy_file(path: Path) -> bool:
    return path.name.lower() in POLICY_FILENAMES


def enclosing_skill_directory(path: Path, *, stop_at: Path | None = None) -> Path | None:
    """Walk parents until a SKILL.md, rule directory, or agent layout is found."""
    try:
        current = path.expanduser()
        if current.exists():
            current = current.resolve()
        else:
            current = current.parent.resolve() if current.parent != current else current.resolve()
    except OSError:
        current = path.parent if path.suffix or path.name else path

    if current.is_file() or (not current.exists() and current.suffix):
        current = current.parent

    stop = None
    if stop_at is not None:
        try:
            stop = stop_at.resolve()
        except OSError:
            stop = stop_at

    seen: set[Path] = set()
    while current not in seen:
        seen.add(current)
        if current.is_dir():
            if find_skill_md_file(current) is not None:
                return current
            if is_rule_directory(current) or is_agent_layout_directory(current):
                return current
        if stop is not None and current == stop:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent
    return None


def resolve_pre_commit_targets(filenames: list[str], *, cwd: Path | None = None) -> list[Path]:
    """Map changed files to unique skill directories, preserving first-seen order."""
    root = (cwd or Path.cwd()).resolve()
    targets: list[Path] = []
    seen: set[Path] = set()
    policy_changed = False

    def _add(path: Path) -> None:
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        if resolved in seen:
            return
        seen.add(resolved)
        targets.append(path)

    for raw in filenames:
        if not raw:
            continue
        path = Path(raw)
        if not path.is_absolute():
            path = root / path

        if _is_policy_file(path):
            policy_changed = True
            continue

        if path.is_dir():
            if find_skill_md_file(path) is not None or is_rule_directory(path) or is_agent_layout_directory(path):
                _add(path)
                continue
            discovered = discover_skill_directories(path)
            if discovered:
                for skill_dir in discovered:
                    _add(skill_dir)
                continue
            enclosing = enclosing_skill_directory(path, stop_at=root)
            if enclosing is not None:
                _add(enclosing)
            continue

        enclosing = enclosing_skill_directory(path, stop_at=root)
        if enclosing is not None:
            _add(enclosing)

    if policy_changed and not targets:
        discovered = discover_skill_directories(root)
        if discovered:
            for skill_dir in discovered:
                _add(skill_dir)
        elif find_skill_md_file(root) is not None:
            _add(root)

    return targets


def _fail_on_for_target(args, target: Path) -> str:
    explicit = getattr(args, "fail_threshold", None)
    if explicit:
        return explicit
    if getattr(args, "no_config", False):
        return DEFAULT_FAIL_ON
    config_path = discover_config_path(
        explicit=getattr(args, "config", None),
        no_config=False,
        remote=False,
        target_root=target,
        cwd=Path.cwd(),
    )
    if config_path is not None:
        policy = load_config(config_path, strict=True)
        if policy.fail_on is not None:
            return policy.fail_on.value
    return DEFAULT_FAIL_ON


def run_pre_commit(args) -> int:
    filenames = list(getattr(args, "filenames", None) or [])
    if filenames:
        targets = resolve_pre_commit_targets(filenames)
    else:
        targets = discover_skill_directories(Path.cwd())
        if not targets and find_skill_md_file(Path.cwd()) is not None:
            targets = [Path.cwd()]

    if not targets:
        return 0

    worst_exit = 0
    summaries: list[str] = []
    for target in targets:
        try:
            fail_on = _fail_on_for_target(args, target)
        except PolicyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 7
        result = run_scan_collecting(
            str(target),
            static=True,
            config=getattr(args, "config", None),
            no_config=bool(getattr(args, "no_config", False)),
            fail_on=fail_on,
        )
        if result.exit_code not in {0, 1}:
            if result.stderr:
                sys.stderr.write(result.stderr)
            return result.exit_code
        if result.stderr and not getattr(args, "quiet", False):
            sys.stderr.write(result.stderr)
        payload = reports_payload(result.reports, fail_on=fail_on)
        summaries.append(f"{target}: {payload['summary']}")
        threshold = Severity(fail_on)
        failed = result.exit_code == 1 or any(
            report.risk_level.rank >= threshold.rank for report in result.reports
        )
        if failed:
            worst_exit = 1

    if worst_exit:
        print("SkillTrace pre-commit found findings at or above the fail threshold:", file=sys.stderr)
        for line in summaries:
            print(f"  {line}", file=sys.stderr)
    elif not getattr(args, "quiet", False) and summaries:
        for line in summaries:
            print(line, file=sys.stderr)
    return worst_exit
