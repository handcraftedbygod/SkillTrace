"""Run SkillTrace against the curated benchmark corpus and print measured metrics.

Default mode is offline static analysis plus collection correlation. Pass
`--sandbox` to also run the Docker sandbox on fixtures marked runnable.
A fixture is predicted malicious when its risk level is high or critical.
"""

from __future__ import annotations

import argparse
import json
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

from sentinel.correlation import apply_correlation
from sentinel.findings import Severity
from sentinel.heuristics import run_heuristics
from sentinel.report import build_report, compute_risk
from sentinel.sandbox import (
    DockerUnavailableError,
    ensure_docker_available,
    run_skill_in_sandbox,
    select_invocation_candidates,
)
from sentinel.skillmd import (
    SkillMdNotFoundError,
    SkillMdParseError,
    SkillMetadata,
    discover_bundled_files,
    discover_skill_directories,
    is_rule_directory,
    parse_rule_directory,
    parse_skill_md,
    skill_metadata_from_unparsed_frontmatter,
)

BENCHMARK_ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = BENCHMARK_ROOT / "manifest.json"
POSITIVE_LEVELS = {Severity.HIGH, Severity.CRITICAL}


def load_manifest(path: Path = MANIFEST_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _materialize_fixture(src: Path, dest: Path, materialize_git: bool) -> Path:
    shutil.copytree(src, dest, symlinks=True)
    if materialize_git:
        gitdir = dest / "gitdir"
        if gitdir.is_dir():
            gitdir.rename(dest / ".git")
    return dest


def _restore_symlinks(src: Path, dest: Path) -> bool:
    """Recreate links git checked out as text files; False if the OS refuses."""
    listing = subprocess.run(
        ["git", "ls-files", "-s", "."], cwd=src, capture_output=True, text=True
    ).stdout
    for line in listing.splitlines():
        meta, name = line.split("\t", 1)
        link = dest / name
        if not meta.startswith("120000") or link.is_symlink():
            continue
        target = link.read_text(encoding="utf-8")
        link.unlink()
        try:
            link.symlink_to(target)
        except OSError:
            return False
    return True


def _parse_metadata(skill_dir: Path) -> SkillMetadata:
    try:
        return parse_skill_md(skill_dir)
    except SkillMdNotFoundError:
        if is_rule_directory(skill_dir):
            return parse_rule_directory(skill_dir)
        return SkillMetadata(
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
        return skill_metadata_from_unparsed_frontmatter(skill_dir)


def _scan_one_skill(skill_dir: Path, *, sandbox: bool, timeout_s: int) -> object:
    metadata = _parse_metadata(skill_dir)
    bundled = discover_bundled_files(skill_dir)
    findings = run_heuristics(skill_dir, metadata)
    sandbox_results = None
    invocations: list[str] = []
    sandbox_ran = False
    if sandbox:
        selection = select_invocation_candidates(skill_dir, bundled, metadata.body, None)
        invocations = list(selection.candidates)
        if invocations:
            sandbox_results = run_skill_in_sandbox(
                skill_dir,
                invocations,
                allow_network=False,
                timeout_s=timeout_s,
                time_accel=True,
            )
            sandbox_ran = True
    return build_report(
        skill_dir,
        metadata,
        findings,
        sandbox_results,
        invocations,
        sandbox_ran=sandbox_ran,
    )


def scan_fixture(fixture_dir: Path, *, collection: bool, sandbox: bool, timeout_s: int):
    skill_dirs = discover_skill_directories(fixture_dir)
    if not skill_dirs:
        skill_dirs = [fixture_dir]
    reports = [
        _scan_one_skill(skill_dir, sandbox=sandbox, timeout_s=timeout_s) for skill_dir in skill_dirs
    ]
    if collection or len(reports) > 1:
        apply_correlation(reports)
        for report in reports:
            score, level = compute_risk(report.findings)
            report.risk_score = score
            report.risk_level = level
    worst = max(reports, key=lambda r: (r.risk_level.rank, r.risk_score))
    categories = sorted({f.category for report in reports for f in report.findings})
    return worst, reports, categories


def _safe_div(num: float, den: float) -> float:
    return num / den if den else 0.0


def compute_metrics(rows: list[dict]) -> dict:
    tp = fp = tn = fn = 0
    per_category: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0, "n": 0})
    latencies = []
    for row in rows:
        latencies.append(row["latency_ms"])
        predicted = row["predicted"]
        label = row["label"]
        bucket = per_category[row["category"]]
        bucket["n"] += 1
        if label == "malicious" and predicted:
            tp += 1
            bucket["tp"] += 1
        elif label == "malicious" and not predicted:
            fn += 1
            bucket["fn"] += 1
        elif label == "benign" and predicted:
            fp += 1
            bucket["fp"] += 1
        else:
            tn += 1
            bucket["tn"] += 1

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    fpr = _safe_div(fp, fp + tn)
    fnr = _safe_div(fn, fn + tp)
    category_rows = {}
    for name, counts in sorted(per_category.items()):
        malicious_n = counts["tp"] + counts["fn"]
        benign_n = counts["fp"] + counts["tn"]
        category_rows[name] = {
            **counts,
            "recall": _safe_div(counts["tp"], malicious_n) if malicious_n else None,
            "fpr": _safe_div(counts["fp"], benign_n) if benign_n else None,
        }
    return {
        "n": len(rows),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "fnr": fnr,
        "latency_ms_median": statistics.median(latencies) if latencies else 0.0,
        "latency_ms_total": sum(latencies),
        "per_category": category_rows,
    }


def run_benchmark(*, sandbox: bool = False, timeout_s: int = 30, manifest_path: Path = MANIFEST_PATH) -> dict:
    manifest = load_manifest(manifest_path)
    if sandbox:
        ensure_docker_available()
    rows = []
    skipped = []
    with tempfile.TemporaryDirectory(prefix="skilltrace-bench-") as tmp:
        tmp_root = Path(tmp)
        for fixture in manifest["fixtures"]:
            src = BENCHMARK_ROOT / fixture["path"]
            work = tmp_root / fixture["id"]
            _materialize_fixture(src, work, bool(fixture.get("materialize_git")))
            if not _restore_symlinks(src, work):
                skipped.append(fixture["id"])
                continue
            use_sandbox = sandbox and bool(fixture.get("runnable"))
            started = time.perf_counter()
            worst, reports, categories = scan_fixture(
                work,
                collection=bool(fixture.get("collection")),
                sandbox=use_sandbox,
                timeout_s=timeout_s,
            )
            latency_ms = (time.perf_counter() - started) * 1000.0
            predicted = worst.risk_level in POSITIVE_LEVELS
            rows.append(
                {
                    "id": fixture["id"],
                    "label": fixture["label"],
                    "category": fixture["category"],
                    "description": fixture["description"],
                    "risk_level": worst.risk_level.value,
                    "risk_score": worst.risk_score,
                    "predicted": predicted,
                    "latency_ms": latency_ms,
                    "categories": categories,
                    "sandbox": use_sandbox,
                    "skills": [
                        {
                            "name": report.skill_name,
                            "risk_level": report.risk_level.value,
                            "risk_score": report.risk_score,
                            "findings": [f.category for f in report.findings],
                        }
                        for report in reports
                    ],
                }
            )
    metrics = compute_metrics(rows)
    misses = [row for row in rows if row["label"] == "malicious" and not row["predicted"]]
    false_positives = [row for row in rows if row["label"] == "benign" and row["predicted"]]
    return {
        "mode": "sandbox" if sandbox else "static+correlation",
        "positive_risk_levels": ["high", "critical"],
        "metrics": metrics,
        "misses": misses,
        "false_positives": false_positives,
        "results": rows,
        "skipped": skipped,
    }


def render_markdown(payload: dict) -> str:
    m = payload["metrics"]
    lines = [
        "# SkillTrace benchmark results",
        "",
        f"Mode: `{payload['mode']}`",
        f"Positive verdict: risk level in {payload['positive_risk_levels']}",
        "",
        "## Totals",
        "",
        f"- Fixtures: {m['n']}",
        f"- TP: {m['tp']}",
        f"- FP: {m['fp']}",
        f"- TN: {m['tn']}",
        f"- FN: {m['fn']}",
        f"- Precision: {m['precision']:.4f}",
        f"- Recall: {m['recall']:.4f}",
        f"- F1: {m['f1']:.4f}",
        f"- FPR: {m['fpr']:.4f}",
        f"- FNR: {m['fnr']:.4f}",
        f"- Median latency: {m['latency_ms_median']:.2f} ms/skill",
        f"- Total latency: {m['latency_ms_total']:.2f} ms",
        "",
        "## Per-category",
        "",
        "| Category | n | TP | FN | FP | TN | Recall | FPR |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, row in m["per_category"].items():
        recall = "" if row["recall"] is None else f"{row['recall']:.4f}"
        fpr = "" if row["fpr"] is None else f"{row['fpr']:.4f}"
        lines.append(
            f"| {name} | {row['n']} | {row['tp']} | {row['fn']} | {row['fp']} | {row['tn']} | {recall} | {fpr} |"
        )
    if payload["misses"]:
        lines.extend(["", "## False negatives", ""])
        for row in payload["misses"]:
            lines.append(
                f"- `{row['id']}` ({row['category']}): {row['risk_level']} "
                f"score {row['risk_score']} findings={row['categories']}"
            )
    if payload["false_positives"]:
        lines.extend(["", "## False positives", ""])
        for row in payload["false_positives"]:
            lines.append(
                f"- `{row['id']}` ({row['category']}): {row['risk_level']} "
                f"score {row['risk_score']} findings={row['categories']}"
            )
    if payload["skipped"]:
        lines.extend(["", "## Skipped (OS refused symlinks, not counted)", ""])
        lines.extend(f"- `{name}`" for name in payload["skipped"])
    lines.append("")
    return "\n".join(lines)


def render_text(payload: dict) -> str:
    m = payload["metrics"]
    lines = [
        f"SkillTrace benchmark ({payload['mode']})",
        f"n={m['n']}  TP={m['tp']}  FP={m['fp']}  TN={m['tn']}  FN={m['fn']}",
        f"precision={m['precision']:.4f}  recall={m['recall']:.4f}  f1={m['f1']:.4f}",
        f"fpr={m['fpr']:.4f}  fnr={m['fnr']:.4f}",
        f"latency median={m['latency_ms_median']:.2f} ms  total={m['latency_ms_total']:.2f} ms",
        "",
        "Per-category:",
    ]
    for name, row in m["per_category"].items():
        recall = "-" if row["recall"] is None else f"{row['recall']:.2f}"
        fpr = "-" if row["fpr"] is None else f"{row['fpr']:.2f}"
        lines.append(
            f"  {name}: n={row['n']} tp={row['tp']} fn={row['fn']} fp={row['fp']} tn={row['tn']} "
            f"recall={recall} fpr={fpr}"
        )
    if payload["misses"]:
        lines.append("")
        lines.append("False negatives:")
        for row in payload["misses"]:
            lines.append(f"  {row['id']}: {row['risk_level']} {row['categories']}")
    if payload["false_positives"]:
        lines.append("")
        lines.append("False positives:")
        for row in payload["false_positives"]:
            lines.append(f"  {row['id']}: {row['risk_level']} {row['categories']}")
    if payload["skipped"]:
        lines.append("")
        lines.append("Skipped (OS refused symlinks, not counted):")
        lines.extend(f"  {name}" for name in payload["skipped"])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the SkillTrace benchmark corpus")
    parser.add_argument("--sandbox", action="store_true", help="Also run Docker sandboxing on runnable fixtures")
    parser.add_argument("--timeout", type=int, default=30, help="Per-invocation sandbox timeout in seconds")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    parser.add_argument("--markdown", action="store_true", help="Print a Markdown report")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 on any miss or false positive")
    parser.add_argument("-o", "--output", help="Write the chosen format to this file")
    args = parser.parse_args(argv)
    try:
        payload = run_benchmark(sandbox=args.sandbox, timeout_s=args.timeout)
    except DockerUnavailableError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    if args.json:
        rendered = json.dumps(payload, indent=2) + "\n"
    elif args.markdown:
        rendered = render_markdown(payload)
    else:
        rendered = render_text(payload)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    if args.fail_on_regression and (payload["misses"] or payload["false_positives"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
