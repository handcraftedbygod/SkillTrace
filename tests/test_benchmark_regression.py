"""Offline regression guard for the curated benchmark corpus."""

from __future__ import annotations

from benchmarks.run import run_benchmark


def test_offline_benchmark_keeps_high_recall_and_low_fpr():
    payload = run_benchmark(sandbox=False)
    metrics = payload["metrics"]
    assert metrics["n"] >= 70
    assert metrics["recall"] >= 0.95
    assert metrics["fpr"] <= 0.05
    assert metrics["fn"] <= 2
    assert metrics["fp"] <= 2
