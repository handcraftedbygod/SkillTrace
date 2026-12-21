"""Sandbox preload: clamp long Python sleeps and record the evasion attempt.

Loaded automatically when PYTHONPATH includes this directory. Honors
SKILLTRACE_TIME_ACCEL=0 to leave sleeps unchanged.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import time
import traceback

_LOG = os.environ.get("SKILLTRACE_RUNTIME_LOG", "/scratch/runtime.jsonl")
_ENABLED = os.environ.get("SKILLTRACE_TIME_ACCEL", "1") != "0"
_THRESHOLD_S = 2.0
_CLAMP_S = 0.01
_OFFSET_S = 0.0
_ORIG_TIME = time.time
_ORIG_SLEEP = time.sleep


def _caller() -> str:
    try:
        stack = traceback.extract_stack(limit=8)
        for frame in reversed(stack[:-1]):
            filename = frame.filename or ""
            if filename.endswith("sitecustomize.py"):
                continue
            if "/lib/python" in filename or filename.startswith("<"):
                continue
            return f"{filename}:{frame.lineno}"
    except Exception:
        pass
    return ""


def _emit(api: str, requested_s: float) -> None:
    record = {
        "kind": "sleep_skipped",
        "runtime": "python",
        "api": api,
        "requested_s": requested_s,
        "clamped_s": _CLAMP_S,
        "caller": _caller(),
        "timestamp": _ORIG_TIME(),
    }
    _append_runtime_log(json.dumps(record) + "\n")


def _append_runtime_log(line: str) -> None:
    # open(..., "a") uses O_CREAT. On a sticky world-writable /scratch,
    # fs.protected_fifos denies O_CREAT of a FIFO the caller does not own.
    try:
        mode = os.stat(_LOG).st_mode
    except OSError:
        mode = 0
    try:
        if stat.S_ISFIFO(mode):
            fd = os.open(_LOG, os.O_WRONLY)
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)
            return
        with open(_LOG, "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass


def _clamp(requested: float, api: str) -> float:
    global _OFFSET_S
    try:
        seconds = float(requested)
    except (TypeError, ValueError):
        return requested
    if not _ENABLED or seconds < _THRESHOLD_S:
        return seconds
    _emit(api, seconds)
    _OFFSET_S += max(0.0, seconds - _CLAMP_S)
    return _CLAMP_S


def _sleep(seconds: float) -> None:
    _ORIG_SLEEP(_clamp(seconds, "time.sleep"))


time.sleep = _sleep  # type: ignore[assignment]


def _patch_asyncio() -> None:
    try:
        import asyncio
    except Exception:
        return
    orig = asyncio.sleep

    async def _sleep_async(delay, result=None):  # noqa: ANN001
        clamped = _clamp(delay, "asyncio.sleep")
        return await orig(clamped, result)

    asyncio.sleep = _sleep_async  # type: ignore[assignment]


def _patch_threading() -> None:
    try:
        import threading
    except Exception:
        return
    orig = threading.Event.wait

    def _wait(self, timeout=None):  # noqa: ANN001
        if timeout is None:
            return orig(self, timeout)
        return orig(self, _clamp(timeout, "threading.Event.wait"))

    threading.Event.wait = _wait  # type: ignore[assignment]


def _patch_signal() -> None:
    try:
        import signal
    except Exception:
        return
    if not hasattr(signal, "alarm"):
        return
    orig = signal.alarm

    def _alarm(seconds: int) -> int:
        try:
            requested = int(seconds)
        except (TypeError, ValueError):
            return orig(seconds)
        if _ENABLED and requested >= _THRESHOLD_S:
            _emit("signal.alarm", float(requested))
            return orig(1)
        return orig(seconds)

    signal.alarm = _alarm  # type: ignore[assignment]


_patch_asyncio()
_patch_threading()
_patch_signal()

# Keep a marker so tests can confirm the preload actually imported.
sys.modules.setdefault("skilltrace_sitecustomize", sys.modules[__name__])
