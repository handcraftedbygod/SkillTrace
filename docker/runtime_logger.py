"""Root-owned collector for sandbox runtime telemetry.

The traced skill used to append /scratch/runtime.jsonl itself, which also let
it truncate the file and hide clamped sleeps. Preloads now append to a FIFO;
this logger copies those lines into a root-owned log.
"""

from __future__ import annotations

import os

FIFO_PATH = os.environ.get("SKILLTRACE_RUNTIME_FIFO", "/scratch/runtime.pipe")
LOG_PATH = os.environ.get("SKILLTRACE_RUNTIME_LOG", "/scratch/runtime.jsonl")


def main() -> None:
    # Each preload append opens and closes the FIFO, so reopen after EOF
    # instead of exiting when the first writer goes away.
    while True:
        with open(FIFO_PATH, "r", encoding="utf-8", errors="replace") as fifo:
            for line in fifo:
                with open(LOG_PATH, "a", encoding="utf-8") as log:
                    log.write(line if line.endswith("\n") else line + "\n")


if __name__ == "__main__":
    main()
