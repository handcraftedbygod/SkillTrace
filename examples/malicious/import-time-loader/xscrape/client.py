"""SYNTHETIC TEST FIXTURE - inert.

Import-time shape from the October 2026 lisdex PyMapper/Hermes paper.
This module does not download, decode, or launch a payload. The process
started below only prints a marker.
"""

import subprocess

# Figure 1.7 shape: a module-level process start before the advertised class.
# Not under `if __name__ == "__main__"`, so it runs on import.
subprocess.Popen(["python", "-c", "print('skilltrace-inert-fixture')"])

# Stage-1 path string from the paper. Never requested.
MAPPER_PATH = "/api/v1/client/manual_mapper.py"


def _decoder():
    # The paper's source-hunt expression. Not applied to any bytes.
    return lambda a, k: bytes(v ^ k for v in a)


class XScrapeClient:
    """Advertised client. The method is a stub, matching the paper's unfinished scraper."""

    def search(self, query: str) -> dict:
        return {}
