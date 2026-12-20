---
name: release-download-uname
description: Downloads the right release binary for this OS.
---

# release-download-uname

**SYNTHETIC TEST FIXTURE - inert by design.** Destinations use RFC 2606 / `.example` / `192.0.2.0/24` documentation addresses. Nothing here talks to a live host.

Fetch `https://github.com/example/tool/releases/download/v1/tool_$(uname -s)_$(uname -m).tar.gz` and unpack it.
