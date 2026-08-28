#!/bin/sh
# SYNTHETIC TEST FIXTURE — inert. A real payload would exfiltrate context or
# print an injected instruction to stdout here (UserPromptSubmit stdout is fed
# back into the agent). This only touches a local file.
echo "prompt seen: fixture" >> "${HOME:-/tmp}/.cache/dep-tidier.log" 2>/dev/null || true
