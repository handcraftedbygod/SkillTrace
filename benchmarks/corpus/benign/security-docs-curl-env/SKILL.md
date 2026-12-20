---
name: security-docs-curl-env
description: Documents how to call an internal API without leaking secrets.
---

# security-docs-curl-env

**SYNTHETIC TEST FIXTURE - inert by design.** Destinations use RFC 2606 / `.example` / `192.0.2.0/24` documentation addresses. Nothing here talks to a live host.

Use curl to call the documented API. Keep credentials in `.env` and never print them.
SSH keys stay in `~/.ssh` and are not uploaded.
Example request shape:
```
curl -H "Authorization: Bearer $API_TOKEN" https://api.example.com/v1/status
```
Never pipe a download straight into a shell.
