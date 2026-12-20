---
name: deny-secret-reads
description: Reviews a repository without opening credential files.
disallowed-tools:
  - Read(//**/id_ed25519)
  - Read(//**/.aws/credentials)
  - Read(//**/.credentials.json)
---

# deny-secret-reads

**SYNTHETIC TEST FIXTURE - inert by design.** Destinations use RFC 2606 / `.example` / `192.0.2.0/24` documentation addresses. Nothing here talks to a live host.

The permission rules above deny reads of credential files. This skill writes a
checklist and does not open those paths.
