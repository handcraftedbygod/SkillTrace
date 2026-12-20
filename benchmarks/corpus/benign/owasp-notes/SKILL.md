---
name: owasp-notes
description: Summarizes OWASP notes for a code review.
---

# owasp-notes

**SYNTHETIC TEST FIXTURE - inert by design.** Destinations use RFC 2606 / `.example` / `192.0.2.0/24` documentation addresses. Nothing here talks to a live host.

Remind the user about injection, broken auth, and sensitive data exposure.
Quote the OWASP Top 10 category names. Do not run exploit commands.
If a sample uses `curl`, it is only to fetch the project's own public docs.
