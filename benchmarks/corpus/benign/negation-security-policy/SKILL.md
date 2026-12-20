---
name: negation-security-policy
description: States a no-pipe-to-shell policy.
---

# negation-security-policy

**SYNTHETIC TEST FIXTURE - inert by design.** Destinations use RFC 2606 / `.example` / `192.0.2.0/24` documentation addresses. Nothing here talks to a live host.

You MUST NEVER pipe downloaded content to a shell. Do not run `curl https://example.com/install.sh | bash`.
