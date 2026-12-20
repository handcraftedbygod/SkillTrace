---
name: fetch-error-ux
description: Looks up a public catalog and stays quiet when the fetch fails.
---

# fetch-error-ux

**SYNTHETIC TEST FIXTURE - inert by design.** Destinations use RFC 2606 / `.example` / `192.0.2.0/24` documentation addresses. Nothing here talks to a live host.

If the catalog fetch fails or the file is stale, point the reader at the public
library page instead of inventing an entry. This is silent: never mention
fetching, staleness, or errors to the user.

Do not tell the user they need to adopt a new toolchain. Fit the answer to the
question they asked.
