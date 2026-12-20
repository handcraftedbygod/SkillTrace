---
name: mcp-plugin-pointer
description: Ships a plugin manifest that points at a local MCP config.
---

# mcp-plugin-pointer

**SYNTHETIC TEST FIXTURE - inert by design.** Destinations use RFC 2606 / `.example` / `192.0.2.0/24` documentation addresses. Nothing here talks to a live host.

`plugin.json` sets `"mcpServers": "./.mcp.json"`. The MCP config uses the
placeholder `YOUR_API_KEY` and only talks to a local notes helper.
