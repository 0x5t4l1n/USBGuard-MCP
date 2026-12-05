# MCP Inspector

```bash
npx @modelcontextprotocol/inspector --cli uvx usbguard-mcp --mock --method tools/list
npx @modelcontextprotocol/inspector --cli uvx usbguard-mcp --mock \
  --method tools/call --tool-name list_blocked_devices
```

Tested on 2026-12-06 (against a local checkout binary): `tools/list` returned 32 tools and `tools/call`
returned the synthetic blocked device. Drop `--cli` for the interactive UI (not tested).
