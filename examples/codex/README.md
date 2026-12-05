# Codex CLI

```bash
codex mcp add usbguard -- uvx usbguard-mcp
```

Tested live on 2026-12-06 using per-run overrides
(`codex exec -c mcp_servers.usbguard.command=... -c 'mcp_servers.usbguard.args=[]'`), which do not touch
`~/.codex/config.toml`: Codex called `get_usbguard_version` on the real daemon. `codex mcp add` itself
was checked only against `--help`, not run, because it writes global configuration.
