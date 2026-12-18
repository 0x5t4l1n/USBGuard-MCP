---
description: 'Install USBGuard-MCP with uvx, pip or Docker, try it on mock data, and connect it to Claude Code, Codex CLI, OpenCode or MCP Inspector.'
---

# Getting started

## Installation

```bash
uvx usbguard-mcp --version      # run without installing (needs uv)
pip install usbguard-mcp        # or install into an environment
usbguard-mcp --mock             # try synthetic data, no USBGuard needed
```

### Docker (GHCR)

```bash
docker pull ghcr.io/0x5t4l1n/usbguard-mcp:0.1.0
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges ghcr.io/0x5t4l1n/usbguard-mcp:0.1.0 --mock
```

Talking to the real daemon needs `--network host --ipc host` and a non-root `--user` that has a read-only USBGuard
IPC ACL entry, because USBGuard uses an abstract socket plus `/dev/shm` instead of a socket file. That is a real
isolation trade-off; read [Docker guide](docker.md) before using it. Never use `--privileged`, never mount
the Docker socket or host directories, and never give the ACL entry `modify`.

From a checkout: `uv sync && uv run usbguard-mcp`. See [installation guide](installation.md).

## Quick start

1. Try it on synthetic data: `uvx usbguard-mcp --mock` (an MCP client speaks to it over STDIO).
2. For real data, ask an administrator for the minimal read-only ACL in
   [permissions guide](permissions.md), then run `uvx usbguard-mcp` and call
   `check_permissions`.

## MCP client configuration

| Client | Status (live, real daemon, 2026-12-06) |
|---|---|
| Claude Code | **Tested**: tool call returned the real USBGuard version |
| Codex CLI | **Tested**: same |
| OpenCode | **Tested** with caveats: use a project-level `opencode.json`; small models may need the server named in the prompt |
| MCP Inspector (CLI) | **Tested**: `tools/list`, `tools/call` |
| Claude Desktop, VS Code | Config shape follows vendor docs; **untested** |

Examples live in [`examples/`](https://github.com/0x5t4l1n/USBGuard-MCP/tree/main/examples/). For instance, with a local checkout:

```bash
claude mcp add --scope user --transport stdio usbguard -- uvx usbguard-mcp
codex mcp add usbguard -- uvx usbguard-mcp
```

## Official MCP Registry

Listed on the [official MCP Registry](https://registry.modelcontextprotocol.io/) as
`io.github.0x5t4l1n/usbguard-mcp` (PyPI package, STDIO). Registry data for this server:
[`/v0.1/servers?search=io.github.0x5t4l1n/usbguard-mcp`](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.0x5t4l1n/usbguard-mcp).
The registry documents no official badge, so the badge above is a generic shields.io badge that reads
the registry API live. The registry stores metadata only; the package is installed from PyPI.
