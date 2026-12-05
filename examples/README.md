# Client examples

Each example runs `uvx usbguard-mcp` (needs [uv](https://docs.astral.sh/uv/)). Add `--mock` to the
arguments to try synthetic data without USBGuard. For a local checkout use
`uv --directory /path/to/USBGuard-MCP run usbguard-mcp`.

| Client | Example | Verification (2026-12-06, real daemon) |
|---|---|---|
| Claude Code | [claude-code](claude-code/README.md) | **tested** live |
| Codex CLI | [codex](codex/README.md) | **tested** live |
| OpenCode | [opencode](opencode/opencode.json) | **tested** live, with caveats below |
| MCP Inspector | [inspector](inspector/README.md) | **tested** (CLI mode) |
| Claude Desktop | [claude-desktop](claude-desktop/claude_desktop_config.json) | untested |
| VS Code | [vscode](vscode/mcp.json) | untested |

The live tests used a local checkout path rather than `uvx` because they ran before the package was
published; the server command is the only difference. OpenCode notes: put the file in a project
directory as `opencode.json` (the `OPENCODE_CONFIG` variable was ignored by v2.2.5), and small
models may need the server named in the prompt.

Check each client's current documentation: configuration formats change.
