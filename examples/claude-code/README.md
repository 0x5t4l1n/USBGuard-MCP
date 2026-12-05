# Claude Code

```bash
claude mcp add --scope user --transport stdio usbguard -- uvx usbguard-mcp
# synthetic data first:
claude mcp add --scope user --transport stdio usbguard-demo -- uvx usbguard-mcp --mock
```

Tested live on 2026-12-06 with a temporary `--mcp-config` file: Claude Code called
`get_usbguard_version` on the real daemon and returned the real version. The `mcp add` flags were
checked against `claude mcp add --help`; the `add` command itself was only run against a throwaway
project directory.
