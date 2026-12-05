# Development

```bash
uv sync
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest --cov            # fails below 90% coverage
uv run python scripts/gen_tools_doc.py
uv run python scripts/smoke_stdio.py .venv/bin/usbguard-mcp
uv run pip-audit
```

The normal suite needs no USBGuard, root or hardware: parsing uses fixtures, subprocess behaviour
uses fake executables, MCP behaviour uses the in-memory and STDIO clients with the mock backend.

## Optional hardware validation (not run by CI, not yet performed)

The `hardware` pytest marker is reserved for opt-in tests against the real daemon. Safe procedure:

1. Have an administrator grant the read-only ACL from [permissions](permissions.md) to your user.
2. Run `uv run usbguard-mcp`, call `check_permissions` and `health_check`.
3. Compare `list_usb_devices` with `usbguard list-devices` by eye. Do not run any modifying command.
4. For events: call `collect_usb_events` and plug **one spare pen drive** into a port you do not
   depend on. Never test on the only keyboard or mouse; never change policy while testing.
5. Report any `PARSE_ERROR` with redacted output.

## Verification status
See the README table. Facts verified against upstream: rule language, default `equals` operator,
first-match-wins, IPC ACL privileges, `add-user` flags (man pages on Fedora, USBGuard 1.1.4), and
`watch` output (upstream `IPCSignalWatcher.cpp`). Not verified: behaviour on a live daemon,
other distributions, other USBGuard versions.

## MCP Registry (maintainers)
`server.json` describes the registry entry. Ownership is proven by the `mcp-name: io.github.0x5t4l1n/usbguard-mcp`
line in `README.md`, which PyPI publishes as the package description: **keep that line on its own line**, and
note a README change only reaches the registry check with the next PyPI release. To update the listing:
bump `version` in `server.json` and `pyproject.toml` together, publish to PyPI first, then
`mcp-publisher validate && mcp-publisher login github && mcp-publisher publish`.
The registry does not host packages and stores no credentials from this project.
