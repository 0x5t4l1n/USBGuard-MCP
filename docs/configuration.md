# Configuration

All settings are optional environment variables (see `.env.example`); the CLI flag `--mock`
overrides the backend.

| Variable | Default | Meaning |
|---|---|---|
| `USBGUARD_MCP_BACKEND` | `cli` | `cli` = real USBGuard, `mock` = synthetic data. Never chosen automatically. |
| `USBGUARD_MCP_SCENARIO` | `normal` | Mock scenario: `normal`, `empty`, `malformed`, `disconnected`, `unavailable`, `denied`, `variations`. |
| `USBGUARD_MCP_REDACT_SERIALS` | `true` | Hide device serial numbers (and `serial` in rules). |
| `USBGUARD_MCP_REDACT_HASHES` | `true` | Hide device and parent hashes. |
| `USBGUARD_MCP_REDACT_PORTS` | `true` | Hide physical port (`via-port`). |
| `USBGUARD_MCP_REDACT_HOST_IDS` | `true` | Hide host-specific identifiers (connect type, parent hash). |
| `USBGUARD_MCP_REDACT_AUDIT` | `true` | Hide rule IDs in events, rule `label` and `if` conditions. |

Invalid values stop the server at startup with a clear message. Logs go to stderr
(`--log-level DEBUG|INFO|WARNING|ERROR`). Because redaction applies to output, secrets used for
comparison (serial/hash in `detect_identity_changes`) are compared internally and never echoed.

Vendor ID, product ID, USBGuard device ID and interface triples are **not** redacted: they are
needed for analysis and are not unique to one unit.

## Mock scenarios

Every mock response carries `"synthetic": true` and a warning. Scenarios: authorized storage, blocked
device, keyboard, mouse, internal camera, Bluetooth, composite device, missing serial, unusual
combination (`normal`); `empty`; `malformed`; `disconnected` (a device disappears); `unavailable`
(daemon down); `denied` (no permission); `variations` (tab/CRLF formatting).
