# Architecture

```text
MCP client ─STDIO─▶ FastMCP ─▶ tools/resources/prompts ─▶ validation ─▶ services ─▶ redaction
                                                             │
                                                        Backend (protocol)
                                              ┌──────────────┴──────────────┐
                                        CLI backend                    Mock backend
                                  command_guard + bounded subprocess   (explicit opt-in)
                                              │
                                        usbguard CLI ─▶ usbguard daemon (source of truth)
```

| Layer | Modules | Responsibility |
|---|---|---|
| Entry | `cli.py`, `server.py` | STDIO only, stdout = protocol, stderr = logs |
| MCP surface | `tools/`, `resources.py`, `prompts.py` | Typed inputs, annotations, uniform envelope (`tools/_common.py`) |
| Validation | `security/validation.py` | Re-validates every user-controlled argument |
| Services | `services/` | Pure logic: device, policy, audit (heuristics), events, system diagnostics |
| Parsing | `parsers/` | USBGuard rule/device/event text → Pydantic models; strict, raises `PARSE_ERROR` |
| Redaction | `security/redaction.py` | Sanitizes untrusted text; hides identifiers by default |
| Backends | `backends/` | `Operation` enum is the complete command allow-list |
| Execution | `security/command_guard.py`, `backends/cli.py` | Path resolution/ownership checks; bounded async subprocess |

Design choices:
- Services are pure functions over parsed models, so they are testable without USBGuard.
- `parsers/rules.py` handles both `list-devices` and `list-rules` (USBGuard prints both as rules);
  there is no separate device parser.
- The CLI backend is the only real backend. A native IPC backend is future work; it would need its
  own security design.
- Errors are values: `IntegrationError(code)` becomes `{"success": false, "error": {...}}`.
  Unexpected exceptions become `INTERNAL_ERROR` with details only in the stderr log.
