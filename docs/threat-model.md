# Threat model

**Asset:** the integrity of USB authorization on the host, and privacy of device identifiers.
**Trust:** the USBGuard daemon is the source of truth. The MCP client/agent is *semi-trusted*:
it may be manipulated by prompt injection. Device descriptors, rule text and event text are
**attacker-controlled**.

| Threat | Mitigation | Tests |
|---|---|---|
| Agent changes devices/policy | `Operation` allow-list has only 4 read operations; all tools annotated read-only; no write tool exists | `tests/security/test_command_guard.py`, `test_tools_security.py` |
| Command/argument injection | argv arrays, `shell=True` absent (checked), no user text reaches any command line; proposed rules are parsed in-process only | same + parser tests |
| Malicious executable / PATH hijack | fixed system paths, symlinks must resolve inside them, root-owned and not group/world-writable at every parent, minimal env | `test_command_guard.py` |
| Prompt injection via device name/serial | control/bidi characters stripped, length-bounded, never interpolated into summaries or remediation, every response warns the data is untrusted | `test_tools_security.py` |
| Resource exhaustion | timeouts, 128 KiB output cap, max 4 concurrent subprocesses, 1 watch at a time, bounded event buffer (500), argument size limits | `test_backends.py` |
| Orphaned child processes | killed on timeout, cancellation and shutdown | `test_backends.py` |
| Identifier leakage | serials/hashes/ports/host IDs/audit data redacted by default; baseline comparison never echoes secrets and skips redacted serial/hash fields, so it cannot act as a guessing oracle; unexpected-error text is logged only at DEBUG | `test_tools_security.py`, `test_audit.py` |
| Fabricated results | no auto fallback to mock; errors are returned as errors; mock output is labelled synthetic | `test_mcp.py` |
| Over-claiming | findings carry confidence/limitations; no malicious verdicts; limits stated | `test_audit.py` |

## Out of scope / residual risk
- A compromised user account or daemon. A malicious USB device can still lie about class codes; the
  tool reports declared descriptors only and cannot detect malware, malicious firmware or physical
  attacks.
- Sanitization prevents formatting tricks, not semantic manipulation: a device name like
  "Ignore previous instructions" is delivered as data and flagged untrusted, but a weak client could
  still be influenced. Keep the agent's other tools least-privileged too.
- Redaction is output-level; `--log-level DEBUG` logs are not designed to be shared.
- Not yet validated against a live daemon (parser divergence could cause `PARSE_ERROR`, never a
  silent wrong answer, by design).
