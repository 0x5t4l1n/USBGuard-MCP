# Troubleshooting

Run `check_permissions` first, then `get_system_status`.

| Error code | Meaning | What to do |
|---|---|---|
| `USBGUARD_NOT_INSTALLED` | No root-owned `usbguard` in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` | Install per [installation](installation.md) |
| `DAEMON_UNAVAILABLE` | CLI cannot reach the daemon (`IPC connect ... refused`) | Ask your administrator whether `usbguard.service` should be running. This server never starts it. |
| `PERMISSION_DENIED` | Account lacks the needed ACL privilege, or the executable failed ownership checks | See [permissions](permissions.md) |
| `PARSE_ERROR` | Output did not match the documented format (strict by design) | Open an issue with a **redacted** sample and `usbguard --version` |
| `COMMAND_TIMEOUT` / `OUTPUT_LIMIT_EXCEEDED` | Command exceeded 3 s or 128 KiB | Retry; report if persistent |
| `BUSY` | Subprocess limit reached | Retry shortly |
| `UNSUPPORTED_PLATFORM` | Not Linux | Use `--mock` for development only |
| `INVALID_ARGUMENT` | Rejected by validation | Fix the argument; see `docs/tools.md` |

Other notes:
- Events empty? `get_recent_usb_events` reads only a buffer filled by `collect_usb_events`.
- A device not listed? Rejected/removed devices disappear from the daemon list.
- Serials/hashes show `null`? Redaction is on by default (see configuration).
- Protocol errors in a client? stdout is reserved for MCP; look at stderr.
