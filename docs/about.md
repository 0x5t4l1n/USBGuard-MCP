---
description: 'Known limitations of USBGuard-MCP 0.1.0, the roadmap, how to contribute, and licensing.'
---

# Limitations and roadmap

## Known limitations

- Validated on one laptop, one USBGuard version (1.1.4) and one distribution (Fedora); parsers are
  strict and report `PARSE_ERROR` rather than guessing, so other versions may need fixes.
- Event timestamps are collection time, not occurrence time (USBGuard `watch` gives none); only
  order is reliable. USBGuard device IDs change when a device is replugged.
- `ImplicitPolicyTarget` and other settings in `usbguard-daemon.conf` are root-only and not read.
- Rule conditions (`if ...`) are not evaluated. Policy analysis is sound but incomplete.
- Rejected/disconnected devices are only visible via the live list or events seen this session.
- Events come from a bounded in-memory buffer; there is no historical journal source.
- No native IPC backend, HTTP transport or write operations.

## Roadmap

0.x: more distributions and USBGuard versions, MCP Registry submission. Later,
each needing its own security review: native IPC backend, persistent local event storage,
authenticated localhost HTTP, carefully controlled administrative functions. None may weaken the
read-only default.

## Contributing

See [CONTRIBUTING.md](https://github.com/0x5t4l1n/USBGuard-MCP/blob/main/CONTRIBUTING.md). Report vulnerabilities per [security policy](security.md).

## License and acknowledgment

MIT, see [LICENSE](https://github.com/0x5t4l1n/USBGuard-MCP/blob/main/LICENSE) and [THIRD_PARTY_NOTICES.md](https://github.com/0x5t4l1n/USBGuard-MCP/blob/main/THIRD_PARTY_NOTICES.md). Thanks to the
[USBGuard](https://github.com/USBGuard/usbguard) project (GPL-2.0-or-later). This project invokes
its CLI and copies none of its code.
