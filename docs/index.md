---
description: 'A read-only Model Context Protocol server that lets AI agents inspect USBGuard devices, audit policy and review USB events on Linux.'
---

# USBGuard-MCP

<p><img src="assets/banner.png" alt="USBGuard-MCP: secure, read-only USB security for AI agents" width="2172" height="724" style="width:100%;height:auto"></p>

USBGuard-MCP is an **independent, read-only** [MCP](https://modelcontextprotocol.io/) server that
lets AI agents inspect [USBGuard](https://usbguard.github.io/): list devices, analyze the
authorization policy, observe authorization events, and produce evidence-based security findings.
It is not affiliated with or endorsed by the USBGuard project.

> **Status: 0.1.0, first release.** Validated against a running USBGuard 1.1.4 daemon, a real USB
> flash drive and three MCP clients on one Fedora KDE laptop. Other distributions and USBGuard
> versions are untested. Full record: [validation record](validation.md).

## Why

USBGuard answers "may this device be used?" but its CLI output is text meant for humans. An agent
asked to "audit my USB policy" would otherwise have to run raw shell commands. USBGuard-MCP gives it
a narrow, typed, read-only interface instead: no arbitrary command execution, no write access,
structured results, and findings that state their evidence and limits.

## Key features

- **32 read-only tools**, 6 resources and 5 prompts ([reference](tools.md)).
- **Read-only by construction**: the backend can only run `usbguard --version`, `list-devices`,
  `list-rules` and `watch`. Nothing can authorize, block, reject, or edit policy.
- **Policy analysis that respects USBGuard semantics**: first-match-wins ordering, set operators
  (`equals` is the default), wildcards, and conditions. It reports duplicates, shadowed or
  conflicting rules and permissive rules only when set logic *proves* them, and states what it
  cannot evaluate.
- **Explainable heuristics**: every finding has evidence, severity, confidence, limitations and
  remediation. It never calls a device "malicious" and does not detect malware or firmware attacks.
- **Untrusted-metadata handling**: device names, serials and rule text are sanitized, kept out of
  finding prose, and flagged as untrusted in every response.
- **Privacy by default**: serials, hashes, ports, host identifiers and audit metadata are redacted.
  No telemetry; runs fully offline.
- **Explicit mock mode** with synthetic scenarios, so development needs no root or hardware.

## Architecture

```mermaid
flowchart TD
    A[MCP client] -->|STDIO| B[FastMCP server]
    B --> C[Tools / resources / prompts]
    C --> D[Input validation]
    D --> E[Services: devices, policy, audit, events]
    E --> F[Redaction layer]
    E --> G[Backend interface]
    G --> H[CLI backend<br/>command guard + bounded subprocess]
    G --> M[Mock backend<br/>explicit opt-in]
    H --> I[usbguard CLI] --> J[usbguard daemon<br/>source of truth]
```

Details: [architecture](architecture.md).

## Security model

Read-only, least privilege, no `sudo`, no `shell=True`, absolute root-owned executable path, minimal
environment, timeouts, output and concurrency limits, redaction on by default. See
[threat model](threat-model.md) and [permissions guide](permissions.md).

## Supported platforms

Linux only. Fedora is the development platform; Fedora, RHEL, CentOS Stream, Rocky, AlmaLinux,
Ubuntu, Debian, Arch and openSUSE are recognized and receive install hints. *Recognized* does not
mean *tested*: only Fedora has been exercised, and only up to the point of an inactive daemon.
USBGuard versions differ between distributions; this was developed against USBGuard 1.1.4.

## Requirements

Python 3.11+, USBGuard installed and its daemon running (not needed for `--mock`). USBGuard-MCP never
installs or configures USBGuard for you.
