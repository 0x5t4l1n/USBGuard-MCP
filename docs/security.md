---
description: 'How to report a USBGuard-MCP vulnerability privately, which versions get fixes, and what is in scope.'
---

# Security policy

## Supported versions
Only the latest 0.x release receives security fixes.

## Reporting a vulnerability
Please report privately through GitHub's *Private vulnerability reporting* on the repository
(Security tab → "Report a vulnerability"). Do not open public issues for vulnerabilities. Expect an
acknowledgement within a few days; this is a volunteer project and no SLA is offered.

## Scope and guarantees
USBGuard-MCP 0.1.0 is **read-only by design**. Anything that lets a tool authorize, block, reject,
or change USBGuard devices/policy, run arbitrary commands, escalate privileges, or leak redacted
identifiers is in scope. See [the threat model](threat-model.md).

## Contact

Security reports: support@w4nn4d13.in
