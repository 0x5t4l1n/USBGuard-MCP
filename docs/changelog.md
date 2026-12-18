---
description: 'Release history for USBGuard-MCP, following Keep a Changelog and Semantic Versioning.'
---

# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Container image `ghcr.io/0x5t4l1n/usbguard-mcp` (Dockerfile, `docker-publish.yml`, `docs/docker.md`, CI image
  build, test and Trivy scan). Real-daemon access needs host network and IPC namespaces; see the docs.
- `scripts/smoke_live.py`; `scripts/smoke_stdio.py` accepts a custom command.
- `server.json` and listing on the official MCP Registry as `io.github.0x5t4l1n/usbguard-mcp`
  (metadata only; the PyPI 0.1.0 package is unchanged).

## [0.1.0] - 2026-12-06

Initial, read-only release.

### Added
- 32 read-only MCP tools (system, devices, policy, security, monitoring), 6 resources, 5 prompts.
- STDIO transport; protocol on stdout, logs on stderr, no banner.
- `usbguard` CLI backend limited to `--version`, `list-devices`, `list-rules`, `watch`.
- Explicit synthetic mock backend with 7 scenarios (`--mock`).
- Policy analysis honouring first-match-wins ordering and USBGuard set operators.
- Deterministic, explainable heuristics with evidence, severity, confidence and limitations.
- Privacy-preserving redaction (serials, hashes, ports, host IDs, audit metadata) on by default.

### Validated
- Real USBGuard 1.1.4 daemon, a real USB flash drive and Claude Code, Codex and OpenCode on one
  Fedora KDE laptop; least-privilege IPC (`Devices=list,listen`, `Policy=list`) as a non-wheel user.
  Details: docs/validation.md.

### Fixed during validation
- Duplicate `with-interface` entries from the real daemon are deduplicated.
- Firmware-update/vendor-specific interfaces no longer make a device "composite".
- Event field renamed `collected_at` (USBGuard provides no event timestamps).
- `detect_identity_changes` skips redacted serial/hash fields (no guessing oracle).
- Unexpected-error text is logged only at DEBUG.

### Known limitations
- Only Fedora and USBGuard 1.1.4 were exercised; other distributions/versions are untested.
- No native IPC backend, no historical journal access, no HTTP transport.
