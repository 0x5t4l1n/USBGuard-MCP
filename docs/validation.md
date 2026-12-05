# Validation record (v0.1.0)

What was actually tested, when, and how. Anything not listed here was **not** tested.
Hardware identifiers (serials, hashes, device models) are deliberately omitted.

## Environment
Fedora 45 KDE laptop, Linux 7.3, SELinux enforcing, USBGuard 1.1.4 (distribution package), daemon
started for the test session only (not enabled at boot). Test date: 2026-12-06.

## Policy safety review (before the daemon was started)
The initial policy was empty, and the daemon applies its policy to already-present devices. An empty
policy would have blocked the USB root hubs and the internal Bluetooth radio, so a policy was
generated from the connected hardware (`usbguard generate-policy -t block`: hash-bound `allow` rules
for hubs, camera, fingerprint reader and Bluetooth radio, plus an explicit final `block`) and reviewed
before starting. The laptop keyboard and touchpad are not USB devices, so lock-out risk was low.

## Real daemon, real hardware
| Check | Result |
|---|---|
| All 32 tools against the running daemon, as a normal user | pass, `synthetic=false`; content cross-checked against sysfs and `usbguard list-devices` |
| Device list, rules, classification, statistics, search, compare | pass |
| USB flash drive inserted | detected, classified `mass_storage`, listed as `block` by policy, not mounted |
| Unplug and replug captured with `collect_usb_events` | `Remove`, `Insert`, `PolicyApplied` parsed correctly; order and statistics correct |
| Redaction | serials, hashes and ports absent from every response |

Defects found only by real hardware (all fixed, with regression tests):
1. `list-devices` repeats `with-interface` entries once per alternate setting; now deduplicated.
2. A webcam with a firmware-update (DFU, `fe:01:01`) interface was reported as a composite device;
   firmware, vendor-specific and application-specific interfaces are now auxiliary.
3. `usbguard watch` emits no timestamps; the event field `observed_at` was really parse time. It is now
   `collected_at`, documented, and every collection response carries a warning. Only order is reliable.
4. Device IDs change when a device is replugged (16 became 17); they are not stable identifiers.

## Least-privilege IPC
Run as `nobody` (not in `wheel`) with an ACL of only `Devices=list,listen` and `Policy=list`:

| Operation | Result |
|---|---|
| MCP server: list devices, list policy, collect events, `check_permissions` | works |
| `usbguard block-device` / `remove-rule` / `get-parameter` | refused by the daemon (`Permission denied`) |

The write probes used nonexistent IDs, so they could not change anything. The server never ran as root.
Note: if `IPCAllowedUsers`/`IPCAllowedGroups` are set (the legacy options), those accounts keep full
access regardless of ACL files; the Fedora default groups `wheel` here, so prefer ACL files.

## MCP clients (live, real daemon, one prompt each, temporary configuration)
| Client | Result |
|---|---|
| Claude Code | pass: called `get_usbguard_version`, returned the real version. Used `--mcp-config` with `--strict-mcp-config`. |
| Codex CLI | pass: same call via per-run `-c mcp_servers.usbguard.*` overrides. |
| OpenCode | pass, with caveats: `OPENCODE_CONFIG` was ignored by v2.2.5; a project-level `opencode.json` in a temporary directory worked and the server showed as connected. The small default model only called the tool after the prompt named the server explicitly. |
| MCP Inspector (CLI) | pass: `tools/list` (32 tools), `tools/call`. |

Claude Desktop and VS Code configuration examples are **untested**.

## Automated checks
| Check | Result |
|---|---|
| pytest | 176 passed, 96.9% line+branch coverage (gate 90%) |
| Python versions | 3.11.18 full suite, ruff and mypy; 3.13 full suite; 3.12 wheel and sdist install; 3.15 wheel install and server start |
| Ruff lint and format, strict mypy | clean |
| pip-audit | no known vulnerabilities |
| detect-secrets over tracked files | 0 findings |
| Wheel and sdist | build, are byte-reproducible locally, install in clean venvs, MCP handshake over STDIO lists 32 tools |
| Licences | 63 runtime packages reviewed, no GPL/LGPL/AGPL, see THIRD_PARTY_NOTICES.md |

## Not tested
Other distributions and USBGuard versions; `actionlint` on the workflows; Claude Desktop and VS Code;
`ImplicitPolicyTarget` evaluation (config is root-only); rejected devices on real hardware (none
occurred); anything on macOS/Windows (unsupported).
