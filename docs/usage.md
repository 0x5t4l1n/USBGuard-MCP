---
description: 'The 32 read-only tools, resources and prompts in USBGuard-MCP, with example prompts and a sample finding from detect_policy_conflicts.'
---

# Tools and example prompts

## Tools

Full generated reference: [tool reference](tools.md).

| Group | Tools |
|---|---|
| System | `get_usbguard_version`, `get_system_status`, `check_permissions`, `get_server_info`, `health_check` |
| Devices | `list_usb_devices`, `list_allowed_devices`, `list_blocked_devices`, `list_rejected_devices`, `inspect_usb_device`, `search_usb_devices`, `get_device_statistics`, `classify_usb_device`, `compare_usb_devices` |
| Policy | `list_policy_rules`, `inspect_policy_rule`, `analyze_security_policy`, `detect_duplicate_rules`, `detect_permissive_rules`, `detect_policy_conflicts`, `recommend_policy_improvements`, `preview_policy_rule` |
| Security | `assess_usb_security`, `detect_suspicious_interfaces`, `detect_composite_devices`, `analyze_device_risk`, `detect_identity_changes`, `generate_security_report` |
| Monitoring | `collect_usb_events`, `get_recent_usb_events`, `get_event_statistics`, `analyze_usb_activity` |

Resources: `usbguard://system/status`, `usbguard://devices`, `usbguard://policies`,
`usbguard://events/recent`, `usbguard://security/summary`, `usbguard://documentation`.
Prompts: `audit_usb_security`, `investigate_usb_device`, `review_usb_policy`,
`analyze_recent_usb_activity`, `generate_usb_security_report`.

## Example prompts

- "List all authorized USB devices."
- "Are there any blocked USB devices?"
- "Audit my current USB authorization policy."
- "Explain which devices expose multiple USB interfaces."
- "Review my USBGuard configuration for security weaknesses."
- "Generate a USB security assessment report."

Example (synthetic data) from `detect_policy_conflicts`:

```json
{"code": "CONFLICTING_RULE", "severity": "medium", "confidence": "high",
 "summary": "A later rule has a different target but is unreachable: an earlier unconditional rule always matches first.",
 "evidence": {"earlier_rule_id": 1, "later_rule_id": 3, "earlier_target": "allow", "later_target": "block"},
 "limitations": ["Rule conditions (if ...) are evaluated by the daemon at runtime, not here.", "..."],
 "remediation": "Decide which target is intended, then fix the rule order or remove the unreachable rule."}
```
