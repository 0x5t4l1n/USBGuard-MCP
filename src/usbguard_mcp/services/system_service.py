"""Version, status and permission diagnostics. Diagnoses only; never changes anything."""

import re
from typing import Any

from .. import __version__
from ..backends.base import Operation
from ..exceptions import Code, IntegrationError
from ..utils import platform as plat
from .context import Context

VERSION_LINE = re.compile(r"usbguard\s+(\S{1,32})")
ACL_ADVICE = (
    "A system administrator can grant least-privilege read access with USBGuard's own tooling, "
    "e.g. `sudo usbguard add-user <user> --devices=list,listen --policy=list`, then restart "
    "usbguard-daemon. Do not grant 'modify' privileges: this server is read-only. "
    "USBGuard-MCP never edits ACLs, sudoers, SELinux or AppArmor itself."
)
PROBES = {
    "list_devices": (Operation.DEVICES, "Devices=list"),
    "list_policy": (Operation.RULES, "Policy=list"),
    "listen_events": (Operation.WATCH, "Devices=listen"),
}


async def version(ctx: Context) -> dict[str, Any]:
    out = await ctx.backend.read(Operation.VERSION)
    match = VERSION_LINE.match(out.strip().splitlines()[0] if out.strip() else "")
    if match is None:
        raise IntegrationError(Code.PARSE_ERROR, "Could not parse the USBGuard version output.")
    return {"usbguard_version": match.group(1)}


async def permissions(ctx: Context) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, (operation, privilege) in PROBES.items():
        try:
            await ctx.backend.read(operation, seconds=0.3)
            result[name] = {"available": True, "required_privilege": privilege, "code": None}
        except IntegrationError as exc:
            result[name] = {
                "available": False,
                "required_privilege": privilege,
                "code": exc.code.value,
                "detail": str(exc),
            }
    missing = [n for n, v in result.items() if not v["available"]]
    return {
        "capabilities": result,
        "all_available": not missing,
        "guidance": [ACL_ADVICE] if missing else [],
        "historical_journal": {
            "available": False,
            "note": "Not implemented in 0.1.0; would need separate, explicit permission.",
        },
    }


async def status(ctx: Context) -> dict[str, Any]:
    info: dict[str, Any] = {
        "host": plat.describe(),
        "backend": ctx.config.backend,
        "synthetic": ctx.synthetic,
    }
    try:
        info.update(await version(ctx))
        info["usbguard_installed"] = True
    except IntegrationError as exc:
        info.update(usbguard_installed=False, usbguard_error=exc.code.value)
        return info | {"daemon_reachable": False}
    try:
        await ctx.backend.read(Operation.DEVICES)
        info["daemon_reachable"] = True
    except IntegrationError as exc:
        info.update(daemon_reachable=False, daemon_error=exc.code.value, daemon_detail=str(exc))
    return info


TOOLS_BY_GROUP = {
    "system": [
        "get_usbguard_version",
        "get_system_status",
        "check_permissions",
        "get_server_info",
        "health_check",
    ],
    "devices": [
        "list_usb_devices",
        "list_allowed_devices",
        "list_blocked_devices",
        "list_rejected_devices",
        "inspect_usb_device",
        "search_usb_devices",
        "get_device_statistics",
        "classify_usb_device",
        "compare_usb_devices",
    ],
    "policies": [
        "list_policy_rules",
        "inspect_policy_rule",
        "analyze_security_policy",
        "detect_duplicate_rules",
        "detect_permissive_rules",
        "detect_policy_conflicts",
        "recommend_policy_improvements",
        "preview_policy_rule",
    ],
    "security": [
        "assess_usb_security",
        "detect_suspicious_interfaces",
        "detect_composite_devices",
        "analyze_device_risk",
        "detect_identity_changes",
        "generate_security_report",
    ],
    "monitoring": [
        "collect_usb_events",
        "get_recent_usb_events",
        "get_event_statistics",
        "analyze_usb_activity",
    ],
}


def server_info(ctx: Context) -> dict[str, Any]:
    return {
        "name": "usbguard",
        "package": "usbguard-mcp",
        "version": __version__,
        "read_only": True,
        "transport": ["stdio"],
        "backend": ctx.config.backend,
        "synthetic": ctx.synthetic,
        "tools": TOOLS_BY_GROUP,
        "resources": [
            "usbguard://system/status",
            "usbguard://devices",
            "usbguard://policies",
            "usbguard://events/recent",
            "usbguard://security/summary",
            "usbguard://documentation",
        ],
        "prompts": [
            "audit_usb_security",
            "investigate_usb_device",
            "review_usb_policy",
            "analyze_recent_usb_activity",
            "generate_usb_security_report",
        ],
        "redaction": {k: v for k, v in ctx.config.model_dump().items() if k.startswith("redact_")},
        "not_supported": [
            "authorizing/blocking/rejecting devices",
            "policy modification",
            "daemon control",
            "historical journal access",
            "HTTP transport",
            "native IPC backend",
        ],
        "independence": "Independent project; not affiliated with or endorsed by USBGuard.",
    }
