"""Deterministic, explainable USB security heuristics.

Nothing here claims a device is malicious: findings describe *observable characteristics* that
deserve review. Summaries and remediation text are fixed templates; device strings never appear
in them (only in redacted, sanitized device views returned elsewhere).
"""

from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from ..models import SEVERITY_ORDER, Baseline, Device, Event, Finding
from . import device_service as ds

GENERAL_LIMITS = [
    (
        "Based only on USBGuard-reported attributes; descriptors, firmware and traffic "
        "are not inspected."
    ),
    "This is not malware, firmware or physical-attack detection.",
]
WEIGHT = {"informational": 0, "low": 1, "medium": 3, "high": 6}


def _f(
    code: str,
    severity: str,
    confidence: str,
    summary: str,
    device: Device,
    remediation: str,
    extra: dict[str, object] | None = None,
    limits: list[str] | None = None,
) -> Finding:
    evidence: dict[str, object] = {
        "device_id": device.device_id,
        "vendor_id": device.vendor_id,
        "product_id": device.product_id,
        "authorization_status": device.authorization_status,
        "interfaces": sorted(set(device.interfaces)),
        **(extra or {}),
    }
    return Finding.model_validate(
        {
            "code": code,
            "severity": severity,
            "confidence": confidence,
            "summary": summary,
            "evidence": evidence,
            "limitations": (limits or []) + GENERAL_LIMITS,
            "remediation": remediation,
        }
    )


def composite_devices(devices: list[Device]) -> list[dict[str, Any]]:
    out = []
    for d in devices:
        info = ds.classify(d)
        if info["composite"]:
            out.append(
                {
                    "device_id": d.device_id,
                    "authorization_status": d.authorization_status,
                    "functions": info["functions"],
                    "expected_combination": info["expected_combination"],
                    "interfaces": sorted(set(d.interfaces)),
                }
            )
    return out


def device_findings(device: Device) -> list[Finding]:
    info = ds.classify(device)
    funcs = set(info["functions"])
    findings: list[Finding] = []
    allowed = device.authorization_status == "allow"
    state = "currently authorized" if allowed else "not authorized"
    review = "Confirm you recognise this device and that its function set matches its purpose."
    hid = bool(funcs & {"keyboard", "human_interface_device"})
    if hid and "mass_storage" in funcs:
        findings.append(
            _f(
                "HID_WITH_STORAGE",
                "high" if allowed else "medium",
                "medium",
                f"Device exposes keyboard/HID and mass-storage functions together ({state}). The "
                "combination is unusual for storage media but also used by some legitimate "
                "hardware.",
                device,
                review,
                {"functions": sorted(funcs)},
                ["Legitimate keypad drives and bootloaders exist."],
            )
        )
    if hid and funcs & {"network_adapter", "communications_device"}:
        findings.append(
            _f(
                "HID_WITH_NETWORK",
                "high" if allowed else "medium",
                "medium",
                f"Device exposes HID and network/communications functions together ({state}).",
                device,
                review,
                {"functions": sorted(funcs)},
                ["Some docks and phones legitimately combine these."],
            )
        )
    if (
        "keyboard" in funcs
        and not info["expected_combination"]
        and info["composite"]
        and not funcs & {"mass_storage", "network_adapter", "communications_device"}
    ):
        findings.append(
            _f(
                "KEYBOARD_IN_COMPOSITE",
                "low",
                "low",
                "Keyboard interface appears inside a composite device with other functions.",
                device,
                review,
                {"functions": sorted(funcs)},
            )
        )
    if allowed and "network_adapter" in funcs:
        findings.append(
            _f(
                "NETWORK_ADAPTER_ALLOWED",
                "low",
                "medium",
                "An authorized device provides a network interface, which can change host routing "
                "or DNS if configured by the OS.",
                device,
                "Verify that automatic configuration of new network interfaces is intended.",
                {"functions": sorted(funcs)},
            )
        )
    if allowed and funcs & {"wireless_controller", "bluetooth_adapter"}:
        findings.append(
            _f(
                "WIRELESS_CONTROLLER_ALLOWED",
                "informational",
                "medium",
                "An authorized device is a wireless controller (for example Bluetooth).",
                device,
                "Confirm the adapter is expected on this host.",
                {"functions": sorted(funcs)},
            )
        )
    if allowed and any(
        i.startswith("ff:") or (i.startswith("fe:") and i != "fe:01:01") for i in device.interfaces
    ):
        findings.append(
            _f(
                "VENDOR_SPECIFIC_INTERFACE",
                "low",
                "medium",
                "An authorized device exposes vendor-specific or application-specific interfaces "
                "that this tool cannot interpret.",
                device,
                "Check which driver binds to it and whether it is needed.",
                limits=["Vendor-specific interfaces are common in legitimate hardware."],
            )
        )
    if len(set(device.interfaces)) > 6:
        findings.append(
            _f(
                "MANY_INTERFACES",
                "low",
                "medium",
                "Device exposes an unusually large number of interfaces.",
                device,
                review,
                {"interface_count": len(set(device.interfaces))},
            )
        )
    if not device.interfaces:
        findings.append(
            _f(
                "INTERFACES_UNKNOWN",
                "informational",
                "high",
                "No interface information is available, so function-based checks were skipped.",
                device,
                "Check USBGuard output and permissions.",
            )
        )
    if "mass_storage" in funcs and not device.serial:
        findings.append(
            _f(
                "STORAGE_WITHOUT_SERIAL",
                "low",
                "medium",
                "Storage device reports no serial number, so serial-based rules cannot identify it "
                "uniquely (or the serial is hidden by redaction/permissions).",
                device,
                "Prefer hash-based rules for this device.",
                limits=["A missing serial may also be a result of redaction in other views."],
            )
        )
    return findings


def duplicate_identities(devices: list[Device]) -> list[Finding]:
    groups: dict[tuple[str | None, str | None, str], list[Device]] = defaultdict(list)
    for d in devices:
        if d.serial:
            groups[(d.vendor_id, d.product_id, d.serial)].append(d)
    out = []
    for members in groups.values():
        if len(members) > 1:
            first = members[0]
            out.append(
                _f(
                    "DUPLICATE_SERIAL",
                    "medium",
                    "medium",
                    "Several devices report the same vendor, product and serial number.",
                    first,
                    "Verify whether these are one device enumerated twice or distinct hardware "
                    "sharing a serial; do not rely on serial-only rules for them.",
                    {"device_ids": [m.device_id for m in members]},
                    ["Cheap devices often ship with a shared default serial."],
                )
            )
    return out


def all_device_findings(devices: list[Device]) -> list[Finding]:
    findings = [f for d in devices for f in device_findings(d)] + duplicate_identities(devices)
    return sorted(findings, key=lambda f: -SEVERITY_ORDER[f.severity])


def risk(device: Device) -> dict[str, Any]:
    findings = device_findings(device)
    score = sum(WEIGHT[f.severity] for f in findings)
    level = (
        "high" if score >= 6 else "medium" if score >= 3 else "low" if score else "none_observed"
    )
    return {
        "device_id": device.device_id,
        "risk_level": level,
        "score": score,
        "method": "Sum of fixed severity weights (informational 0, low 1, medium 3, high 6); "
        "level: >=6 high, >=3 medium, >=1 low.",
        "factors": [
            {"code": f.code, "severity": f.severity, "confidence": f.confidence} for f in findings
        ],
        "findings": findings,
        "limitations": [
            "'none_observed' means no heuristic fired, not that the device is safe.",
            *GENERAL_LIMITS,
        ],
    }


def identity_changes(
    device: Device, baseline: Baseline, *, skip: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """Compare against a caller-supplied baseline. Secret values are never echoed."""
    changes: list[dict[str, Any]] = []
    checked: list[str] = []

    def check(field: str, current: object, expected: object, *, secret: bool = False) -> None:
        if expected is None or field in skip:
            return
        checked.append(field)
        if current != expected:
            changes.append(
                {"field": field, **({} if secret else {"baseline": expected, "current": current})}
            )

    check("vendor_id", device.vendor_id, baseline.vendor_id)
    check("product_id", device.product_id, baseline.product_id)
    check("serial", device.serial, baseline.serial, secret=True)
    check("device_hash", device.device_hash, baseline.device_hash, secret=True)
    current_ifaces, baseline_ifaces = set(device.interfaces), set(baseline.interfaces)
    checked.append("interfaces")
    added, removed = (
        sorted(current_ifaces - baseline_ifaces),
        sorted(baseline_ifaces - current_ifaces),
    )
    if added or removed:
        changes.append({"field": "interfaces", "added": added, "removed": removed})
    findings = []
    if added:
        findings.append(
            _f(
                "NEW_INTERFACES_SINCE_BASELINE",
                "high",
                "high",
                "Device exposes interfaces that were absent from the baseline.",
                device,
                "Treat as a different function set until verified (firmware update or different "
                "hardware).",
                {"added_interfaces": added},
            )
        )
    if any(c["field"] in {"vendor_id", "product_id", "serial", "device_hash"} for c in changes):
        findings.append(
            _f(
                "IDENTITY_CHANGED",
                "medium",
                "high",
                "Device identity attributes differ from the baseline.",
                device,
                "Confirm this is the same physical device.",
                {
                    "changed_fields": [
                        c["field"] for c in changes if c["field"] not in {"interfaces"}
                    ]
                },
            )
        )
    return {
        "device_id": device.device_id,
        "matches_baseline": not changes,
        "checked": checked,
        "changes": changes,
        "findings": findings,
        "skipped_fields": sorted(f for f in skip if getattr(baseline, f) is not None),
        "limitations": [
            "Only fields present in the supplied baseline are compared.",
            "Serial and hash values are not echoed back.",
            *GENERAL_LIMITS,
        ],
    }


def activity(events: list[Event]) -> dict[str, Any]:
    inserts: dict[int, int] = defaultdict(int)
    rejected: set[int] = set()
    blocked: set[int] = set()
    allowed: set[int] = set()
    for e in events:
        if e.presence == "Insert":
            inserts[e.device_id] += 1
        {"reject": rejected, "block": blocked, "allow": allowed}[e.status].add(e.device_id)
    notes = []
    flapping = sorted(i for i, n in inserts.items() if n >= 3)
    if flapping:
        notes.append(
            {
                "code": "REPEATED_INSERTS",
                "severity": "low",
                "device_ids": flapping,
                "summary": "Devices inserted three or more times in the buffer; check for a "
                "loose connection or re-enumeration.",
            }
        )
    if rejected:
        notes.append(
            {
                "code": "REJECT_EVENTS",
                "severity": "informational",
                "device_ids": sorted(rejected),
                "summary": "Devices were rejected by policy.",
            }
        )
    return {
        "events_analyzed": len(events),
        "devices_seen": len({e.device_id for e in events}),
        "inserts": sum(inserts.values()),
        "devices_allowed": sorted(allowed),
        "devices_blocked": sorted(blocked),
        "devices_rejected": sorted(rejected),
        "observations": notes,
        "limitations": [
            (
                "Covers only events in the bounded in-memory buffer since this server "
                "started; no historical source is queried."
            )
        ],
    }


def report(
    devices: list[Device],
    policy_findings: list[Finding],
    *,
    synthetic: bool,
    policy_available: bool,
    notes: list[str],
) -> dict[str, Any]:
    device_f = all_device_findings(devices)
    everything = sorted(device_f + policy_findings, key=lambda f: -SEVERITY_ORDER[f.severity])
    worst = everything[0].severity if everything else "none_observed"
    counts = {s: sum(1 for f in everything if f.severity == s) for s in SEVERITY_ORDER}
    return {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "synthetic": synthetic,
        "overall_severity": worst,
        "finding_counts": counts,
        "device_statistics": ds.statistics(devices),
        "composite_devices": composite_devices(devices),
        "policy_analyzed": policy_available,
        "findings": everything,
        "limitations": [*notes, *GENERAL_LIMITS],
    }
