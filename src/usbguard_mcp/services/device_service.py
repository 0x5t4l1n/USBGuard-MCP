"""Device inspection and classification. Pure functions over parsed devices."""

from collections import Counter
from typing import Any

from ..exceptions import Code, IntegrationError
from ..models import Device, Interface

# USB-IF base class codes (https://www.usb.org/defined-class-codes).
CLASS_NAMES: dict[str, str] = {
    "01": "audio",
    "02": "communications",
    "03": "hid",
    "05": "physical",
    "06": "still_image",
    "07": "printer",
    "08": "mass_storage",
    "09": "hub",
    "0a": "cdc_data",
    "0b": "smart_card",
    "0d": "content_security",
    "0e": "video",
    "0f": "personal_healthcare",
    "10": "audio_video",
    "11": "billboard",
    "12": "type_c_bridge",
    "dc": "diagnostic",
    "e0": "wireless_controller",
    "ef": "miscellaneous",
    "fe": "application_specific",
    "ff": "vendor_specific",
}

# Function group per interface: (category, confidence, reason). ``None`` group = companion marker.
_Result = tuple[str, str, str] | None


def classify_interface(interface: str) -> _Result:
    cls, sub, proto = interface.split(":")
    if cls == "03":
        if sub == "01" and proto == "01":
            return "keyboard", "high", "HID boot interface, keyboard protocol (03:01:01)"
        if sub == "01" and proto == "02":
            return "mouse", "high", "HID boot interface, mouse protocol (03:01:02)"
        return "human_interface_device", "high", "HID class interface (03)"
    if cls == "08":
        return "mass_storage", "high", "Mass storage class interface (08)"
    if cls == "01":
        return "audio_device", "high", "Audio class interface (01)"
    if cls == "0e":
        return "webcam", "medium", "Video class interface (0e); also used by capture devices"
    if cls == "e0" and sub == "01" and proto == "01":
        return "bluetooth_adapter", "high", "Wireless controller, Bluetooth programming (e0:01:01)"
    if (cls, sub, proto) in {("e0", "01", "03"), ("ef", "04", "01")}:
        return "network_adapter", "medium", "RNDIS-style network interface"
    if cls == "e0":
        return "wireless_controller", "medium", "Wireless controller class interface (e0)"
    if cls == "09":
        return "usb_hub", "high", "Hub class interface (09)"
    if cls == "0b":
        return "smart_card_reader", "high", "Smart card class interface (0b)"
    if cls == "02" and sub in {"06", "0d", "0e"}:
        return "network_adapter", "medium", f"CDC network control subclass ({cls}:{sub})"
    if cls in {"02", "0a"}:
        return "communications_device", "low", "CDC communications/data interface (modem, serial?)"
    if cls == "07":
        return "printer", "high", "Printer class interface (07)"
    if cls == "06":
        return "still_image", "medium", "Still image class interface (06)"
    if cls == "ef" and sub == "02":
        return None  # Interface Association Descriptor companion, not a function by itself
    if cls == "fe" and sub == "01" and proto == "01":
        return "firmware_update", "high", "Device Firmware Upgrade run-time interface (fe:01:01)"
    if cls == "fe":
        return "application_specific", "medium", "Application-specific class interface (fe)"
    if cls == "ff":
        return (
            "vendor_specific",
            "low",
            "Vendor-defined interface (ff); function cannot be determined",
        )
    return None if cls == "ef" else ("unknown", "low", f"No category defined for class {cls}")


# Combinations that ordinary consumer hardware commonly exposes.
AUXILIARY = frozenset({"firmware_update", "vendor_specific", "application_specific", "unknown"})

COMMON_COMBINATIONS: tuple[frozenset[str], ...] = (
    frozenset({"audio_device", "human_interface_device"}),  # headsets with volume buttons
    frozenset({"webcam", "audio_device"}),  # webcams with microphones
    frozenset({"keyboard", "mouse"}),  # combo receivers
    frozenset({"keyboard", "human_interface_device"}),  # keyboards with media keys
    frozenset({"mouse", "human_interface_device"}),
    frozenset({"keyboard", "mouse", "human_interface_device"}),
)


def classify(device: Device) -> dict[str, Any]:
    if not device.interfaces:
        return {
            "device_id": device.device_id,
            "category": "unknown",
            "confidence": "low",
            "functions": [],
            "auxiliary_interfaces": [],
            "composite": False,
            "interfaces": [],
            "reasoning": ["No interface information is available for this device."],
            "limitations": ["Classification needs the with-interface attribute."],
        }
    details = []
    functions: dict[str, str] = {}
    has_control = any(i.startswith("02:") for i in device.interfaces)
    for iface in sorted(set(device.interfaces)):
        # The CDC data interface (0a) belongs to its 02 control interface: one function.
        result = None if has_control and iface.startswith("0a:") else classify_interface(iface)
        details.append(
            {
                "interface": iface,
                "class": CLASS_NAMES.get(iface[:2], "unassigned"),
                "category": result[0] if result else "companion",
                "confidence": result[1] if result else "high",
                "reason": result[2] if result else "Association marker; not a function",
            }
        )
        if result:
            functions[result[0]] = _stronger(functions.get(result[0]), result[1])
    names = sorted(functions)
    # Firmware-update and vendor/application-specific interfaces accompany many ordinary devices
    # (e.g. a webcam with DFU); they are reported but do not make a device "composite".
    auxiliary = [n for n in names if n in AUXILIARY]
    names = [n for n in names if n not in AUXILIARY] or names
    known = [n for n in names if n != "unknown"]
    composite = len(names) > 1 and not set(names) <= AUXILIARY
    limits = [
        "Derived from interface class codes only; names, firmware and behaviour are not examined.",
        "A class code is declared by the device and is not verified.",
    ]
    if not names:
        category, confidence = "unknown", "low"
    elif composite:
        category, confidence = "composite_device", "high" if known else "low"
    else:
        category, confidence = names[0], functions[names[0]]
    if "unknown" in names:
        limits.append("At least one interface class has no category mapping.")
    return {
        "device_id": device.device_id,
        "category": category,
        "confidence": confidence,
        "functions": names,
        "auxiliary_interfaces": [n for n in auxiliary if n not in names],
        "composite": composite,
        "expected_combination": composite and frozenset(names) in COMMON_COMBINATIONS,
        "interfaces": details,
        "reasoning": [d["reason"] for d in details if d["category"] != "companion"],
        "limitations": limits,
    }


def _stronger(current: str | None, new: str) -> str:
    order = {"low": 0, "medium": 1, "high": 2}
    return new if current is None or order[new] > order[current] else current


def find(devices: list[Device], device_id: int) -> Device:
    for device in devices:
        if device.device_id == device_id:
            return device
    raise IntegrationError(Code.DEVICE_NOT_FOUND, f"No device with USBGuard device ID {device_id}.")


def by_status(devices: list[Device], status: str) -> list[Device]:
    return [d for d in devices if d.authorization_status == status]


SEARCH_FIELDS = ("name", "vendor_id", "product_id", "serial", "interface", "status", "category")


def search(
    devices: list[Device],
    *,
    name: str | None = None,
    vendor_id: str | None = None,
    product_id: str | None = None,
    serial: str | None = None,
    interface: str | None = None,
    status: str | None = None,
    category: str | None = None,
) -> list[Device]:
    """AND-combined case-insensitive substring/equality search over observable attributes."""
    out = []
    for device in devices:
        if name is not None and name.lower() not in (device.name or "").lower():
            continue
        if vendor_id is not None and device.vendor_id != vendor_id:
            continue
        if product_id is not None and device.product_id != product_id:
            continue
        if serial is not None and serial != (device.serial or None):
            continue
        if interface is not None and not any(
            i.startswith(interface.lower()) for i in device.interfaces
        ):
            continue
        if status is not None and device.authorization_status != status:
            continue
        if category is not None:
            info = classify(device)
            if category != info["category"] and category not in info["functions"]:
                continue
        out.append(device)
    return out


def statistics(devices: list[Device]) -> dict[str, Any]:
    by_class: Counter[str] = Counter()
    by_category: Counter[str] = Counter()
    for device in devices:
        for cls in {i[:2] for i in device.interfaces}:
            by_class[CLASS_NAMES.get(cls, f"unassigned_{cls}")] += 1
        by_category[classify(device)["category"]] += 1
    return {
        "total": len(devices),
        "by_status": {
            s: sum(1 for d in devices if d.authorization_status == s)
            for s in ("allow", "block", "reject")
        },
        "by_interface_class": dict(sorted(by_class.items())),
        "by_category": dict(sorted(by_category.items())),
        "without_interfaces": sum(1 for d in devices if not d.interfaces),
        "without_serial": sum(1 for d in devices if not d.serial),
    }


def compare(a: Device, b: Device) -> dict[str, Any]:
    """Compare observable attributes. Equal serial/hash values are reported as booleans only."""
    ifaces_a, ifaces_b = set(a.interfaces), set(b.interfaces)
    return {
        "device_ids": [a.device_id, b.device_id],
        "same_vendor_product": (a.vendor_id, a.product_id) == (b.vendor_id, b.product_id),
        "same_vendor": a.vendor_id == b.vendor_id,
        "same_status": a.authorization_status == b.authorization_status,
        "same_name": a.name == b.name,
        "same_serial": None if a.serial is None or b.serial is None else a.serial == b.serial,
        "same_hash": None
        if a.device_hash is None or b.device_hash is None
        else a.device_hash == b.device_hash,
        "shared_interfaces": sorted(ifaces_a & ifaces_b),
        "only_in_first": sorted(ifaces_a - ifaces_b),
        "only_in_second": sorted(ifaces_b - ifaces_a),
        "limitations": [
            "Only attributes reported by USBGuard are compared.",
            "None means an attribute is missing on at least one device.",
        ],
    }


def baseline_template(device: Device, *, include_identifiers: bool) -> dict[str, Any]:
    iface: list[Interface] = sorted(set(device.interfaces))
    template: dict[str, Any] = {
        "vendor_id": device.vendor_id,
        "product_id": device.product_id,
        "interfaces": iface,
    }
    if include_identifiers:
        template["serial"] = device.serial
        template["device_hash"] = device.device_hash
    return template
