"""Operating-system detection. Read-only; never modifies the host."""

import sys
from pathlib import Path

SUPPORTED = {
    "fedora",
    "rhel",
    "centos",
    "ubuntu",
    "debian",
    "arch",
    "opensuse-leap",
    "opensuse-tumbleweed",
    "opensuse",
    "sles",
    "rocky",
    "almalinux",
}
INSTALL_HINTS = {
    "fedora": "sudo dnf install usbguard",
    "rhel": "sudo dnf install usbguard",
    "centos": "sudo dnf install usbguard",
    "rocky": "sudo dnf install usbguard",
    "almalinux": "sudo dnf install usbguard",
    "ubuntu": "sudo apt install usbguard",
    "debian": "sudo apt install usbguard",
    "arch": "sudo pacman -S usbguard",
    "opensuse": "sudo zypper install usbguard",
    "opensuse-leap": "sudo zypper install usbguard",
    "opensuse-tumbleweed": "sudo zypper install usbguard",
    "sles": "sudo zypper install usbguard",
}


def os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.isidentifier():
            out[key] = value.strip().strip('"')
    return out


def describe(
    release: dict[str, str] | None = None, platform: str | None = None
) -> dict[str, object]:
    platform = platform or sys.platform
    release = os_release() if release is None else release
    distro = release.get("ID", "").lower()
    like = release.get("ID_LIKE", "").lower().split()
    listed = distro in SUPPORTED or any(item in SUPPORTED for item in like)
    key = distro if distro in INSTALL_HINTS else next((i for i in like if i in INSTALL_HINTS), "")
    return {
        "platform": platform,
        "linux": platform == "linux",
        "distribution": distro or None,
        "distribution_listed_as_supported": listed,
        "install_hint": INSTALL_HINTS.get(key),
        "note": "Packaged USBGuard versions differ between distributions.",
    }
