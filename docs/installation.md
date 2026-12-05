# Installation

USBGuard-MCP never installs or reconfigures USBGuard, sudoers, SELinux or AppArmor.

## 1. USBGuard (only for real data; skip for `--mock`)

Install it with your distribution's package manager (shown by `get_system_status` as
`install_hint`):

| Distribution | Command |
|---|---|
| Fedora, RHEL, CentOS Stream, Rocky, AlmaLinux | `sudo dnf install usbguard` |
| Ubuntu, Debian | `sudo apt install usbguard` |
| Arch Linux | `sudo pacman -S usbguard` |
| openSUSE | `sudo zypper install usbguard` |

Enabling the daemon and writing an initial policy is an administrator decision; follow the
[USBGuard documentation](https://usbguard.github.io/). Note that a wrong policy can lock out
keyboards and mice.

Only the Fedora path has been exercised by the author; the others come from distribution
conventions and are unverified.

## 2. USBGuard-MCP

```bash
uvx usbguard-mcp --version        # no install; needs uv
pip install usbguard-mcp          # or into a virtual environment
usbguard-mcp --mock               # synthetic data
```

From source:

```bash
git clone https://github.com/0x5t4l1n/USBGuard-MCP && cd USBGuard-MCP
uv sync && uv run usbguard-mcp --version
```

## 3. Verify

Connect any MCP client (see `examples/`) and call `get_system_status`, `check_permissions`, then
`health_check`. Without `--mock`, a missing/stopped daemon or missing permission is reported as an
error; the server never silently switches to synthetic data.
