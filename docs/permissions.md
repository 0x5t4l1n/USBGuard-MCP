# Permissions (least privilege)

USBGuard-MCP runs as **your normal user**. It never uses `sudo`, never needs root, and never edits
ACLs, sudoers, SELinux or AppArmor. It uses USBGuard's own IPC access control.

## Minimum privileges for this read-only server

Per `usbguard-daemon.conf(5)`:

| Capability | USBGuard ACL privilege |
|---|---|
| list devices, inspect, classify, search, statistics | `Devices=list` |
| list/analyze policy | `Policy=list` |
| `collect_usb_events` | `Devices=listen` |

**Do not grant `modify` privileges** (`Devices=modify`, `Policy=modify`, `Parameters=modify`):
this server does not need them, and they would let any local process change authorization.

An administrator can grant exactly the read set with USBGuard's tool (takes effect after a daemon
restart):

```bash
sudo usbguard add-user <your-user> --devices=list,listen --policy=list
sudo systemctl restart usbguard
```

(`add-user name [OPTIONS]` with `--devices` and `--policy` is documented in `usbguard(1)`.) Equivalent manual file
in `IPCAccessControlFiles`, named after the user, mode `0600`:

```ini
Devices=list,listen
Policy=list
```

Do not use the legacy `IPCAllowedUsers`/`IPCAllowedGroups` options for this: they grant full access.

## Diagnostics

`check_permissions` probes each capability with the read-only commands and reports which are
available and what to ask your administrator for. It changes nothing.

## What is not read
`usbguard-daemon.conf` and `rules.conf` are root-only and are **not** read; the daemon's implicit
target is therefore not evaluated (stated in every policy analysis). Historical journal access is not
implemented; if added later it will be optional and separately permission-controlled.
