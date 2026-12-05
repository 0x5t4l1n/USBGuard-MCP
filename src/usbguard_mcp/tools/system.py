from typing import Any

from fastmcp import FastMCP

from ..exceptions import IntegrationError
from ..services import system_service as sys_svc
from ..services.context import Context
from ._common import READ_ONLY, respond


def register(mcp: FastMCP, ctx: Context) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def get_usbguard_version() -> dict[str, Any]:
        """Retrieve the installed USBGuard version by running `usbguard --version`."""
        return await respond(ctx, "get_usbguard_version", sys_svc.version(ctx))

    @mcp.tool(annotations=READ_ONLY)
    async def get_system_status() -> dict[str, Any]:
        """Report host platform, USBGuard availability and whether the daemon IPC is reachable.
        A missing or unreachable daemon is reported as status, never faked."""
        return await respond(ctx, "get_system_status", sys_svc.status(ctx))

    @mcp.tool(annotations=READ_ONLY)
    async def check_permissions() -> dict[str, Any]:
        """Probe which read-only capabilities (list devices, list policy, listen to events)
        this account has, and explain what an administrator would need to grant. Never changes
        any permission."""
        return await respond(ctx, "check_permissions", sys_svc.permissions(ctx))

    @mcp.tool(annotations=READ_ONLY)
    async def get_server_info() -> dict[str, Any]:
        """Return the USBGuard-MCP version, read-only guarantee, tool inventory, redaction
        settings and unsupported capabilities."""

        async def work() -> dict[str, Any]:
            return sys_svc.server_info(ctx)

        return await respond(ctx, "get_server_info", work())

    @mcp.tool(annotations=READ_ONLY)
    async def health_check() -> dict[str, Any]:
        """Verify the integration end to end: USBGuard installed, daemon reachable, and the
        device list parses. Returns per-check results."""

        async def work() -> dict[str, Any]:
            checks: dict[str, Any] = {}
            for name, step in (
                ("usbguard_installed", sys_svc.version(ctx)),
                ("device_list_parses", ctx.devices()),
            ):
                try:
                    await step
                    checks[name] = {"ok": True}
                except IntegrationError as exc:
                    checks[name] = {"ok": False, "code": exc.code.value, "detail": str(exc)}
            return {"healthy": all(c["ok"] for c in checks.values()), "checks": checks}

        return await respond(ctx, "health_check", work())
