"""Behaviour when only part of the integration works (e.g. policy unreadable)."""

from typing import Any

import pytest
from fastmcp import Client

from usbguard_mcp.backends.base import Operation
from usbguard_mcp.backends.mock import DEVICES
from usbguard_mcp.config import Config
from usbguard_mcp.exceptions import Code, IntegrationError
from usbguard_mcp.server import build_server
from usbguard_mcp.services import system_service
from usbguard_mcp.services.context import Context

WATCH_REJECT = (
    "[IPC] Connected\n[device] PresenceChanged: id=40\n event=Insert\n target=reject\n"
    ' device_rule=reject id 9999:0001 name "Gone"\n'
)


class Partial:
    def __init__(self, *, rules_error: Code | None = None, version: str = "usbguard 1.1.4\n"):
        self.rules_error, self.version = rules_error, version

    async def read(self, operation: Operation, *, seconds: float = 3) -> str:
        if operation is Operation.VERSION:
            return self.version
        if operation is Operation.DEVICES:
            return DEVICES
        if operation is Operation.WATCH:
            return WATCH_REJECT
        if self.rules_error:
            raise IntegrationError(self.rules_error, "no policy access")
        return "1: allow\n"


async def call(c: Client, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:  # type: ignore[type-arg]
    result = await c.call_tool(name, args or {}, raise_on_error=False)
    assert result.structured_content is not None
    return result.structured_content


async def test_report_degrades_without_policy_access() -> None:
    backend = Partial(rules_error=Code.PERMISSION_DENIED)
    async with Client(build_server(Config(backend="cli"), backend=backend)) as c:
        out = await call(c, "generate_security_report")
        assess = await call(c, "assess_usb_security")
        preview = await call(c, "preview_policy_rule", {"rule": "allow"})
        perms = (await call(c, "check_permissions"))["data"]["capabilities"]
    assert out["success"] and out["data"]["policy_analyzed"] is False
    assert any("PERMISSION_DENIED" in w for w in out["warnings"] + assess["warnings"])
    assert preview["success"] and any("not analyzed" in w for w in preview["warnings"])
    assert perms["list_devices"]["available"] and not perms["list_policy"]["available"]
    assert out["synthetic"] is False  # real backend path is never labelled synthetic


async def test_rejected_devices_include_observed_events() -> None:
    async with Client(build_server(Config(backend="cli"), backend=Partial())) as c:
        await call(c, "collect_usb_events", {"seconds": 0.1})
        out = (await call(c, "list_rejected_devices"))["data"]
    assert [d["source"] for d in out["devices"]] == ["observed_event"]
    assert out["devices"][0]["currently_present"] is None


async def test_unparseable_version_is_a_parse_error() -> None:
    ctx = Context(Config(backend="cli"), Partial(version="garbage\n"))
    with pytest.raises(IntegrationError) as err:
        await system_service.version(ctx)
    assert err.value.code is Code.PARSE_ERROR


async def test_status_when_usbguard_missing() -> None:
    class Missing:
        async def read(self, operation: Operation, *, seconds: float = 3) -> str:
            raise IntegrationError(Code.USBGUARD_NOT_INSTALLED, "missing")

    status = await system_service.status(Context(Config(backend="cli"), Missing()))
    assert status["usbguard_installed"] is False and status["daemon_reachable"] is False
    assert status["usbguard_error"] == "USBGUARD_NOT_INSTALLED"
