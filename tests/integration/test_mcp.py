import asyncio
import json
import os
import sys
from typing import Any

import pytest
from fastmcp import Client

from usbguard_mcp.config import Config
from usbguard_mcp.server import build_server

EXPECTED_TOOLS = {
    "get_usbguard_version",
    "get_system_status",
    "check_permissions",
    "get_server_info",
    "health_check",
    "list_usb_devices",
    "list_allowed_devices",
    "list_blocked_devices",
    "list_rejected_devices",
    "inspect_usb_device",
    "search_usb_devices",
    "get_device_statistics",
    "classify_usb_device",
    "compare_usb_devices",
    "list_policy_rules",
    "inspect_policy_rule",
    "analyze_security_policy",
    "detect_duplicate_rules",
    "detect_permissive_rules",
    "detect_policy_conflicts",
    "recommend_policy_improvements",
    "preview_policy_rule",
    "assess_usb_security",
    "detect_suspicious_interfaces",
    "detect_composite_devices",
    "analyze_device_risk",
    "detect_identity_changes",
    "generate_security_report",
    "collect_usb_events",
    "get_recent_usb_events",
    "get_event_statistics",
    "analyze_usb_activity",
}


async def call(c: Client, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:  # type: ignore[type-arg]
    r = await c.call_tool(name, args or {}, raise_on_error=False)
    assert r.structured_content is not None, r
    return r.structured_content


async def test_discovery(client: Client) -> None:  # type: ignore[type-arg]
    assert {t.name for t in await client.list_tools()} == EXPECTED_TOOLS
    assert all(t.description and len(t.description) > 30 for t in await client.list_tools())
    assert len(await client.list_resources()) == 6
    assert {p.name for p in await client.list_prompts()} == {
        "audit_usb_security",
        "investigate_usb_device",
        "review_usb_policy",
        "analyze_recent_usb_activity",
        "generate_usb_security_report",
    }


async def test_every_response_has_the_standard_envelope(client: Client) -> None:  # type: ignore[type-arg]
    args = {
        "inspect_usb_device": {"device_id": 1},
        "classify_usb_device": {"device_id": 1},
        "analyze_device_risk": {"device_id": 1},
        "inspect_policy_rule": {"rule_id": 1},
        "compare_usb_devices": {"first_device_id": 1, "second_device_id": 2},
        "search_usb_devices": {"name": "demo"},
        "preview_policy_rule": {"rule": "allow"},
        "collect_usb_events": {"seconds": 0.1},
        "detect_identity_changes": {"device_id": 1, "baseline": {"interfaces": []}},
    }
    for tool in EXPECTED_TOOLS:
        out = await call(client, tool, args.get(tool))
        assert set(out) == {"success", "tool", "synthetic", "data", "warnings", "error"}, tool
        assert out["success"] is True and out["error"] is None and out["synthetic"] is True
        assert any("SYNTHETIC" in w for w in out["warnings"]), tool


async def test_device_semantics(client: Client) -> None:  # type: ignore[type-arg]
    allowed = await call(client, "list_allowed_devices")
    assert all(d["authorization_status"] == "allow" for d in allowed["data"]["devices"])
    blocked = await call(client, "list_blocked_devices")
    assert [d["device_id"] for d in blocked["data"]["devices"]] == [2]
    d = (await call(client, "inspect_usb_device", {"device_id": 2}))["data"]
    assert d["device"]["device_id"] == 2 and d["device"]["vendor_id"] == "1234"
    assert d["classification"]["category"] == "composite_device"
    missing = await call(client, "inspect_usb_device", {"device_id": 4242})
    assert missing["error"]["code"] == "DEVICE_NOT_FOUND"
    pol = await call(client, "inspect_policy_rule", {"rule_id": 4242})
    assert pol["error"]["code"] == "RULE_NOT_FOUND"


async def test_policy_and_security_content(client: Client) -> None:  # type: ignore[type-arg]
    conflicts = await call(client, "detect_policy_conflicts")
    assert "CONFLICTING_RULE" in {f["code"] for f in conflicts["data"]["findings"]}
    perm = await call(client, "detect_permissive_rules")
    assert "INTERFACE_WILDCARD_ALLOW" in {f["code"] for f in perm["data"]["findings"]}
    rec = await call(client, "recommend_policy_improvements")
    assert rec["data"]["applied"] is False
    for tool in ("assess_usb_security", "generate_security_report"):
        data = (await call(client, tool))["data"]
        assert data["overall_severity"] in {"high", "medium", "low", "informational"}
        for f in data.get("findings") or data["top_findings"]:
            assert {"evidence", "severity", "confidence", "limitations", "remediation"} <= set(f)


async def test_event_buffer_flow(client: Client) -> None:  # type: ignore[type-arg]
    assert (await call(client, "get_recent_usb_events"))["data"]["total"] == 0
    collected = await call(client, "collect_usb_events", {"seconds": 0.1})
    assert collected["data"]["total"] == 2
    assert (await call(client, "get_recent_usb_events", {"device_id": 2}))["data"]["total"] == 2
    stats = (await call(client, "get_event_statistics"))["data"]
    assert stats["by_kind"] == {"presence_changed": 1, "policy_applied": 1}
    act = (await call(client, "analyze_usb_activity"))["data"]
    assert act["devices_blocked"] == [2] and "historical" in " ".join(act["limitations"]).lower()


@pytest.mark.parametrize(
    ("scenario", "tool", "code"),
    [
        ("unavailable", "list_usb_devices", "DAEMON_UNAVAILABLE"),
        ("denied", "list_policy_rules", "PERMISSION_DENIED"),
        ("malformed", "list_usb_devices", "PARSE_ERROR"),
        ("malformed", "collect_usb_events", "PARSE_ERROR"),
    ],
)
async def test_failures_are_reported_never_fabricated(scenario: str, tool: str, code: str) -> None:
    async with Client(build_server(Config(backend="mock", scenario=scenario))) as c:  # type: ignore[arg-type]
        out = await call(c, tool)
    assert out["success"] is False and out["data"] is None and out["error"]["code"] == code


async def test_scenarios_empty_disconnected_variations() -> None:
    async def devices(scenario: str) -> list[dict[str, Any]]:
        async with Client(build_server(Config(backend="mock", scenario=scenario))) as c:  # type: ignore[arg-type]
            return (await call(c, "list_usb_devices"))["data"]["devices"]

    assert await devices("empty") == []
    assert len(await devices("disconnected")) == 6
    assert len(await devices("variations")) == 7


async def test_permission_diagnostics_explain_and_never_change() -> None:
    async with Client(build_server(Config(backend="mock", scenario="denied"))) as c:  # type: ignore[arg-type]
        out = (await call(c, "check_permissions"))["data"]
        status = (await call(c, "get_system_status"))["data"]
        health = (await call(c, "health_check"))["data"]
    assert out["all_available"] is False
    assert "Policy=list" in json.dumps(out) and "modify" in out["guidance"][0]
    assert "read-only" in out["guidance"][0]
    assert status["daemon_reachable"] is False and health["healthy"] is False


async def test_resources_and_prompts(client: Client) -> None:  # type: ignore[type-arg]
    for uri in (
        "usbguard://system/status",
        "usbguard://devices",
        "usbguard://policies",
        "usbguard://events/recent",
        "usbguard://security/summary",
    ):
        payload = json.loads((await client.read_resource(uri))[0].text)  # type: ignore[union-attr]
        assert payload["success"] is True and payload["synthetic"] is True, uri
    doc = (await client.read_resource("usbguard://documentation"))[0].text  # type: ignore[union-attr]
    assert "read-only" in doc.lower() and "untrusted" in doc.lower()
    for name, args in (
        ("audit_usb_security", {}),
        ("investigate_usb_device", {"device_id": "3"}),
        ("review_usb_policy", {}),
        ("analyze_recent_usb_activity", {"seconds": "99"}),
        ("generate_usb_security_report", {}),
    ):
        text = (await client.get_prompt(name, args)).messages[0].content.text  # type: ignore[union-attr]
        assert "untrusted" in text and "do not attempt to authorize" in text.lower(), name
    seconds = await client.get_prompt("analyze_recent_usb_activity", {"seconds": "99"})
    assert "seconds=30" in seconds.messages[0].content.text  # type: ignore[union-attr]


async def test_cancellation_is_graceful(client: Client) -> None:  # type: ignore[type-arg]
    task = asyncio.create_task(client.call_tool("collect_usb_events", {"seconds": 5}))
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert (await call(client, "health_check"))["data"]["healthy"] is True


async def test_stdio_transport_end_to_end() -> None:
    """Real subprocess over STDIO: protocol on stdout only, mock must be explicit."""
    from fastmcp.client.transports import StdioTransport

    transport = StdioTransport(
        sys.executable,
        ["-m", "usbguard_mcp", "--mock"],
        env={**os.environ, "USBGUARD_MCP_REDACT_SERIALS": "true"},
    )
    async with Client(transport) as c:
        assert len(await c.list_tools()) == 32
        out = await call(c, "get_server_info")
        assert out["data"]["read_only"] is True and out["data"]["synthetic"] is True
        assert (await call(c, "list_usb_devices"))["data"]["total"] == 7


async def test_event_timestamps_are_labelled_as_collection_time(client: Client) -> None:  # type: ignore[type-arg]
    out = await call(client, "collect_usb_events", {"seconds": 0.1})
    assert any("timestamps are not" in w for w in out["warnings"])
    assert all("collected_at" in e and "observed_at" not in e for e in out["data"]["events"])
