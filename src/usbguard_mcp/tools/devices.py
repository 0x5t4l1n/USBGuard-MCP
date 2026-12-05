import re
from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from ..models import Device
from ..security import validation as v
from ..security.redaction import device_view
from ..services import device_service as ds
from ..services.context import Context
from ._common import READ_ONLY, respond

Limit = Annotated[int, Field(ge=1, le=500, description="Maximum devices to return.")]
DeviceId = Annotated[
    int,
    Field(
        ge=1,
        le=4294967295,
        description=(
            "USBGuard's internal device-rule ID (the number before the colon in `list-devices`). "
            "This is NOT the USB vendor/product ID."
        ),
    ),
]


def register(mcp: FastMCP, ctx: Context) -> None:
    def view(device: Device) -> dict[str, Any]:
        return device_view(device, ctx.config).model_dump()

    async def listing(tool: str, status: str | None, limit: int) -> dict[str, Any]:
        async def work() -> tuple[dict[str, Any], list[str]]:
            n = v.bounded_int(limit, "limit", 1, 500)
            devices = await ctx.devices()
            if status is not None:
                devices = ds.by_status(devices, status)
            return (
                {
                    "devices": [view(d) for d in devices[:n]],
                    "total": len(devices),
                    "truncated": len(devices) > n,
                },
                ["Lists devices currently known to the USBGuard daemon."],
            )

        return await respond(ctx, tool, work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def list_usb_devices(limit: Limit = 100) -> dict[str, Any]:
        """List USB devices recognized by USBGuard (`usbguard list-devices`), all statuses.
        `device_id` is USBGuard's internal ID, distinct from `vendor_id`/`product_id`."""
        return await listing("list_usb_devices", None, limit)

    @mcp.tool(annotations=READ_ONLY)
    async def list_allowed_devices(limit: Limit = 100) -> dict[str, Any]:
        """List devices USBGuard currently authorizes (target `allow`)."""
        return await listing("list_allowed_devices", "allow", limit)

    @mcp.tool(annotations=READ_ONLY)
    async def list_blocked_devices(limit: Limit = 100) -> dict[str, Any]:
        """List devices USBGuard currently blocks (target `block`): present but not authorized."""
        return await listing("list_blocked_devices", "block", limit)

    @mcp.tool(annotations=READ_ONLY)
    async def list_rejected_devices(limit: Limit = 100) -> dict[str, Any]:
        """List devices with target `reject` where observable. Rejected devices are removed from
        the system, so the daemon list usually omits them; entries may also come from events
        this server observed (see `source`) and may no longer be present."""

        async def work() -> tuple[dict[str, Any], list[str]]:
            n = v.bounded_int(limit, "limit", 1, 500)
            current = ds.by_status(await ctx.devices(), "reject")
            seen = {d.device_id for d in current}
            entries = [{**view(d), "source": "device_list"} for d in current]
            for e in ctx.events:
                if e.status == "reject" and e.device.device_id not in seen:
                    seen.add(e.device.device_id)
                    entries.append(
                        {**view(e.device), "source": "observed_event", "currently_present": None}
                    )
            return (
                {"devices": entries[:n], "total": len(entries)},
                [
                    (
                        "A device missing from this list is not proof it was never rejected: "
                        "only the live list and this session's event buffer are consulted."
                    )
                ],
            )

        return await respond(ctx, "list_rejected_devices", work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def inspect_usb_device(device_id: DeviceId) -> dict[str, Any]:
        """Return all observable attributes of one device plus its classification and a
        `baseline_template` usable with detect_identity_changes."""

        async def work() -> dict[str, Any]:
            device = ds.find(await ctx.devices(), v.device_id(device_id))
            identifiers = not (ctx.config.redact_serials or ctx.config.redact_hashes)
            return {
                "device": view(device),
                "classification": ds.classify(device),
                "baseline_template": ds.baseline_template(device, include_identifiers=identifiers),
            }

        return await respond(ctx, "inspect_usb_device", work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def search_usb_devices(
        name: Annotated[str | None, Field(max_length=128)] = None,
        vendor_id: Annotated[str | None, Field(pattern=r"^[0-9a-fA-F]{4}$")] = None,
        product_id: Annotated[str | None, Field(pattern=r"^[0-9a-fA-F]{4}$")] = None,
        interface: Annotated[
            str | None, Field(max_length=8, description="Interface prefix, e.g. 08 or 03:01")
        ] = None,
        status: Annotated[str | None, Field(pattern=r"^(allow|block|reject)$")] = None,
        category: Annotated[
            str | None,
            Field(
                max_length=40,
                description=("Classification, e.g. mass_storage, keyboard, composite_device"),
            ),
        ] = None,
        limit: Limit = 100,
    ) -> dict[str, Any]:
        """Search devices by name substring, vendor/product ID, interface prefix, status or
        classification. Filters are ANDed. Serial search is intentionally unsupported so serials
        cannot be probed one value at a time."""

        async def work() -> dict[str, Any]:
            n = v.bounded_int(limit, "limit", 1, 500)
            if not any(
                x is not None for x in (name, vendor_id, product_id, interface, status, category)
            ):
                raise v.invalid("Provide at least one search filter.")
            if interface is not None and not _prefix(interface):
                raise v.invalid("interface must look like 08, 08:06 or 08:06:50.")
            found = ds.search(
                await ctx.devices(),
                name=v.text(name, "name") if name is not None else None,
                vendor_id=v.hex_id(vendor_id, "vendor_id") if vendor_id is not None else None,
                product_id=v.hex_id(product_id, "product_id") if product_id is not None else None,
                interface=interface,
                category=category,
                status=v.status(status) if status is not None else None,
            )
            return {"devices": [view(d) for d in found[:n]], "total": len(found)}

        return await respond(ctx, "search_usb_devices", work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def get_device_statistics() -> dict[str, Any]:
        """Summarize devices by authorization status, interface class and classification."""

        async def work() -> dict[str, Any]:
            return ds.statistics(await ctx.devices())

        return await respond(ctx, "get_device_statistics", work())

    @mcp.tool(annotations=READ_ONLY)
    async def classify_usb_device(device_id: DeviceId) -> dict[str, Any]:
        """Identify probable device categories from USB interface class codes, with per-interface
        reasoning, confidence and limitations. Composite devices list every function."""

        async def work() -> dict[str, Any]:
            return ds.classify(ds.find(await ctx.devices(), v.device_id(device_id)))

        return await respond(ctx, "classify_usb_device", work())

    @mcp.tool(annotations=READ_ONLY)
    async def compare_usb_devices(
        first_device_id: DeviceId, second_device_id: DeviceId
    ) -> dict[str, Any]:
        """Compare observable attributes of two devices (IDs, status, interfaces). Serial and hash
        equality are reported as booleans only."""

        async def work() -> dict[str, Any]:
            devices = await ctx.devices()
            return ds.compare(
                ds.find(devices, v.device_id(first_device_id)),
                ds.find(devices, v.device_id(second_device_id)),
            )

        return await respond(ctx, "compare_usb_devices", work())


def _prefix(value: str) -> bool:
    return re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){0,2}", value) is not None
