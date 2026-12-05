from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from ..security import validation as v
from ..security.redaction import event_view
from ..services import audit_service as audit
from ..services import event_service as es
from ..services.context import Context
from ._common import OBSERVING, READ_ONLY, respond

TIMESTAMP_NOTE = (
    "Event order is reliable, timestamps are not: USBGuard watch provides none, so collected_at "
    "is when this server parsed the window, not when the event happened."
)
NO_HISTORY = (
    "Events come from a bounded in-memory buffer filled by collect_usb_events since "
    "this server started. No historical journal is queried."
)


def register(mcp: FastMCP, ctx: Context) -> None:
    def views(events: list[Any]) -> list[dict[str, Any]]:
        return [event_view(e, ctx.config).model_dump() for e in events]

    @mcp.tool(annotations=OBSERVING)
    async def collect_usb_events(
        seconds: Annotated[float, Field(ge=0.1, le=30, description="Observation window.")] = 5,
    ) -> dict[str, Any]:
        """Listen for USBGuard events for a bounded time window (`usbguard watch`), add them to the
        bounded buffer and return them. Cancellable; the child process is always terminated."""

        async def work() -> tuple[dict[str, Any], list[str]]:
            window = v.bounded_float(seconds, "seconds", 0.1, 30)
            events, partial = await es.collect(ctx, window)
            warnings = [TIMESTAMP_NOTE]
            if partial:
                warnings.append("The final event was cut off by the window and was dropped.")
            return {
                "events": views(events),
                "total": len(events),
                "window_seconds": window,
                "buffered": len(ctx.events),
            }, warnings

        return await respond(ctx, "collect_usb_events", work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def get_recent_usb_events(
        limit: Annotated[int, Field(ge=1, le=500)] = 50,
        device_id: Annotated[int | None, Field(ge=1, le=4294967295)] = None,
        status: Annotated[str | None, Field(pattern=r"^(allow|block|reject)$")] = None,
    ) -> dict[str, Any]:
        """Return events from the bounded in-memory buffer (empty until collect_usb_events has
        run). Does not read history."""

        async def work() -> tuple[dict[str, Any], list[str]]:
            n = v.bounded_int(limit, "limit", 1, 500)
            items = es.recent(
                ctx,
                n,
                v.device_id(device_id) if device_id is not None else None,
                v.status(status) if status is not None else None,
            )
            return {"events": views(items), "total": len(items), "buffer_size": len(ctx.events)}, [
                NO_HISTORY
            ]

        return await respond(ctx, "get_recent_usb_events", work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def get_event_statistics() -> dict[str, Any]:
        """Summarize the events currently in the buffer by kind, status and presence."""

        async def work() -> tuple[dict[str, Any], list[str]]:
            return es.statistics(list(ctx.events)), [NO_HISTORY]

        return await respond(ctx, "get_event_statistics", work())

    @mcp.tool(annotations=READ_ONLY)
    async def analyze_usb_activity() -> dict[str, Any]:
        """Analyze buffered authorization activity: devices allowed, blocked or rejected, and
        repeated re-insertions."""

        async def work() -> tuple[dict[str, Any], list[str]]:
            return audit.activity(list(ctx.events)), [NO_HISTORY]

        return await respond(ctx, "analyze_usb_activity", work())
