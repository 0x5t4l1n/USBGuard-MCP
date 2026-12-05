"""Bounded event collection and statistics."""

from collections import Counter
from typing import Any

from ..backends.base import Operation
from ..models import Event
from ..parsers.events import parse_events
from .context import Context


async def collect(ctx: Context, seconds: float) -> tuple[list[Event], bool]:
    """Run one bounded ``usbguard watch``. Cancellation propagates and kills the child."""
    events, partial = parse_events(await ctx.backend.read(Operation.WATCH, seconds=seconds))
    ctx.events.extend(events)
    return events, partial


def recent(
    ctx: Context, limit: int, device_id: int | None = None, status: str | None = None
) -> list[Event]:
    items = [
        e
        for e in ctx.events
        if (device_id is None or e.device_id == device_id)
        and (status is None or e.status == status)
    ]
    return items[-limit:]


def statistics(events: list[Event]) -> dict[str, Any]:
    return {
        "total": len(events),
        "by_kind": dict(Counter(e.kind for e in events)),
        "by_status": dict(Counter(e.status for e in events)),
        "by_presence": dict(Counter(e.presence for e in events if e.presence)),
        "distinct_devices": len({e.device_id for e in events}),
        "first_collected": min((e.collected_at for e in events), default=None),
        "last_collected": max((e.collected_at for e in events), default=None),
    }
