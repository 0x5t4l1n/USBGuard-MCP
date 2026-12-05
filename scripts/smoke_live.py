"""Live check against a real USBGuard daemon, printing counts only (no device identifiers).

Usage: python scripts/smoke_live.py COMMAND [args...]
Example: python scripts/smoke_live.py usbguard-mcp
         python scripts/smoke_live.py docker run --rm -i --network host --ipc host --user "$(id -u):$(id -g)" IMAGE
"""

import asyncio
import sys

from fastmcp import Client
from fastmcp.client.transports import StdioTransport


async def main(executable: str, args: list[str]) -> int:
    async with Client(StdioTransport(executable, args)) as client:
        info = (await client.call_tool("get_server_info", {})).structured_content
        assert info is not None and info["data"]["read_only"] is True
        health = (await client.call_tool("health_check", {})).structured_content
        listing = (await client.call_tool("list_usb_devices", {})).structured_content
    assert health is not None and listing is not None
    ok = bool(health["success"] and listing["success"]) and listing["synthetic"] is False
    count = len(listing["data"]["devices"]) if listing["success"] else 0
    error = (listing.get("error") or health.get("error") or {}).get("code")
    print(f"live={ok} synthetic={listing['synthetic']} devices={count} error={error}")
    return 0 if ok else 1


sys.exit(asyncio.run(main(sys.argv[1], sys.argv[2:])))
