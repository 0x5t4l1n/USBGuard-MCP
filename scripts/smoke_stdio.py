"""MCP protocol smoke test over a real STDIO subprocess (mock backend, no USBGuard needed).

Usage: python scripts/smoke_stdio.py /path/to/usbguard-mcp [args...]
Extra arguments replace the default `--mock` (for example `docker run --rm -i IMAGE --mock`).
"""

import asyncio
import sys

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

EXPECTED_TOOLS = 32


async def main(executable: str, args: list[str]) -> None:
    async with Client(StdioTransport(executable, args)) as client:
        tools = await client.list_tools()
        assert len(tools) == EXPECTED_TOOLS, f"expected {EXPECTED_TOOLS} tools, got {len(tools)}"
        info = (await client.call_tool("get_server_info", {})).structured_content
        assert info is not None and info["data"]["read_only"] is True
        listing = (await client.call_tool("list_usb_devices", {})).structured_content
        assert listing is not None and listing["synthetic"] is True
    print(f"OK: {len(tools)} tools, read-only, synthetic mock data")


asyncio.run(main(sys.argv[1], sys.argv[2:] or ["--mock"]))
