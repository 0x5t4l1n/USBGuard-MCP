import asyncio

from ..config import Scenario
from ..exceptions import Code, IntegrationError
from .base import Operation

DEVICES = """1: allow id 1234:0001 name "Demo Drive" serial "SYNTHETIC-001" hash "demo-hash" via-port "1-1" with-interface 08:06:50
2: block id 1234:0002 name "Blocked Demo" with-interface { 08:06:50 03:01:01 }
3: allow id 1234:0003 name "Demo Keyboard" with-interface 03:01:01
4: allow id 1234:0004 name "Demo Mouse" with-interface 03:01:02
5: allow id 1234:0005 name "Internal Demo Camera" with-interface { 0e:01:00 0e:02:00 }
6: allow id 1234:0006 name "Demo Bluetooth" with-interface e0:01:01
7: allow id 1234:0007 name "Demo Headset" with-interface { 01:01:00 03:00:00 }
"""
RULES = """1: allow id 1234:0001 with-interface equals { 08:06:50 }
2: allow id 1234:0001 with-interface equals { 08:06:50 }
3: block id 1234:0001 with-interface equals { 08:06:50 }
4: allow with-interface one-of { 03:*:* }
5: block
"""
WATCH = """[IPC] Connected
[device] PresenceChanged: id=2
 event=Insert
 target=block
 device_rule=block id 1234:0002 name "Blocked Demo" with-interface { 08:06:50 03:01:01 }
[device] PolicyApplied: id=2
 target_new=block
 device_rule=block id 1234:0002
 rule_id=5
"""


class MockBackend:
    def __init__(self, scenario: Scenario):
        self.scenario = scenario

    async def read(self, operation: Operation, *, seconds: float = 3) -> str:
        if operation is Operation.VERSION:
            return "usbguard 1.1.4 (synthetic)\n"
        if self.scenario == "unavailable":
            raise IntegrationError(
                Code.DAEMON_UNAVAILABLE, "Synthetic USBGuard daemon unavailable."
            )
        if self.scenario == "denied":
            raise IntegrationError(Code.PERMISSION_DENIED, "Synthetic USBGuard IPC access denied.")
        if operation is Operation.RULES:
            return RULES
        if operation is Operation.WATCH:
            await asyncio.sleep(min(seconds, 0.02))
            if self.scenario == "empty":
                return "[IPC] Connected"
            if self.scenario == "disconnected":
                return WATCH.replace("event=Insert", "event=Remove")
            if self.scenario == "malformed":
                return "[IPC] Connected\n[device] unexpected format"
            return WATCH
        if self.scenario == "empty":
            return ""
        if self.scenario == "malformed":
            return "1: unrecognized output"
        if self.scenario == "disconnected":
            return "\n".join(DEVICES.splitlines()[1:])
        if self.scenario == "variations":
            return DEVICES.replace(": ", ":\t").replace("\n", "\r\n")
        return DEVICES
