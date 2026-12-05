import re
from datetime import UTC, datetime

from pydantic import ValidationError

from ..exceptions import Code, IntegrationError
from ..models import Event
from .rules import as_device, malformed, parse_rule

HEAD = re.compile(r"\[device\] (PresenceChanged|PolicyChanged|PolicyApplied): id=(\d{1,10})")
KIND = {
    "PresenceChanged": "presence_changed",
    "PolicyChanged": "policy_changed",
    "PolicyApplied": "policy_applied",
}


def parse_events(output: str) -> tuple[list[Event], bool]:
    lines = output.split("\n")
    if "[IPC] Connected" not in lines:
        raise IntegrationError(
            Code.DAEMON_UNAVAILABLE, "USBGuard watch did not confirm IPC connection."
        )
    events = []
    partial = False
    for index, line in enumerate(lines):
        if not line.startswith("[device]"):
            continue
        match = HEAD.fullmatch(line)
        if match is None:
            raise malformed()
        event, identifier = match.groups()
        names = {
            "PresenceChanged": ("event", "target", "device_rule"),
            "PolicyChanged": ("target_old", "target_new", "device_rule", "rule_id"),
            "PolicyApplied": ("target_new", "device_rule", "rule_id"),
        }[event]
        values = {}
        for offset, name in enumerate(names, 1):
            position = index + offset
            prefix = f" {name}="
            if position >= len(lines) or all(not item for item in lines[position:]):
                partial = True
                break
            if not lines[position].startswith(prefix):
                raise malformed()
            values[name] = lines[position][len(prefix) :]
        if len(values) != len(names):
            continue
        rule_id = values.get("rule_id")
        if rule_id is not None and not re.fullmatch(r"[0-9]{1,10}", rule_id):
            raise malformed()
        try:
            events.append(
                Event.model_validate(
                    {
                        "collected_at": datetime.now(UTC),
                        "kind": KIND[event],
                        "device_id": int(identifier),
                        "status": values.get("target_new", values.get("target")),
                        "previous_status": values.get("target_old"),
                        "presence": values.get("event"),
                        "rule_id": int(rule_id) if rule_id is not None else None,
                        "device": as_device(parse_rule(values["device_rule"], int(identifier))),
                    }
                )
            )
        except ValidationError:
            raise malformed() from None
    return events, partial
