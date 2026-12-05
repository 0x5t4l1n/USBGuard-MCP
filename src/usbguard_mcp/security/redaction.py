import re

from ..config import Config
from ..models import Device, Event, Rule

_CONTROL = re.compile(
    "[\\x00-\\x1f\\x7f-\\x9f\\u2028\\u2029\\u200b-\\u200f\\u202a-\\u202e\\u2066-\\u2069]"
)
MAX_TEXT = 128


def clean(value: str | None) -> str | None:
    """Neutralise untrusted device text: no control/bidi characters, bounded length."""
    if value is None:
        return None
    value = _CONTROL.sub("�", value)
    return value if len(value) <= MAX_TEXT else value[: MAX_TEXT - 1] + "…"


def device_view(device: Device, config: Config) -> Device:
    update: dict[str, str | None] = {
        "name": clean(device.name),
        "serial": clean(device.serial),
        "device_hash": clean(device.device_hash),
        "parent_hash": clean(device.parent_hash),
        "port": clean(device.port),
        "connection_type": clean(device.connection_type),
    }
    for key, enabled in {
        "serial": config.redact_serials,
        "device_hash": config.redact_hashes,
        "parent_hash": config.redact_hashes or config.redact_host_ids,
        "port": config.redact_ports,
        "connection_type": config.redact_host_ids,
    }.items():
        if enabled:
            update[key] = None
    return device.model_copy(update=update)


def rule_view(rule: Rule, config: Config) -> Rule:
    hidden = {
        "serial": config.redact_serials,
        "hash": config.redact_hashes,
        "parent-hash": config.redact_hashes or config.redact_host_ids,
        "via-port": config.redact_ports,
        "with-connect-type": config.redact_host_ids,
        "label": config.redact_audit,
        "if": config.redact_audit,
    }
    return rule.model_copy(
        update={
            "attributes": [
                attr.model_copy(update={"values": ["[redacted]"]})
                if hidden.get(attr.name)
                else attr.model_copy(update={"values": [clean(v) or "" for v in attr.values]})
                for attr in rule.attributes
            ]
        }
    )


def event_view(event: Event, config: Config) -> Event:
    return event.model_copy(
        update={
            "device": device_view(event.device, config),
            "rule_id": None if config.redact_audit else event.rule_id,
        }
    )
