"""Validation of every user-controlled tool argument."""

import re

from ..exceptions import Code, IntegrationError

MAX_QUERY = 128
MAX_RULE = 1024
_HEX4 = re.compile(r"[0-9a-fA-F]{4}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_STATUSES = ("allow", "block", "reject")


def invalid(message: str) -> IntegrationError:
    return IntegrationError(Code.INVALID_ARGUMENT, message)


def device_id(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 4294967295:
        raise invalid("device_id must be an integer between 1 and 4294967295.")
    return value


def hex_id(value: object, label: str) -> str:
    if not isinstance(value, str) or _HEX4.fullmatch(value) is None:
        raise invalid(f"{label} must be exactly four hexadecimal digits.")
    return value.lower()


def status(value: object) -> str:
    if value not in _STATUSES:
        raise invalid("status must be one of allow, block, reject.")
    assert isinstance(value, str)
    return value


def text(value: object, label: str, *, limit: int = MAX_QUERY) -> str:
    if not isinstance(value, str) or not value.strip():
        raise invalid(f"{label} must be a non-empty string.")
    if len(value) > limit:
        raise invalid(f"{label} exceeds {limit} characters.")
    if _CONTROL.search(value):
        raise invalid(f"{label} must not contain control characters.")
    return value


def bounded_int(value: object, label: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise invalid(f"{label} must be an integer between {low} and {high}.")
    return value


def bounded_float(value: object, label: str, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not low <= value <= high:
        raise invalid(f"{label} must be a number between {low} and {high}.")
    return float(value)


def rule_text(value: object) -> str:
    """A proposed rule is only ever parsed in-process; it is never sent to USBGuard."""
    rule = text(value, "rule", limit=MAX_RULE)
    assert isinstance(rule, str)
    if not rule.isascii() and not rule.isprintable():
        raise invalid("rule must be printable text.")
    return rule.strip()
