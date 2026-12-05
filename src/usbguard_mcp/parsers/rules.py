import re
from typing import Literal

from pydantic import ValidationError

from ..exceptions import Code, IntegrationError
from ..models import Attribute, Device, Rule

TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|!?[\w-]+\((?:[^()]+)\)|[{}]|[^\s{}"]+')
ROW = re.compile(r"([0-9]{1,10}):[ \t]+(.+)")
OPERATORS = {"all-of", "one-of", "none-of", "equals", "equals-ordered", "match-all"}
ATTRIBUTES = {
    "id",
    "serial",
    "name",
    "hash",
    "parent-hash",
    "via-port",
    "with-interface",
    "with-connect-type",
    "if",
    "label",
}
INTERFACE = re.compile(r"[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}")
ESCAPED = re.compile(r'\\(?:x([0-9a-fA-F]{2})|(["\\]))')


def malformed() -> IntegrationError:
    return IntegrationError(
        Code.PARSE_ERROR, "USBGuard returned an unsupported or malformed record."
    )


def parse_rule(line: str, rule_id: int | None = None) -> Rule:
    if not line or len(line) > 8192 or any(ord(char) < 32 and char != "\t" for char in line):
        raise malformed()
    tokens: list[str] = []
    stop = 0
    for match in TOKEN.finditer(line):
        if line[stop : match.start()].strip():
            raise malformed()
        tokens.append(match.group())
        stop = match.end()
    if line[stop:].strip() or not tokens:
        raise malformed()
    target = tokens.pop(0)
    if target not in ("allow", "block", "reject"):
        raise malformed()
    attributes = []
    index = 0
    while index < len(tokens):
        name = tokens[index]
        index += 1
        if name not in ATTRIBUTES or index >= len(tokens):
            raise malformed()
        operator = None
        if tokens[index] in OPERATORS:
            operator = tokens[index]
            index += 1
        if index >= len(tokens):
            raise malformed()
        if tokens[index] == "{":
            end = index + 1
            while end < len(tokens) and tokens[end] != "}":
                end += 1
            if end == len(tokens):
                raise malformed()
            values = tokens[index + 1 : end]
            index = end + 1
        else:
            values = [tokens[index]]
            index += 1
        if not values or any(value in ("{", "}") for value in values):
            raise malformed()
        attributes.append(Attribute(name=name, operator=operator, values=values))
    try:
        return Rule.model_validate({"target": target, "rule_id": rule_id, "attributes": attributes})
    except ValidationError:
        raise malformed() from None


def parse_rows(output: str) -> list[Rule]:
    rows = []
    seen = set()
    for line in output.split("\n"):
        if not line.strip():
            continue
        match = ROW.fullmatch(line.rstrip("\r"))
        if match is None:
            raise malformed()
        identifier = int(match[1])
        if identifier in seen:
            raise malformed()
        seen.add(identifier)
        rows.append(parse_rule(match[2], identifier))
    return rows


def _string(value: str) -> str:
    if not value.startswith('"'):
        return value
    raw = value[1:-1]
    # USBGuard prints escaped bytes. Decode consecutive bytes together as UTF-8.
    pieces = bytearray()
    cursor = 0
    for match in ESCAPED.finditer(raw):
        pieces.extend(raw[cursor : match.start()].encode())
        pieces.extend(bytes.fromhex(match[1]) if match[1] else match[2].encode())
        cursor = match.end()
    pieces.extend(raw[cursor:].encode())
    return pieces.decode("utf-8", errors="replace")


def as_device(rule: Rule) -> Device:
    if rule.rule_id is None:
        raise malformed()
    values = {}
    for attr in rule.attributes:
        if attr.name in values or attr.operator not in (None, "equals"):
            raise malformed()
        values[attr.name] = attr.values
    fields = {}
    names: dict[
        str, Literal["name", "serial", "device_hash", "parent_hash", "port", "connection_type"]
    ] = {
        "name": "name",
        "serial": "serial",
        "hash": "device_hash",
        "parent-hash": "parent_hash",
        "via-port": "port",
        "with-connect-type": "connection_type",
    }
    for key, field in names.items():
        if key in values:
            if len(values[key]) != 1:
                raise malformed()
            fields[field] = _string(values[key][0])
    identifiers = values.get("id", [])
    if identifiers and (
        len(identifiers) != 1 or not re.fullmatch(r"[0-9a-fA-F]{4}:[0-9a-fA-F]{4}", identifiers[0])
    ):
        raise malformed()
    vid, pid = identifiers[0].lower().split(":") if identifiers else (None, None)
    # USBGuard repeats an interface once per alternate setting; rules treat the attribute as a set.
    interfaces = list(dict.fromkeys(value.lower() for value in values.get("with-interface", [])))
    try:
        return Device.model_validate(
            {
                **fields,
                "device_id": rule.rule_id,
                "authorization_status": rule.target,
                "vendor_id": vid,
                "product_id": pid,
                "interfaces": interfaces,
            }
        )
    except ValidationError:
        raise malformed() from None
