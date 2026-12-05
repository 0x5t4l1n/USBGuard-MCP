from pathlib import Path

import pytest

from usbguard_mcp.exceptions import Code, IntegrationError
from usbguard_mcp.parsers.events import parse_events
from usbguard_mcp.parsers.rules import as_device, parse_rows, parse_rule

FIXTURES = Path(__file__).parent.parent / "fixtures"


def test_live_format_fixture_parses() -> None:
    rows = parse_rows((FIXTURES / "list-devices-live-format.txt").read_text())
    devices = [as_device(r) for r in rows]
    assert [d.device_id for d in devices] == [1, 12, 13, 14]
    assert devices[0].vendor_id == "1d6b" and devices[0].interfaces == ["09:00:00"]
    assert devices[1].authorization_status == "block"
    assert devices[1].connection_type == "hotplug" and devices[1].port == "1-2"


def test_rule_with_operators_conditions_and_labels() -> None:
    rule = parse_rule(
        'allow id 1234:* with-interface one-of { 03:*:* 08:06:50 } label "x y" '
        "if !localtime(08:00-18:00)"
    )
    assert rule.target == "allow"
    assert [a.name for a in rule.attributes] == ["id", "with-interface", "label", "if"]
    assert rule.attributes[1].operator == "one-of"
    assert rule.attributes[3].values == ["!localtime(08:00-18:00)"]


def test_escaped_strings_decode_to_utf8() -> None:
    rule = parse_rule('allow name "Caf\\xc3\\xa9 \\"Q\\""', 7)
    assert as_device(rule).name == 'Café "Q"'


@pytest.mark.parametrize(
    "line",
    [
        "",
        "permit id 1:2",
        "allow bogus 1",
        "allow id",
        "allow id 12345:1 with-interface { 08:06:50",
        "allow name {",
        "allow with-interface { }",
        "allow \x01",
        "a" * 9000,
        "allow name 'x' extra }",
    ],
)
def test_malformed_rules_raise_parse_error(line: str) -> None:
    with pytest.raises(IntegrationError) as err:
        parse_rule(line)
    assert err.value.code is Code.PARSE_ERROR


@pytest.mark.parametrize(
    "text", ["1: unrecognized garbage?", "x: allow", "1: allow\n1: block", "1:allow"]
)
def test_malformed_rows(text: str) -> None:
    with pytest.raises(IntegrationError) as err:
        parse_rows(text)
    assert err.value.code is Code.PARSE_ERROR


def test_as_device_rejects_ambiguity() -> None:
    for line in (
        "allow id 1234:0001 id 1234:0002",
        "allow id one-of { 1234:0001 }",
        'allow serial { "a" "b" }',
        "allow id zzzz:0001",
    ):
        with pytest.raises(IntegrationError):
            as_device(parse_rule(line, 1))
    with pytest.raises(IntegrationError):
        as_device(parse_rule("allow", None))


def test_crlf_and_tab_variations() -> None:
    rows = parse_rows("1:\tallow id 1234:0001\r\n2:\tblock id 1234:0002\r\n")
    assert [r.rule_id for r in rows] == [1, 2]


WATCH = """[IPC] Connected
[device] PresenceChanged: id=4
 event=Insert
 target=block
 device_rule=block id 1234:0002 name "X" with-interface { 08:06:50 03:01:01 }
[device] PolicyChanged: id=4
 target_old=block
 target_new=allow
 device_rule=allow id 1234:0002
 rule_id=9
[property] ParameterChanged: name=InsertedDevicePolicy
 value_old=block
 value_new=apply-policy
"""


def test_events_parse_all_kinds() -> None:
    events, partial = parse_events(WATCH)
    assert not partial
    assert [e.kind for e in events] == ["presence_changed", "policy_changed"]
    assert events[1].previous_status == "block" and events[1].rule_id == 9


def test_events_truncated_tail_is_flagged() -> None:
    events, partial = parse_events(WATCH.split(" device_rule")[0])
    assert events == [] and partial


@pytest.mark.parametrize(
    "text",
    [
        "[IPC] Connected\n[device] PresenceChanged: id=1\n bogus=1",
        "[IPC] Connected\n[device] nonsense",
        (
            "[IPC] Connected\n[device] PolicyApplied: id=1\n target_new=allow\n"
            " device_rule=allow id 1:2\n rule_id=x"
        ),
    ],
)
def test_events_malformed(text: str) -> None:
    with pytest.raises(IntegrationError):
        parse_events(text)


def test_events_need_connection_marker() -> None:
    with pytest.raises(IntegrationError) as err:
        parse_events("[device] PresenceChanged: id=1")
    assert err.value.code is Code.DAEMON_UNAVAILABLE


def test_real_daemon_quirks_repeated_interfaces_and_empty_serial() -> None:
    """Observed on a live USBGuard 1.1.4: interfaces repeat per alternate setting; serial may be ''."""
    rows = parse_rows((FIXTURES / "list-devices-live-format.txt").read_text())
    camera, reader = (as_device(r) for r in rows[2:])
    assert camera.interfaces == ["0e:01:00", "0e:02:00", "fe:01:01"]  # deduplicated, order kept
    assert reader.serial == "" and reader.interfaces == ["ff:00:00"]
