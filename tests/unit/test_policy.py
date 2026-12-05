import pytest

from usbguard_mcp.exceptions import Code, IntegrationError
from usbguard_mcp.parsers.rules import parse_rows
from usbguard_mcp.services import policy_service as ps


def rules(*lines: str):  # type: ignore[no-untyped-def]
    return parse_rows("\n".join(f"{i}: {line}" for i, line in enumerate(lines, 1)))


def codes(findings) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.code for f in findings]


def test_duplicate_and_shadow_and_conflict() -> None:
    r = rules(
        "allow id 1234:0001",
        "allow id 1234:0001",
        "block id 1234:0001",
        "allow id 1234:*",
        "block id 1234:0009",
    )
    found = ps.duplicates_and_shadowing(r)
    by_later = {f.evidence["later_rule_id"]: f for f in found}
    assert by_later[2].code == "DUPLICATE_RULE"
    assert by_later[3].code == "CONFLICTING_RULE" and by_later[3].severity == "medium"
    assert by_later[5].code == "CONFLICTING_RULE"  # 1234:* allow shadows later specific block
    assert 4 not in by_later  # a broader rule after a narrow one is not shadowed


def test_first_match_wins_ordering() -> None:
    narrow_first = rules("block id 1234:0001", "allow id 1234:*")
    assert ps.duplicates_and_shadowing(narrow_first) == []
    assert codes(ps.ordered_exceptions(narrow_first)) == ["ORDERED_EXCEPTION"]
    broad_first = rules("allow id 1234:*", "block id 1234:0001")
    assert codes(ps.duplicates_and_shadowing(broad_first)) == ["CONFLICTING_RULE"]


def test_conditional_earlier_rule_never_shadows() -> None:
    r = rules("allow id 1234:0001 if localtime(08:00-18:00)", "block id 1234:0001")
    assert ps.duplicates_and_shadowing(r) == []


def test_label_is_ignored_for_matching() -> None:
    r = rules('allow id 1234:0001 label "a"', 'allow id 1234:0001 label "b"')
    assert codes(ps.duplicates_and_shadowing(r)) == ["DUPLICATE_RULE"]


@pytest.mark.parametrize(
    ("early", "late", "shadowed"),
    [
        (
            "allow with-interface one-of { 08:*:* }",
            "block with-interface equals { 08:06:50 }",
            True,
        ),
        (
            "allow with-interface all-of { 08:06:50 }",
            "block with-interface equals { 08:06:50 03:01:01 }",
            True,
        ),
        (
            "allow with-interface equals { 08:06:50 }",
            "block with-interface equals { 08:06:50 03:01:01 }",
            False,
        ),
        (
            "allow with-interface match-all { 08:*:* 03:*:* }",
            "block with-interface equals { 08:06:50 }",
            True,
        ),
        (
            "allow with-interface none-of { 03:*:* }",
            "block with-interface equals { 08:06:50 }",
            True,
        ),
        (
            "allow with-interface none-of { 03:*:* }",
            "block with-interface equals { 03:01:01 }",
            False,
        ),
        (
            "allow with-interface one-of { 08:06:50 }",
            "block with-interface one-of { 08:06:50 03:01:01 }",
            False,
        ),
        (
            "allow with-interface equals-ordered { 08:06:50 }",
            "block with-interface equals { 08:06:50 }",
            False,
        ),
        ("allow", "block id 1234:0001", True),
        ("allow id *:*", "block id 1234:0001", True),
        ('allow id 1234:0001 serial "a"', "block id 1234:0001", False),
        ('allow serial "a"', 'block serial "b"', False),
    ],
)
def test_set_operator_reasoning_is_sound(early: str, late: str, shadowed: bool) -> None:
    found = ps.duplicates_and_shadowing(rules(early, late))
    assert bool(found) is shadowed


def test_permissive_findings() -> None:
    r = rules(
        "allow",
        "allow id *:*",
        "allow id 1234:*",
        "allow with-interface one-of { 03:*:* }",
        "allow with-interface one-of { 0e:*:* }",
        "allow id 1234:0001",
        'allow id 1234:0001 hash "h"',
        "block",
    )
    got = {f.evidence["rule_id"]: f for f in ps.permissive(r)}
    assert got[1].code == "ALLOW_ALL" and got[1].severity == "high"
    assert got[2].code == "WILDCARD_DEVICE_ID"
    assert got[3].code == "VENDOR_WIDE_ALLOW"
    assert got[4].code == "INTERFACE_WILDCARD_ALLOW" and got[4].severity == "high"
    assert got[5].severity == "medium"
    assert got[6].code == "ALLOW_BY_ID_ONLY"
    assert 7 not in got and 8 not in got  # hash-bound and block rules are not flagged


def test_posture() -> None:
    assert ps.analyze([])["findings"][0].code == "EMPTY_POLICY"
    assert "NO_TERMINAL_RULE" in codes(ps.analyze(rules('allow id 1234:0001 hash "h"'))["findings"])
    assert "TERMINAL_ALLOW" in codes(ps.analyze(rules("block id 1:2", "allow"))["findings"])
    good = ps.analyze(rules('allow id 1234:0001 hash "h"', "block"))
    assert good["structure"]["terminal_target"] == "block"
    assert all(f.severity == "informational" for f in good["findings"])
    assert any("implicit" in lim.lower() for lim in good["limitations"])


def test_recommendations_are_advisory() -> None:
    items = ps.recommend(rules("allow", "allow", "block"))
    assert items and all(i["advisory_only"] for i in items)
    assert "ALLOW_ALL" in {i["code"] for i in items}


def test_preview_never_applies() -> None:
    existing = rules("allow id 1234:*")
    out = ps.preview("block id 1234:0001", existing)
    assert out["valid"] and out["applied"] is False
    assert out["would_be_unreachable_if_appended"] and out["shadowed_by_rule_id"] == 1
    assert ps.preview("allow", [])["findings"][0].code == "ALLOW_ALL"
    bad = ps.preview("not a rule", existing)
    assert bad["valid"] is False and bad["applied"] is False


def test_preview_reraises_non_parse_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_: str) -> None:
        raise IntegrationError(Code.INTERNAL_ERROR, "x")

    monkeypatch.setattr(ps, "parse_rule", boom)
    with pytest.raises(IntegrationError):
        ps.preview("allow", [])
