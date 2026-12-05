from datetime import UTC, datetime

from usbguard_mcp.models import Baseline, Device, Event
from usbguard_mcp.services import audit_service as au


def dev(i: int, ifaces: list[str], status: str = "allow", **kw: object) -> Device:
    return Device.model_validate(
        {"device_id": i, "authorization_status": status, "interfaces": ifaces, **kw}
    )


def codes(findings) -> set[str]:  # type: ignore[no-untyped-def]
    return {f.code for f in findings}


def test_keyboard_storage_is_flagged_but_never_called_malicious() -> None:
    found = au.device_findings(dev(1, ["03:01:01", "08:06:50"], vendor_id="1234"))
    assert "HID_WITH_STORAGE" in codes(found)
    f = next(x for x in found if x.code == "HID_WITH_STORAGE")
    assert f.severity == "high" and f.confidence == "medium" and f.limitations
    text = " ".join([f.summary, f.remediation, *f.limitations]).lower()
    assert "malicious" not in text.replace("not malware", "")


def test_blocked_variant_is_lower_severity() -> None:
    f = au.device_findings(dev(1, ["03:01:01", "08:06:50"], "block"))[0]
    assert f.severity == "medium"


def test_common_combinations_do_not_fire() -> None:
    assert au.device_findings(dev(1, ["01:01:00", "03:00:00"], serial="x")) == []
    assert au.device_findings(dev(1, ["0e:01:00", "0e:02:00", "01:01:00"])) == []


def test_other_heuristics() -> None:
    assert "HID_WITH_NETWORK" in codes(au.device_findings(dev(1, ["03:01:01", "02:06:00"])))
    assert "NETWORK_ADAPTER_ALLOWED" in codes(au.device_findings(dev(1, ["02:06:00"])))
    assert "VENDOR_SPECIFIC_INTERFACE" in codes(au.device_findings(dev(1, ["ff:00:00"])))
    assert "MANY_INTERFACES" in codes(
        au.device_findings(dev(1, [f"ff:{i:02x}:00" for i in range(8)]))
    )
    assert "INTERFACES_UNKNOWN" in codes(au.device_findings(dev(1, [])))
    assert "STORAGE_WITHOUT_SERIAL" in codes(au.device_findings(dev(1, ["08:06:50"])))
    assert "KEYBOARD_IN_COMPOSITE" in codes(au.device_findings(dev(1, ["03:01:01", "0e:01:00"])))
    assert "NETWORK_ADAPTER_ALLOWED" not in codes(au.device_findings(dev(1, ["02:06:00"], "block")))


def test_duplicate_serials() -> None:
    a = dev(1, ["08:06:50"], serial="S", vendor_id="1234", product_id="0001")
    b = dev(2, ["08:06:50"], serial="S", vendor_id="1234", product_id="0001")
    found = au.duplicate_identities([a, b, dev(3, ["08:06:50"], serial="T")])
    assert [f.evidence["device_ids"] for f in found] == [[1, 2]]


def test_risk_scoring_is_deterministic_and_hedged() -> None:
    r = au.risk(dev(1, ["03:01:01", "08:06:50"], serial="x"))
    assert r["risk_level"] == "high" and r["score"] == 6
    clean = au.risk(dev(1, ["08:06:50"], serial="x"))
    assert clean["risk_level"] == "none_observed"
    assert any("not that the device is safe" in lim for lim in clean["limitations"])


def test_identity_changes_never_echo_secrets() -> None:
    d = dev(
        1,
        ["08:06:50", "03:01:01"],
        serial="SECRETNEWSERIAL",
        device_hash="SECRETNEWHASH",
        vendor_id="1234",
        product_id="0001",
    )
    base = Baseline(
        vendor_id="1234",
        product_id="0001",
        interfaces=["08:06:50"],
        serial="SECRETOLDSERIAL",
        device_hash="SECRETOLDHASH",
    )
    out = au.identity_changes(d, base)
    assert not out["matches_baseline"]
    blob = str(out)
    assert "SECRET" not in blob
    assert {"NEW_INTERFACES_SINCE_BASELINE", "IDENTITY_CHANGED"} == codes(out["findings"])
    same = au.identity_changes(
        dev(1, ["08:06:50"], vendor_id="1234"), Baseline(vendor_id="1234", interfaces=["08:06:50"])
    )
    assert same["matches_baseline"] and same["findings"] == []
    removed = au.identity_changes(dev(1, []), Baseline(interfaces=["08:06:50"]))
    assert removed["changes"][0]["removed"] == ["08:06:50"] and removed["findings"] == []


def event(i: int, presence: str, status: str) -> Event:
    return Event.model_validate(
        {
            "collected_at": datetime.now(UTC),
            "kind": "presence_changed",
            "device_id": i,
            "status": status,
            "presence": presence,
            "device": dev(i, ["08:06:50"]).model_dump(),
        }
    )


def test_activity_and_report() -> None:
    evs = [event(1, "Insert", "block")] * 3 + [
        event(2, "Insert", "reject"),
        event(3, "Remove", "allow"),
    ]
    out = au.activity(evs)
    assert out["inserts"] == 4 and out["devices_rejected"] == [2]
    assert {o["code"] for o in out["observations"]} == {"REPEATED_INSERTS", "REJECT_EVENTS"}
    assert au.activity([])["events_analyzed"] == 0
    rep = au.report(
        [dev(1, ["03:01:01", "08:06:50"])], [], synthetic=True, policy_available=False, notes=["n"]
    )
    assert rep["overall_severity"] == "high" and rep["synthetic"] is True
    assert rep["limitations"][0] == "n"
    empty = au.report([], [], synthetic=False, policy_available=True, notes=[])
    assert empty["overall_severity"] == "none_observed"


def test_dfu_interface_is_not_reported_as_vendor_specific() -> None:
    camera = au.device_findings(dev(1, ["0e:01:00", "0e:02:00", "fe:01:01"], serial="x"))
    assert "VENDOR_SPECIFIC_INTERFACE" not in codes(camera)
    assert "VENDOR_SPECIFIC_INTERFACE" in codes(au.device_findings(dev(2, ["ff:00:00"])))
