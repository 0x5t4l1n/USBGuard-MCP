import pytest

from usbguard_mcp.exceptions import Code, IntegrationError
from usbguard_mcp.models import Device
from usbguard_mcp.services import device_service as ds


def dev(i: int, ifaces: list[str], status: str = "allow", **kw: object) -> Device:
    return Device.model_validate(
        {"device_id": i, "authorization_status": status, "interfaces": ifaces, **kw}
    )


@pytest.mark.parametrize(
    ("ifaces", "category", "composite"),
    [
        (["08:06:50"], "mass_storage", False),
        (["03:01:01"], "keyboard", False),
        (["03:01:02"], "mouse", False),
        (["03:00:00"], "human_interface_device", False),
        (["0e:01:00", "0e:02:00"], "webcam", False),
        (["01:01:00", "01:02:00"], "audio_device", False),
        (["e0:01:01"], "bluetooth_adapter", False),
        (["09:00:00"], "usb_hub", False),
        (["0b:00:00"], "smart_card_reader", False),
        (["02:06:00", "0a:00:00"], "network_adapter", False),
        (["07:01:02"], "printer", False),
        (["08:06:50", "03:01:01"], "composite_device", True),
        (["ef:02:01", "0e:01:00"], "webcam", False),
        (["ff:ff:ff"], "vendor_specific", False),
        (["0e:01:00", "0e:02:00", "fe:01:01"], "webcam", False),
        ([], "unknown", False),
    ],
)
def test_classification(ifaces: list[str], category: str, composite: bool) -> None:
    info = ds.classify(dev(1, ifaces))
    assert info["category"] == category and info["composite"] is composite
    assert info["limitations"]


def test_composite_expected_vs_unexpected() -> None:
    assert ds.classify(dev(1, ["01:01:00", "03:00:00"]))["expected_combination"] is True
    assert ds.classify(dev(1, ["08:06:50", "03:01:01"]))["expected_combination"] is False


def test_empty_interfaces_are_low_confidence_not_guessed() -> None:
    info = ds.classify(dev(1, []))
    assert info["confidence"] == "low" and info["functions"] == []


def test_find_and_filters() -> None:
    devices = [
        dev(1, ["08:06:50"], vendor_id="1234", product_id="0001", name="Drive"),
        dev(2, ["03:01:01"], "block", vendor_id="1234", product_id="0002", name="Keys"),
    ]
    assert ds.find(devices, 2).device_id == 2
    with pytest.raises(IntegrationError) as err:
        ds.find(devices, 99)
    assert err.value.code is Code.DEVICE_NOT_FOUND
    assert [d.device_id for d in ds.by_status(devices, "block")] == [2]
    assert [d.device_id for d in ds.search(devices, name="driv")] == [1]
    assert [d.device_id for d in ds.search(devices, vendor_id="1234", status="block")] == [2]
    assert [d.device_id for d in ds.search(devices, interface="03:01")] == [2]
    assert [d.device_id for d in ds.search(devices, category="mass_storage")] == [1]
    assert ds.search(devices, product_id="ffff") == []
    assert ds.search(devices, serial="x") == []


def test_statistics_and_compare() -> None:
    a = dev(1, ["08:06:50"], serial="S", device_hash="h")
    b = dev(2, ["08:06:50", "03:01:01"], "block", serial="S", device_hash="g")
    stats = ds.statistics([a, b, dev(3, [])])
    assert stats["total"] == 3 and stats["by_status"]["block"] == 1
    assert stats["without_interfaces"] == 1 and stats["without_serial"] == 1
    cmp = ds.compare(a, b)
    assert cmp["same_serial"] is True and cmp["same_hash"] is False
    assert cmp["only_in_second"] == ["03:01:01"] and cmp["same_status"] is False
    assert ds.compare(a, dev(3, []))["same_serial"] is None


def test_baseline_template_respects_identifier_flag() -> None:
    d = dev(1, ["08:06:50"], serial="S", device_hash="h", vendor_id="1234", product_id="0001")
    assert "serial" not in ds.baseline_template(d, include_identifiers=False)
    assert ds.baseline_template(d, include_identifiers=True)["serial"] == "S"


def test_firmware_and_vendor_interfaces_do_not_make_a_device_composite() -> None:
    """Regression from a live laptop: a webcam with a DFU interface is still a webcam."""
    cam = ds.classify(dev(1, ["0e:01:00", "0e:02:00", "fe:01:01"]))
    assert cam["category"] == "webcam" and cam["composite"] is False
    assert cam["auxiliary_interfaces"] == ["firmware_update"]
    reader = ds.classify(dev(2, ["ff:00:00"]))
    assert reader["category"] == "vendor_specific" and reader["confidence"] == "low"
    # A genuinely multi-function device with an extra vendor interface is still composite.
    both = ds.classify(dev(3, ["03:01:01", "08:06:50", "ff:00:00"]))
    assert both["composite"] is True and both["functions"] == ["keyboard", "mass_storage"]
