from pathlib import Path

import pytest

from usbguard_mcp.backends.base import Operation
from usbguard_mcp.exceptions import Code, IntegrationError
from usbguard_mcp.security import command_guard as guard


def test_only_enumerated_read_operations_exist() -> None:
    assert {o.value for o in Operation} == {"--version", "list-devices", "list-rules", "watch"}
    forbidden = {
        "allow-device",
        "block-device",
        "reject-device",
        "append-rule",
        "remove-rule",
        "set-parameter",
        "add-user",
        "remove-user",
        "generate-policy",
    }
    assert not forbidden & {o.value for o in Operation}


@pytest.mark.parametrize("bad", ["allow-device 1", "list-devices; id", "--version", None, 7])
def test_arbitrary_operations_are_rejected(bad: object) -> None:
    with pytest.raises(IntegrationError) as err:
        guard.command(bad)  # type: ignore[arg-type]
    assert err.value.code is Code.INVALID_ARGUMENT


def test_resolves_only_fixed_system_locations() -> None:
    assert all(str(p).startswith(("/usr/", "/bin/", "/sbin/")) for p in guard.LOCATIONS)
    try:
        path, arg = guard.command(Operation.DEVICES)
    except IntegrationError as err:
        assert err.code in {Code.USBGUARD_NOT_INSTALLED, Code.PERMISSION_DENIED}
    else:
        assert Path(path) in guard.LOCATIONS and arg == "list-devices"


def test_user_writable_executable_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = tmp_path / "usbguard"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.setattr(guard, "LOCATIONS", (fake,))
    with pytest.raises(IntegrationError) as err:
        guard.command(Operation.DEVICES)
    assert err.value.code is Code.PERMISSION_DENIED  # not root-owned


def test_symlink_escape_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    link = tmp_path / "usbguard"
    link.symlink_to("/usr/bin/env")
    monkeypatch.setattr(guard, "LOCATIONS", (link,))
    with pytest.raises(IntegrationError) as err:
        guard.command(Operation.DEVICES)
    assert err.value.code is Code.PERMISSION_DENIED  # resolves outside the allowed locations


def test_missing_executable_reports_not_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(guard, "LOCATIONS", (tmp_path / "absent",))
    with pytest.raises(IntegrationError) as err:
        guard.command(Operation.DEVICES)
    assert err.value.code is Code.USBGUARD_NOT_INSTALLED


def test_no_shell_or_sudo_in_execution_path() -> None:
    root = Path(guard.__file__).parents[1]
    text = "\n".join(p.read_text() for p in root.rglob("*.py"))
    assert "shell=True" not in text and "os.system" not in text
    assert "create_subprocess_shell" not in text and "subprocess.run" not in text
    execution = "\n".join(
        p.read_text() for p in [*(root / "backends").glob("*.py"), Path(guard.__file__)]
    )
    assert "sudo" not in execution and "setuid" not in execution
