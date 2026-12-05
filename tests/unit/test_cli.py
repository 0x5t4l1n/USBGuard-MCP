import subprocess
import sys

import pytest

from usbguard_mcp import cli
from usbguard_mcp.config import Config


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0 and "usbguard-mcp 0.1.0" in capsys.readouterr().out


def test_scenario_requires_explicit_mock() -> None:
    with pytest.raises(SystemExit, match="requires --mock"):
        cli.main(["--scenario", "empty"])


def test_invalid_environment_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USBGUARD_MCP_BACKEND", "nope")
    with pytest.raises(SystemExit, match="invalid USBGUARD_MCP"):
        cli.main([])


def test_mock_flag_selects_mock_and_runs_stdio_without_banner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    class Fake:
        def run(self, **kwargs: object) -> None:
            seen.update(kwargs)

    def build(config: Config) -> Fake:
        seen["config"] = config
        return Fake()

    monkeypatch.setattr("usbguard_mcp.server.build_server", build)
    cli.main(["--mock", "--scenario", "empty"])
    config = seen["config"]
    assert isinstance(config, Config) and (config.backend, config.scenario) == ("mock", "empty")
    assert seen["transport"] == "stdio" and seen["show_banner"] is False


def test_default_is_real_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Config] = []

    class Fake:
        def run(self, **_: object) -> None: ...

    monkeypatch.setattr("usbguard_mcp.server.build_server", lambda c: (seen.append(c), Fake())[1])
    cli.main([])
    assert seen[0].backend == "cli"


def test_keyboard_interrupt_exits_130(monkeypatch: pytest.MonkeyPatch) -> None:
    class Fake:
        def run(self, **_: object) -> None:
            raise KeyboardInterrupt

    monkeypatch.setattr("usbguard_mcp.server.build_server", lambda c: Fake())
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == 130


def test_module_entry_point_prints_version() -> None:
    out = subprocess.run(
        [sys.executable, "-m", "usbguard_mcp", "--version"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    assert out.stdout.startswith("usbguard-mcp ") and out.stderr == ""
