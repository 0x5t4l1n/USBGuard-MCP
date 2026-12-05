"""Subprocess behaviour, exercised against fake executables (no USBGuard needed)."""

import asyncio
import os
import stat
import sys
from pathlib import Path

import pytest

from usbguard_mcp.backends import cli as cli_mod
from usbguard_mcp.backends import make_backend
from usbguard_mcp.backends.base import Operation
from usbguard_mcp.backends.mock import MockBackend
from usbguard_mcp.config import Config
from usbguard_mcp.exceptions import Code, IntegrationError


def script(tmp_path: Path, body: str) -> str:
    path = tmp_path / "fake"
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


async def run(path: str, seconds: float = 3, *, watch: bool = False) -> str:
    return await cli_mod.bounded_process([path], seconds, watch=watch)


async def code_of(coro: object) -> Code:
    with pytest.raises(IntegrationError) as err:
        await coro  # type: ignore[misc]
    return err.value.code


async def test_success(tmp_path: Path) -> None:
    assert await run(script(tmp_path, "echo hello")) == "hello\n"


@pytest.mark.parametrize(
    ("stderr", "code"),
    [
        ("ERROR: IPC connect: service=usbguard: Connection refused", Code.DAEMON_UNAVAILABLE),
        ("ERROR: IPC permission denied", Code.PERMISSION_DENIED),
        ("Operation not permitted", Code.PERMISSION_DENIED),
        ("something else", Code.UNSUPPORTED_FEATURE),
    ],
)
async def test_failure_mapping(tmp_path: Path, stderr: str, code: Code) -> None:
    assert await code_of(run(script(tmp_path, f"echo '{stderr}' >&2; exit 1"))) is code


async def test_timeout_kills_child(tmp_path: Path) -> None:
    pidfile = tmp_path / "pid"
    path = script(tmp_path, f"echo $$ > {pidfile}; exec sleep 30")
    assert await code_of(run(path, 0.3)) is Code.COMMAND_TIMEOUT
    pid = int(pidfile.read_text())
    await asyncio.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


async def test_output_limit(tmp_path: Path) -> None:
    path = script(tmp_path, "exec yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    assert await code_of(run(path, 5)) is Code.OUTPUT_LIMIT_EXCEEDED


async def test_watch_returns_complete_lines_after_window(tmp_path: Path) -> None:
    path = script(tmp_path, "echo '[IPC] Connected'; printf 'partial'; exec sleep 30")
    assert await run(path, 0.4, watch=True) == "[IPC] Connected"


async def test_watch_exit_is_daemon_unavailable(tmp_path: Path) -> None:
    assert (
        await code_of(run(script(tmp_path, "echo gone >&2"), watch=True)) is Code.DAEMON_UNAVAILABLE
    )


async def test_cancellation_terminates_child(tmp_path: Path) -> None:
    pidfile = tmp_path / "pid"
    task = asyncio.create_task(run(script(tmp_path, f"echo $$ > {pidfile}; exec sleep 30"), 30))
    for _ in range(50):
        await asyncio.sleep(0.05)
        if pidfile.exists() and pidfile.read_text().strip():
            break
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.kill(int(pidfile.read_text()), 0)


async def test_environment_is_minimal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECRET_TOKEN", "leak")
    out = await run(script(tmp_path, "env | sort"))
    assert "SECRET_TOKEN" not in out and "LC_ALL=C" in out


async def test_cli_backend_error_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    backend = cli_mod.CLIBackend()
    monkeypatch.setattr(cli_mod, "command", lambda op: (str(tmp_path / "nope"), op.value))
    assert await code_of(backend.read(Operation.DEVICES)) is Code.USBGUARD_NOT_INSTALLED
    noexec = tmp_path / "noexec"
    noexec.write_text("x")
    monkeypatch.setattr(cli_mod, "command", lambda op: (str(noexec), op.value))
    assert await code_of(backend.read(Operation.DEVICES)) is Code.PERMISSION_DENIED
    monkeypatch.setattr(sys, "platform", "win32")
    assert await code_of(backend.read(Operation.DEVICES)) is Code.UNSUPPORTED_PLATFORM


async def test_concurrency_is_bounded(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    backend = cli_mod.CLIBackend()
    path = script(tmp_path, "exec sleep 2")
    monkeypatch.setattr(cli_mod, "command", lambda op: (path, op.value))
    held = [asyncio.create_task(backend.read(Operation.DEVICES, seconds=1.5)) for _ in range(4)]
    await asyncio.sleep(0.2)
    assert await code_of(backend.read(Operation.DEVICES)) is Code.BUSY
    for task in held:
        task.cancel()
    await asyncio.gather(*held, return_exceptions=True)


async def test_only_one_watch_at_a_time(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    backend = cli_mod.CLIBackend()
    path = script(tmp_path, "echo '[IPC] Connected'; exec sleep 5")
    monkeypatch.setattr(cli_mod, "command", lambda op: (path, op.value))
    first = asyncio.create_task(backend.read(Operation.WATCH, seconds=1))
    await asyncio.sleep(0.2)
    assert await code_of(backend.read(Operation.WATCH, seconds=1)) is Code.BUSY
    assert "[IPC] Connected" in await first
    assert backend.watching is False


def test_make_backend_never_falls_back() -> None:
    assert isinstance(make_backend(Config(backend="mock")), MockBackend)
    assert isinstance(make_backend(Config()), cli_mod.CLIBackend)


@pytest.mark.parametrize(
    ("scenario", "code"),
    [("unavailable", Code.DAEMON_UNAVAILABLE), ("denied", Code.PERMISSION_DENIED)],
)
async def test_mock_failure_scenarios(scenario: str, code: Code) -> None:
    backend = MockBackend(scenario)  # type: ignore[arg-type]
    assert await code_of(backend.read(Operation.DEVICES)) is code
    assert "synthetic" in await backend.read(Operation.VERSION)
