import asyncio
import logging
import sys
from collections.abc import Sequence

from ..exceptions import Code, IntegrationError
from ..security.command_guard import command
from .base import Operation

LOGGER = logging.getLogger(__name__)
LIMIT = 128 * 1024


async def bounded_process(argv: Sequence[str], seconds: float, *, watch: bool = False) -> str:
    async def drain(stream: asyncio.StreamReader, buffer: bytearray) -> None:
        while chunk := await stream.read(8192):
            if len(buffer) + len(chunk) > LIMIT:
                raise IntegrationError(
                    Code.OUTPUT_LIMIT_EXCEEDED, "USBGuard output exceeded its limit."
                )
            buffer.extend(chunk)

    child = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/usr/sbin"},
    )
    assert child.stdout is not None and child.stderr is not None
    stdout, stderr = bytearray(), bytearray()
    readers = [
        asyncio.create_task(drain(child.stdout, stdout)),
        asyncio.create_task(drain(child.stderr, stderr)),
    ]
    expired = False
    try:
        try:
            async with asyncio.timeout(seconds):
                await asyncio.gather(*readers)
                await child.wait()
        except TimeoutError:
            expired = True
            if not watch:
                raise IntegrationError(
                    Code.COMMAND_TIMEOUT, "USBGuard command timed out."
                ) from None
    finally:
        for task in readers:
            task.cancel()
        await asyncio.gather(*readers, return_exceptions=True)
        if child.returncode is None:
            try:
                child.kill()
            except ProcessLookupError:
                pass
            # Drain bounded transport buffers so wait can complete after the child exits.
            await child.communicate()

    if expired and watch:
        return bytes(stdout).decode("utf-8", "replace").rpartition("\n")[0]
    if child.returncode or watch:
        error = bytes(stderr).lower()
        if (
            b"permission denied" in error
            or b"operation not permitted" in error
            or b"access denied" in error
        ):
            raise IntegrationError(Code.PERMISSION_DENIED, "Check the account's USBGuard IPC ACL.")
        if b"ipc connect" in error or watch:
            raise IntegrationError(
                Code.DAEMON_UNAVAILABLE, "USBGuard IPC is unavailable or disconnected."
            )
        raise IntegrationError(
            Code.UNSUPPORTED_FEATURE, "The installed USBGuard CLI failed this operation."
        )
    return bytes(stdout).decode("utf-8", "replace")


class CLIBackend:
    def __init__(self) -> None:
        self.slots = asyncio.Semaphore(4)
        self.watching = False

    async def read(self, operation: Operation, *, seconds: float = 3) -> str:
        if sys.platform != "linux":
            raise IntegrationError(
                Code.UNSUPPORTED_PLATFORM, "The USBGuard backend requires Linux."
            )
        if self.slots.locked() or (operation is Operation.WATCH and self.watching):
            raise IntegrationError(Code.BUSY, "USBGuard subprocess capacity reached. Retry later.")
        async with self.slots:
            watch = operation is Operation.WATCH
            if watch:
                self.watching = True
            try:
                return await bounded_process(command(operation), seconds, watch=watch)
            except PermissionError:
                raise IntegrationError(
                    Code.PERMISSION_DENIED, "Cannot execute the USBGuard CLI."
                ) from None
            except FileNotFoundError:
                raise IntegrationError(
                    Code.USBGUARD_NOT_INSTALLED, "USBGuard executable is missing."
                ) from None
            finally:
                if watch:
                    self.watching = False
