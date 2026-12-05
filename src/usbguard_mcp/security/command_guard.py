import os
import stat
from pathlib import Path

from ..backends.base import Operation
from ..exceptions import Code, IntegrationError

LOCATIONS = (
    Path("/usr/bin/usbguard"),
    Path("/usr/sbin/usbguard"),
    Path("/bin/usbguard"),
    Path("/sbin/usbguard"),
)


def command(operation: Operation) -> tuple[str, str]:
    if not isinstance(operation, Operation):
        raise IntegrationError(Code.INVALID_ARGUMENT, "Unknown read-only operation.")
    for candidate in LOCATIONS:
        try:
            path = candidate.resolve(strict=True)
            if path not in LOCATIONS:
                raise PermissionError
            for component in (path, *path.parents):
                info = component.stat()
                if info.st_uid != 0 or info.st_mode & 0o022:
                    raise PermissionError
            if not stat.S_ISREG(path.stat().st_mode) or not os.access(path, os.X_OK):
                raise PermissionError
        except FileNotFoundError:
            continue
        except (OSError, RuntimeError):
            raise IntegrationError(
                Code.PERMISSION_DENIED,
                "USBGuard executable path failed ownership or access checks.",
            ) from None
        return str(path), operation.value
    raise IntegrationError(
        Code.USBGUARD_NOT_INSTALLED, "Install the distribution's USBGuard package."
    )
