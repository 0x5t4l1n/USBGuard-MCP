from enum import StrEnum
from typing import Protocol


class Operation(StrEnum):
    VERSION = "--version"
    DEVICES = "list-devices"
    RULES = "list-rules"
    WATCH = "watch"


class Backend(Protocol):
    async def read(self, operation: Operation, *, seconds: float = 3) -> str: ...
