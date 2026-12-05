"""Shared runtime state: backend, configuration and the bounded event buffer."""

from collections import deque

from ..backends import make_backend
from ..backends.base import Backend, Operation
from ..config import Config
from ..models import Device, Event, Rule
from ..parsers.rules import as_device, parse_rows

EVENT_BUFFER = 500


class Context:
    def __init__(self, config: Config, backend: Backend | None = None) -> None:
        self.config = config
        self.backend = backend if backend is not None else make_backend(config)
        self.events: deque[Event] = deque(maxlen=EVENT_BUFFER)

    @property
    def synthetic(self) -> bool:
        return self.config.backend == "mock"

    async def devices(self) -> list[Device]:
        return [as_device(r) for r in parse_rows(await self.backend.read(Operation.DEVICES))]

    async def rules(self) -> list[Rule]:
        return parse_rows(await self.backend.read(Operation.RULES))
