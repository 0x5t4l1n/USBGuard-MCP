from ..config import Config
from ..exceptions import Code, IntegrationError
from .base import Backend
from .cli import CLIBackend
from .mock import MockBackend


def make_backend(config: Config) -> Backend:
    """Build the backend named by the configuration. Never falls back from one to the other."""
    if config.backend == "mock":
        return MockBackend(config.scenario)
    if config.backend == "cli":
        return CLIBackend()
    raise IntegrationError(Code.INVALID_ARGUMENT, "Unknown backend.")
