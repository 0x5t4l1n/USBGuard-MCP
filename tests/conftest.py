import pytest
from fastmcp import Client

from usbguard_mcp.config import Config
from usbguard_mcp.server import build_server
from usbguard_mcp.services.context import Context


def make_ctx(scenario: str = "normal", **overrides: object) -> Context:
    return Context(Config.model_validate({"backend": "mock", "scenario": scenario, **overrides}))


@pytest.fixture
def ctx() -> Context:
    return make_ctx()


@pytest.fixture
async def client() -> Client:  # type: ignore[type-arg]
    async with Client(build_server(Config(backend="mock"))) as c:
        yield c  # type: ignore[misc]
