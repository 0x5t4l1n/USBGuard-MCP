import os
from typing import Literal

from pydantic import BaseModel, ConfigDict

Scenario = Literal[
    "normal", "empty", "malformed", "disconnected", "unavailable", "denied", "variations"
]


class Config(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    backend: Literal["cli", "mock"] = "cli"
    scenario: Scenario = "normal"
    redact_serials: bool = True
    redact_hashes: bool = True
    redact_ports: bool = True
    redact_host_ids: bool = True
    redact_audit: bool = True

    @classmethod
    def from_env(cls) -> "Config":
        return cls.model_validate(
            {
                field: os.environ[key]
                for field in cls.model_fields
                if (key := f"USBGUARD_MCP_{field.upper()}") in os.environ
            }
        )
