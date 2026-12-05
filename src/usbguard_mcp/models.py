from datetime import datetime
from typing import Annotated, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from .exceptions import Code

Id = Annotated[int, Field(strict=True, ge=1, le=4294967295)]
HexId = Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{4}$")]
Interface = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$")]
Status = Literal["allow", "block", "reject"]
Confidence = Literal["high", "medium", "low"]


class Device(BaseModel):
    device_id: Id
    authorization_status: Status
    vendor_id: HexId | None = None
    product_id: HexId | None = None
    name: str | None = None
    serial: str | None = None
    device_hash: str | None = None
    parent_hash: str | None = None
    port: str | None = None
    connection_type: str | None = None
    interfaces: list[Interface] = Field(default_factory=list)


class Attribute(BaseModel):
    name: str
    operator: str | None = None
    values: list[str]


class Rule(BaseModel):
    rule_id: Id | None = None
    target: Status
    attributes: list[Attribute] = Field(default_factory=list)


class Event(BaseModel):
    """collected_at is when this server parsed the event at the end of a collection window.

    `usbguard watch` emits no timestamps, so this is NOT the time the event occurred; events from
    one window share (nearly) the same value and only their order is meaningful.
    """

    collected_at: datetime
    kind: Literal["presence_changed", "policy_changed", "policy_applied"]
    device_id: Id
    status: Status
    previous_status: Status | None = None
    presence: Literal["Present", "Insert", "Update", "Remove"] | None = None
    rule_id: int | None = None
    device: Device


Severity = Literal["informational", "low", "medium", "high"]
SEVERITY_ORDER: dict[str, int] = {"informational": 0, "low": 1, "medium": 2, "high": 3}


class Finding(BaseModel):
    """A deterministic, explainable observation.

    ``summary`` and ``remediation`` are fixed templates and never contain device or rule strings.
    Raw metadata may only appear inside ``evidence`` (and only identifiers the caller can verify).
    """

    code: str
    severity: Severity
    confidence: Confidence
    summary: str
    evidence: dict[str, object]
    limitations: list[str]
    remediation: str


class Baseline(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vendor_id: HexId | None = None
    product_id: HexId | None = None
    interfaces: list[Interface] = Field(max_length=64)
    serial: Annotated[str, StringConstraints(max_length=1024)] | None = None
    device_hash: Annotated[str, StringConstraints(max_length=256)] | None = None


class Error(BaseModel):
    code: Code
    message: str


Data = TypeVar("Data")


class Response(BaseModel, Generic[Data]):
    success: bool
    tool: str
    synthetic: bool
    data: Data | None = None
    warnings: list[str] = Field(default_factory=list)
    error: Error | None = None
