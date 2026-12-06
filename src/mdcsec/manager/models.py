"""API models shared by the manager, the controller relay and clients."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator

from ..common.events import Category, Severity, Source


class ResourceModel(BaseModel):
    mdc_id: str
    cluster_id: str
    node_id: str | None = None
    accelerator_id: str | None = None


class EventModel(BaseModel):
    event_id: str
    seq: int = Field(ge=1)
    timestamp: float
    resource: ResourceModel
    agent_id: str
    agent_version: str = "0.0.0"
    policy_version: str = ""
    source: Source
    category: Category
    severity: Severity
    kind: str = Field(min_length=1, max_length=200)
    subject: dict[str, Any] = Field(default_factory=dict)
    detail: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(min_length=64, max_length=64)
    hash: str = Field(min_length=64, max_length=64)


class EventBatch(BaseModel):
    agent_id: str
    events: list[EventModel] = Field(max_length=5000)

    @field_validator("events")
    @classmethod
    def same_agent(cls, events: list[EventModel], info) -> list[EventModel]:  # noqa: ANN001
        agent = info.data.get("agent_id")
        if any(e.agent_id != agent for e in events):
            raise ValueError("all events in a batch must come from the batch agent_id")
        return events


class BatchResult(BaseModel):
    accepted: int
    duplicates: int
    rejected: int
    ack_seq: int
    gaps: list[tuple[int, int]] = Field(default_factory=list)
    accepted_seqs: list[int] = Field(default_factory=list)
    chain_ok: bool = True
    problems: list[str] = Field(default_factory=list)


class TunnelStatusModel(BaseModel):
    name: str
    state: str
    established_s: int | None = None
    bytes_in: int = 0
    bytes_out: int = 0
    last_rekey_s: int | None = None


class Heartbeat(BaseModel):
    agent_id: str
    resource: ResourceModel
    agent_version: str
    role: str = "node-agent"  # node-agent | cluster-controller
    policy_hash: str = ""
    last_scan_at: float | None = None
    collectors: dict[str, str] = Field(default_factory=dict)  # name -> running | error: ...
    buffer_depth: int = 0
    tunnels: list[TunnelStatusModel] = Field(default_factory=list)
    timestamp: float


class AgentStatus(BaseModel):
    agent_id: str
    resource: str
    role: str
    agent_version: str
    policy_hash: str
    last_heartbeat: float | None
    last_seq: int
    health: str
    flags: list[str]
    collectors: dict[str, str] = Field(default_factory=dict)
    tunnels: list[TunnelStatusModel] = Field(default_factory=list)


class VerificationIn(BaseModel):
    envelope: dict[str, Any]
    reporter_mdc: str
    admitted: bool | None = None
    problems: list[str] = Field(default_factory=list)


class VerificationOut(BaseModel):
    id: int
    signature_ok: bool
    signer: str | None
    service: str | None
    source_mdc: str | None
    target_mdc: str | None
    problems: list[str]


class PolicyUpload(BaseModel):
    version: str
    bundle_b64: str
    manifest: dict[str, Any]
    signature: dict[str, Any]


class PolicyOut(BaseModel):
    version: str
    hash: str
    bundle_b64: str
    manifest: dict[str, Any]
    signature: dict[str, Any]
    created_at: float
