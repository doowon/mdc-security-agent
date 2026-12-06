"""Common security-event schema (report Table 5) and tamper-evident hash chain.

Every event carries the resource hierarchy used by the lead institution's
operations DB (MDC -> cluster -> node -> accelerator) so that security events
and operational metrics can be joined on the same identifiers.

Events emitted by one agent form a hash chain: ``hash = SHA-256(canonical
event without 'hash')`` and ``prev_hash`` points at the previous event of the
same agent.  The manager re-computes the chain on ingest, so deletion or
modification of a buffered record is detectable.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

GENESIS_HASH = "0" * 64


class Category(str, Enum):
    """Classification result of the analyzer (report Table 1, 'Analyze')."""

    NORMAL = "normal"
    FAULT = "fault"  # operational fault (configuration, resources, hardware)
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)

    @classmethod
    def max(cls, *values: Severity) -> Severity:
        return max(values, key=lambda s: s.rank) if values else cls.INFO


class Source(str, Enum):
    EBPF = "ebpf"
    PROCFS = "procfs"
    K8S_EVENT = "k8s_event"
    AUDIT = "audit_log"
    IMAGE_SCAN = "image_scan"
    PERIODIC_SCAN = "periodic_scan"
    GATE = "migration_gate"
    ROUTING = "routing"
    IPSEC = "ipsec"
    POLICY = "policy"
    ANALYZER = "analyzer"


@dataclass(frozen=True)
class ResourceRef:
    """Resource identifiers aligned with the operations DB hierarchy."""

    mdc_id: str
    cluster_id: str
    node_id: str | None = None
    accelerator_id: str | None = None

    @classmethod
    def parse(cls, path: str) -> ResourceRef:
        """Parse ``mdc/cluster[/node[/accelerator]]``."""
        parts = [p for p in path.strip("/").split("/") if p]
        if len(parts) < 2 or len(parts) > 4:
            raise ValueError(f"resource path must be mdc/cluster[/node[/accelerator]]: {path!r}")
        parts += [None] * (4 - len(parts))
        return cls(*parts)  # type: ignore[arg-type]

    def path(self) -> str:
        return "/".join(p for p in (self.mdc_id, self.cluster_id, self.node_id, self.accelerator_id) if p)


def canonical_json(data: Any) -> bytes:
    """Deterministic JSON encoding used for hashing and signatures."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class SecurityEvent:
    """One security event; field names follow report Table 5."""

    resource: ResourceRef
    agent_id: str
    source: Source
    category: Category
    severity: Severity
    kind: str
    agent_version: str = "0.0.0"
    policy_version: str = ""
    subject: dict[str, Any] = field(default_factory=dict)  # pod, namespace, container, image_digest
    detail: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)
    seq: int = 0
    prev_hash: str = GENESIS_HASH
    hash: str = ""

    def __post_init__(self) -> None:
        # JSON transports (pydantic, protobuf) carry the timestamp as a float; hash the same type.
        self.timestamp = float(self.timestamp)
        self.seq = int(self.seq)

    # -- serialization -------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["resource"] = asdict(self.resource)
        d["source"] = self.source.value
        d["category"] = self.category.value
        d["severity"] = self.severity.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SecurityEvent:
        r = d["resource"]
        resource = r if isinstance(r, ResourceRef) else ResourceRef(**r)
        return cls(
            resource=resource,
            agent_id=d["agent_id"],
            source=Source(d["source"]),
            category=Category(d["category"]),
            severity=Severity(d["severity"]),
            kind=d["kind"],
            agent_version=d.get("agent_version", "0.0.0"),
            policy_version=d.get("policy_version", ""),
            subject=dict(d.get("subject") or {}),
            detail=dict(d.get("detail") or {}),
            event_id=d.get("event_id") or uuid.uuid4().hex,
            timestamp=float(d.get("timestamp", time.time())),
            seq=int(d.get("seq", 0)),
            prev_hash=d.get("prev_hash", GENESIS_HASH),
            hash=d.get("hash", ""),
        )

    def canonical(self) -> bytes:
        d = self.to_dict()
        d.pop("hash", None)
        d["timestamp"] = float(d["timestamp"])
        return canonical_json(d)

    def compute_hash(self) -> str:
        return sha256_hex(self.canonical())

    def verify_hash(self) -> bool:
        return bool(self.hash) and self.hash == self.compute_hash()


class HashChain:
    """Per-agent hash chain; assigns ``seq``/``prev_hash``/``hash`` on append."""

    def __init__(self, last_seq: int = 0, last_hash: str = GENESIS_HASH) -> None:
        self.last_seq = last_seq
        self.last_hash = last_hash

    def append(self, event: SecurityEvent) -> SecurityEvent:
        event.seq = self.last_seq + 1
        event.prev_hash = self.last_hash
        event.hash = event.compute_hash()
        self.last_seq, self.last_hash = event.seq, event.hash
        return event

    @staticmethod
    def verify(events: Iterable[SecurityEvent], start_seq: int = 0, start_hash: str = GENESIS_HASH) -> ChainCheck:
        """Verify a contiguous run of events from one agent."""
        seq, prev = start_seq, start_hash
        checked = 0
        for ev in events:
            if not ev.verify_hash():
                return ChainCheck(False, checked, ev.seq, "hash mismatch (record modified)")
            if ev.seq != seq + 1:
                return ChainCheck(False, checked, ev.seq, f"sequence gap: expected {seq + 1}, got {ev.seq}")
            if ev.prev_hash != prev:
                return ChainCheck(False, checked, ev.seq, "prev_hash does not link to previous record")
            seq, prev = ev.seq, ev.hash
            checked += 1
        return ChainCheck(True, checked, seq, "ok")


@dataclass(frozen=True)
class ChainCheck:
    ok: bool
    checked: int
    at_seq: int
    reason: str
