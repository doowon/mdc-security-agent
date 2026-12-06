"""Conversions between protobuf messages and the in-process data classes."""

from __future__ import annotations

import json
from typing import Any

from ..agent.rawevent import RawEvent
from ..common.events import SecurityEvent, Source
from . import agent_pb2


def event_to_pb(e: dict[str, Any] | SecurityEvent) -> agent_pb2.Event:
    if isinstance(e, SecurityEvent):
        e = e.to_dict()
    r = e["resource"]
    return agent_pb2.Event(
        event_id=e["event_id"], seq=int(e["seq"]), timestamp=float(e["timestamp"]),
        resource=agent_pb2.Resource(mdc_id=r["mdc_id"], cluster_id=r["cluster_id"], node_id=r.get("node_id") or "",
                                    accelerator_id=r.get("accelerator_id") or ""),
        agent_id=e["agent_id"], agent_version=e.get("agent_version", ""), policy_version=e.get("policy_version", ""),
        source=e["source"], category=e["category"], severity=e["severity"], kind=e["kind"],
        subject_json=json.dumps(e.get("subject") or {}), detail_json=json.dumps(e.get("detail") or {}),
        prev_hash=e["prev_hash"], hash=e["hash"])


def pb_to_event(p: agent_pb2.Event) -> dict[str, Any]:
    return {
        "event_id": p.event_id, "seq": p.seq, "timestamp": p.timestamp,
        "resource": {"mdc_id": p.resource.mdc_id, "cluster_id": p.resource.cluster_id,
                     "node_id": p.resource.node_id or None, "accelerator_id": p.resource.accelerator_id or None},
        "agent_id": p.agent_id, "agent_version": p.agent_version, "policy_version": p.policy_version,
        "source": p.source, "category": p.category, "severity": p.severity, "kind": p.kind,
        "subject": json.loads(p.subject_json or "{}"), "detail": json.loads(p.detail_json or "{}"),
        "prev_hash": p.prev_hash, "hash": p.hash,
    }


def raw_to_pb(ev: RawEvent) -> agent_pb2.Observation:
    msg = agent_pb2.Observation(
        type=ev.type, source=ev.source.value, ts=ev.ts, node=ev.node or "", namespace=ev.namespace or "",
        pod=ev.pod or "", container=ev.container or "", container_id=ev.container_id or "", image=ev.image or "",
        binary=ev.binary or "", args=list(ev.args), path=ev.path or "", dst_ip=ev.dst_ip or "",
        reason=ev.reason or "", message=ev.message or "", labels=dict(ev.labels),
        extra_json=json.dumps(ev.extra, default=str))
    for name in ("pid", "ppid", "uid", "dst_port"):
        value = getattr(ev, name)
        if value is not None:
            setattr(msg, name, int(value))
    return msg


def pb_to_raw(p: agent_pb2.Observation) -> RawEvent:
    def opt(name: str) -> int | None:
        return getattr(p, name) if p.HasField(name) else None

    return RawEvent(
        type=p.type, source=Source(p.source), ts=p.ts, node=p.node or None, namespace=p.namespace or None,
        pod=p.pod or None, container=p.container or None, container_id=p.container_id or None,
        image=p.image or None, pid=opt("pid"), ppid=opt("ppid"), uid=opt("uid"), binary=p.binary or None,
        args=list(p.args), path=p.path or None, dst_ip=p.dst_ip or None, dst_port=opt("dst_port"),
        reason=p.reason or None, message=p.message or None, labels=dict(p.labels),
        extra=json.loads(p.extra_json or "{}"))
