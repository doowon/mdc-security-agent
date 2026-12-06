"""Falco alerts and Kubernetes audit-log collectors (JSON lines)."""

from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path
from typing import Any

from ...common.events import Source
from ..rawevent import ALERT, AUDIT, RawEvent
from .base import Collector, JsonLinesTail

FALCO_PRIORITY = {"emergency": "critical", "alert": "critical", "critical": "critical", "error": "high",
                  "warning": "medium", "notice": "low", "informational": "info", "debug": "info"}

AUDIT_INTERESTING = {
    ("create", "pods", "exec"), ("get", "pods", "exec"), ("create", "pods", "attach"),
    ("get", "secrets", ""), ("list", "secrets", ""), ("watch", "secrets", ""),
    ("create", "clusterrolebindings", ""), ("create", "rolebindings", ""),
    ("create", "pods", ""), ("patch", "networkpolicies", ""), ("delete", "networkpolicies", ""),
}


def _iso(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")[:32]).timestamp()
    except ValueError:
        return None


def map_falco(obj: dict[str, Any]) -> RawEvent:
    f = obj.get("output_fields") or {}
    return RawEvent(
        type=ALERT, source=Source.EBPF, ts=_iso(obj.get("time")) or time.time(),
        namespace=f.get("k8s.ns.name"), pod=f.get("k8s.pod.name"), container_id=f.get("container.id"),
        image=f.get("container.image.repository"), binary=f.get("proc.exepath") or f.get("proc.name"),
        args=(f.get("proc.cmdline") or "").split()[1:], path=f.get("fd.name"),
        dst_ip=f.get("fd.sip"), dst_port=f.get("fd.sport"), reason=obj.get("rule"),
        message=obj.get("output"),
        extra={"severity": FALCO_PRIORITY.get(str(obj.get("priority", "")).lower(), "medium"),
               "tags": obj.get("tags") or []},
    )


def map_audit(obj: dict[str, Any], ignore_users: tuple[str, ...] = ("system:",)) -> RawEvent | None:
    if obj.get("stage") not in (None, "ResponseComplete"):
        return None
    ref = obj.get("objectRef") or {}
    verb = obj.get("verb", "")
    key = (verb, ref.get("resource", ""), ref.get("subresource", "") or "")
    if key not in AUDIT_INTERESTING:
        return None
    user = (obj.get("user") or {}).get("username", "")
    if key[1] == "secrets" and user.startswith(ignore_users):
        return None
    privileged = False
    if key == ("create", "pods", ""):
        spec = ((obj.get("requestObject") or {}).get("spec") or {})
        for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
            if (c.get("securityContext") or {}).get("privileged"):
                privileged = True
        if not privileged and not spec.get("hostPID") and not spec.get("hostNetwork"):
            return None
    return RawEvent(
        type=AUDIT, source=Source.AUDIT, ts=_iso(obj.get("requestReceivedTimestamp")) or time.time(),
        namespace=ref.get("namespace"), pod=ref.get("name") if ref.get("resource") == "pods" else None,
        reason="/".join(p for p in key if p), message=f"{user} {verb} {ref.get('resource')}/{ref.get('name')}",
        extra={"user": user, "code": (obj.get("responseStatus") or {}).get("code"), "privileged_pod": privileged,
               "source_ips": obj.get("sourceIPs") or []},
    )


class FalcoCollector(Collector):
    name = "falco"

    def __init__(self, path: str | Path = "/var/run/falco/events.json") -> None:
        super().__init__()
        self.tail = JsonLinesTail(path)

    def poll(self) -> list[RawEvent]:
        return [map_falco(o) for o in self.tail.read()]


class AuditLogCollector(Collector):
    name = "audit"

    def __init__(self, path: str | Path = "/var/log/kubernetes/audit/audit.log") -> None:
        super().__init__()
        self.tail = JsonLinesTail(path)

    def poll(self) -> list[RawEvent]:
        out = []
        for o in self.tail.read():
            ev = map_audit(o)
            if ev:
                out.append(ev)
        return out
