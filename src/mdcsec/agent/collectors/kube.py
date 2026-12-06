"""Kubernetes operational signals: events and container termination states.

Operational symptoms (restarts, OOM kills, image-pull failures, device-plugin
errors) are the inputs of the fault-vs-attack analyzer.  They are normalized
to a small vocabulary independent of kubelet wording.
"""

from __future__ import annotations

import re
import time
from typing import Any

from ...common.events import Source
from ..k8s import KubeClient
from ..rawevent import K8S, RawEvent
from .base import Collector

CRASHLOOP, OOMKILLED, IMAGEPULL, DEVICE_ERROR, ADMISSION_DENIED, EVICTED, ERROR_EXIT = (
    "CrashLoopBackOff", "OOMKilled", "ImagePullBackOff", "DevicePluginError", "AdmissionDenied", "Evicted",
    "ErrorExit")


def normalize_reason(reason: str, message: str = "") -> str | None:
    r, m = reason or "", (message or "").lower()
    if r in ("BackOff",) and "restarting failed container" in m or r == "CrashLoopBackOff":
        return CRASHLOOP
    if r in ("OOMKilled", "OOMKilling") or (re.search(r"\boom", m) and "kill" in m):
        return OOMKILLED
    if r in ("ErrImagePull", "ImagePullBackOff") or (r in ("Failed", "BackOff") and "pull" in m and "image" in m):
        return IMAGEPULL
    if r in ("UnexpectedAdmissionError",) or "device plugin" in m or re.search(r"(nvidia|npu|gpu).*(fail|error)", m):
        return DEVICE_ERROR
    if r == "FailedCreate" and ("admission webhook" in m or "denied" in m):
        return ADMISSION_DENIED
    if r == "Evicted":
        return EVICTED
    return None


class KubeEventsCollector(Collector):
    """Polls events and pod statuses for one node (watch-free so it survives API hiccups)."""

    name = "k8s_events"

    def __init__(self, kube: KubeClient, node: str) -> None:
        super().__init__()
        self.kube = kube
        self.node = node
        self._seen_events: dict[str, int] = {}
        self._restart_counts: dict[str, int] = {}

    def poll(self) -> list[RawEvent]:
        out: list[RawEvent] = []
        pods = self.kube.pods_on_node(self.node)
        index = {(p["metadata"]["namespace"], p["metadata"]["name"]): p for p in pods}
        for ev in self.kube.list("v1", "events", field_selector="involvedObject.kind=Pod"):
            uid = ev["metadata"].get("uid", "")
            count = int(ev.get("count") or 1)
            if self._seen_events.get(uid) == count:
                continue
            self._seen_events[uid] = count
            obj = ev.get("involvedObject") or {}
            pod = index.get((obj.get("namespace"), obj.get("name")))
            if pod is None:
                continue  # event for a pod on another node
            reason = normalize_reason(ev.get("reason", ""), ev.get("message", ""))
            if reason:
                out.append(self._raw(pod, reason, ev.get("message", ""), container=_container_from_path(obj)))
        for pod in pods:
            out += self._status_events(pod)
        if len(self._seen_events) > 50_000:
            self._seen_events.clear()
        return out

    def _status_events(self, pod: dict[str, Any]) -> list[RawEvent]:
        out = []
        for cs in (pod.get("status") or {}).get("containerStatuses") or []:
            key = f"{pod['metadata']['uid']}/{cs['name']}"
            restarts = int(cs.get("restartCount") or 0)
            prev = self._restart_counts.get(key)
            self._restart_counts[key] = restarts
            if prev is None or restarts <= prev:
                continue
            term = ((cs.get("lastState") or {}).get("terminated") or {})
            reason = term.get("reason") or ""
            norm = OOMKILLED if reason == "OOMKilled" else (CRASHLOOP if restarts >= 3 else ERROR_EXIT)
            out.append(self._raw(pod, norm, term.get("message") or reason, container=cs["name"],
                                 extra={"exit_code": term.get("exitCode"), "signal": term.get("signal"),
                                        "restarts": restarts, "container_id": cs.get("containerID")}))
        return out

    def _raw(self, pod: dict[str, Any], reason: str, message: str, container: str | None = None,
             extra: dict[str, Any] | None = None) -> RawEvent:
        meta = pod["metadata"]
        cid = None
        for cs in (pod.get("status") or {}).get("containerStatuses") or []:
            if container is None or cs["name"] == container:
                cid = (cs.get("containerID") or "").split("://")[-1] or None
                container = container or cs["name"]
                break
        return RawEvent(type=K8S, source=Source.K8S_EVENT, ts=time.time(), node=self.node,
                        namespace=meta["namespace"], pod=meta["name"], container=container, container_id=cid,
                        reason=reason, message=message, labels=dict(meta.get("labels") or {}),
                        extra=extra or {})


def _container_from_path(obj: dict[str, Any]) -> str | None:
    fp = obj.get("fieldPath") or ""
    m = re.search(r"spec\.(?:init)?containers\{([^}]+)\}", fp)
    return m.group(1) if m else None
