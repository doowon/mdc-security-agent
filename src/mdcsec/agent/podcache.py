"""Container-id -> pod metadata cache used to enrich raw observations."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .k8s import KubeClient
from .rawevent import RawEvent

DEVICE_ENV = ("NVIDIA_VISIBLE_DEVICES", "CUDA_VISIBLE_DEVICES", "NPU_VISIBLE_DEVICES", "RBLN_DEVICES")


@dataclass
class PodInfo:
    namespace: str
    pod: str
    container: str
    image: str
    labels: dict[str, str] = field(default_factory=dict)
    devices: list[str] = field(default_factory=list)  # device indices/ids allocated to the container
    accelerators_requested: int = 0


def parse_pod(pod: dict[str, Any]) -> dict[str, PodInfo]:
    meta = pod["metadata"]
    spec = pod.get("spec") or {}
    statuses = {cs["name"]: cs for cs in (pod.get("status") or {}).get("containerStatuses") or []}
    out: dict[str, PodInfo] = {}
    for c in spec.get("containers") or []:
        cs = statuses.get(c["name"]) or {}
        cid = (cs.get("containerID") or "").split("://")[-1]
        if not cid:
            continue
        devices: list[str] = []
        for env in c.get("env") or []:
            if env.get("name") in DEVICE_ENV and env.get("value"):
                devices += [d.strip() for d in str(env["value"]).split(",") if d.strip()]
        limits = (c.get("resources") or {}).get("limits") or {}
        acc = sum(int(v) for k, v in limits.items() if any(s in k for s in ("gpu", "npu", "rbln", "furiosa"))
                  and str(v).isdigit())
        out[cid] = PodInfo(meta["namespace"], meta["name"], c["name"], c.get("image", ""),
                           dict(meta.get("labels") or {}), devices, acc)
    return out


class PodCache:
    def __init__(self, kube: KubeClient | None, node: str | None, ttl_s: float = 30.0) -> None:
        self.kube = kube
        self.node = node
        self.ttl_s = ttl_s
        self._by_cid: dict[str, PodInfo] = {}
        self._loaded = 0.0
        self._lock = threading.Lock()

    def refresh(self, force: bool = False) -> None:
        if self.kube is None or self.node is None:
            return
        if not force and time.time() - self._loaded < self.ttl_s:
            return
        data: dict[str, PodInfo] = {}
        for pod in self.kube.pods_on_node(self.node):
            data.update(parse_pod(pod))
        with self._lock:
            self._by_cid = data
            self._loaded = time.time()

    def load(self, pods: list[dict[str, Any]]) -> None:
        data: dict[str, PodInfo] = {}
        for pod in pods:
            data.update(parse_pod(pod))
        with self._lock:
            self._by_cid = data
            self._loaded = time.time()

    def lookup(self, container_id: str | None) -> PodInfo | None:
        if not container_id:
            return None
        with self._lock:
            info = self._by_cid.get(container_id)
        if info is None and self.kube is not None:
            self.refresh(force=True)
            with self._lock:
                info = self._by_cid.get(container_id)
        return info

    def enrich(self, ev: RawEvent) -> RawEvent:
        info = self.lookup(ev.container_id)
        if info:
            ev.namespace = ev.namespace or info.namespace
            ev.pod = ev.pod or info.pod
            ev.container = ev.container or info.container
            ev.image = ev.image or info.image
            ev.labels = {**info.labels, **ev.labels}
            ev.extra.setdefault("allocated_devices", info.devices)
            ev.extra.setdefault("accelerators_requested", info.accelerators_requested)
        return ev
