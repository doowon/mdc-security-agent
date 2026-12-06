"""Normalized observation produced by every collector."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from ..common.events import Source

# event types
EXEC, CONNECT, FILE_OPEN, FILE_WRITE, DEVICE_OPEN, K8S, AUDIT, ALERT = (
    "exec", "connect", "file_open", "file_write", "device_open", "k8s_event", "audit", "alert")


@dataclass
class RawEvent:
    type: str
    source: Source
    ts: float = field(default_factory=time.time)
    node: str | None = None
    namespace: str | None = None
    pod: str | None = None
    container: str | None = None
    container_id: str | None = None
    image: str | None = None
    pid: int | None = None
    ppid: int | None = None
    uid: int | None = None
    binary: str | None = None
    args: list[str] = field(default_factory=list)
    path: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    reason: str | None = None  # k8s reason / audit verb / external rule name
    message: str | None = None
    labels: dict[str, str] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def workload_key(self) -> str:
        """Stable key for per-container windows: container id, else ns/pod/container."""
        return self.container_id or f"{self.namespace}/{self.pod}/{self.container}"

    @property
    def correlation_key(self) -> str:
        """Key that survives container restarts (a restarted container gets a new container id)."""
        if self.namespace and self.pod and self.container:
            return f"{self.namespace}/{self.pod}/{self.container}"
        return self.workload_key

    @property
    def profile(self) -> str | None:
        return self.labels.get("mdcsec.io/profile")

    def subject(self) -> dict[str, Any]:
        return {k: v for k, v in {
            "namespace": self.namespace, "pod": self.pod, "container": self.container,
            "container_id": self.container_id, "image": self.image, "pid": self.pid,
        }.items() if v is not None}
