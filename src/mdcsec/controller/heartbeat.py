"""Heartbeat construction and sending (report Section 'Agent 상태 정보')."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import AGENT_VERSION
from ..common.events import ResourceRef
from ..common.log import get_logger
from .client import ManagerClient, UpstreamError

log = get_logger("controller.heartbeat")

StatusProvider = Callable[[], dict[str, Any]]


def read_policy_hash(policy_dir: str | Path | None) -> str:
    if not policy_dir:
        return ""
    f = Path(policy_dir) / "current" / "POLICY_HASH"
    try:
        return f.read_text().strip()
    except OSError:
        return ""


def build_heartbeat(agent_id: str, resource: ResourceRef, role: str, *, policy_dir: str | Path | None = None,
                    collectors: dict[str, str] | None = None, buffer_depth: int = 0,
                    tunnels: list[dict[str, Any]] | None = None, last_scan_at: float | None = None) -> dict[str, Any]:
    return {
        "agent_id": agent_id,
        "resource": {"mdc_id": resource.mdc_id, "cluster_id": resource.cluster_id,
                     "node_id": resource.node_id, "accelerator_id": resource.accelerator_id},
        "agent_version": AGENT_VERSION,
        "role": role,
        "policy_hash": read_policy_hash(policy_dir),
        "last_scan_at": last_scan_at,
        "collectors": collectors or {},
        "buffer_depth": buffer_depth,
        "tunnels": tunnels or [],
        "timestamp": time.time(),
    }


class HeartbeatLoop:
    def __init__(self, client: ManagerClient, provider: Callable[[], dict[str, Any]], interval_s: float = 30.0) -> None:
        self.client = client
        self.provider = provider
        self.interval_s = interval_s
        self.expected_policy_hash: str | None = None

    def beat(self) -> dict[str, Any]:
        resp = self.client.heartbeat(self.provider())
        self.expected_policy_hash = resp.get("expected_policy_hash")
        return resp

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.beat()
            except UpstreamError as exc:
                log.warning("heartbeat failed: %s", exc)
            stop.wait(self.interval_s)
