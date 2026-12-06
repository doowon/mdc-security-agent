"""Node agent process (Kubernetes DaemonSet).

collectors -> pod enrichment -> runtime rules -> fault/attack analyzer
           -> enforcer (dry-run by default) -> hash-chained outbox -> controller relay
"""

from __future__ import annotations

import os
import queue
import signal
import threading
from typing import Any

from .. import AGENT_VERSION
from ..common.events import Category, ResourceRef
from ..common.log import get_logger
from ..controller.buffer import EventEmitter, Outbox
from ..controller.client import ManagerClient, UpstreamError
from ..controller.heartbeat import build_heartbeat
from ..controller.reporter import Reporter
from .analyzer import Analyzer
from .collectors import (
    AuditLogCollector,
    Collector,
    FalcoCollector,
    KubeEventsCollector,
    ProcfsCollector,
    TetragonCollector,
)
from .enforcer import Enforcer
from .k8s import KubeClient
from .podcache import PodCache
from .rawevent import RawEvent
from .rules import RuleConfig, RuleEngine

log = get_logger("agent")


class NodeAgent:
    def __init__(self, cfg: dict[str, Any], kube: KubeClient | None = None,
                 upstream: ManagerClient | None = None, collectors: list[Collector] | None = None) -> None:
        self.cfg = cfg
        acfg = cfg["agent"]
        r = cfg["resource"]
        self.node = r.get("node_id") or os.environ.get("NODE_NAME") or os.uname().nodename
        self.resource = ResourceRef(r["mdc_id"], r["cluster_id"], self.node)
        self.kube = kube
        self.podcache = PodCache(kube, self.node)
        self.rules = RuleEngine(RuleConfig(
            egress_allow_cidrs=tuple(acfg.get("egress_allow_cidrs") or RuleConfig.egress_allow_cidrs),
            accelerator_device_globs=tuple(acfg.get("accelerator_device_globs") or RuleConfig.accelerator_device_globs),
            learning=bool(acfg.get("learning", False)),
        ))
        self.analyzer = Analyzer(self.resource)
        self.enforcer = Enforcer(kube, dry_run=bool(acfg.get("dry_run", True)))
        self.outbox = Outbox(acfg.get("buffer_path", ":memory:"))
        self.emitter = EventEmitter(acfg["id"], self.outbox, AGENT_VERSION)
        self.upstream = upstream
        self.reporter = Reporter(self.outbox, upstream) if upstream else None
        self.collectors = collectors if collectors is not None else self._build_collectors(acfg.get("collectors", []))
        self.queue: queue.Queue[RawEvent] = queue.Queue(maxsize=100_000)
        self.stop = threading.Event()
        self.dropped = 0
        self.processed = 0

    def _build_collectors(self, names: list[str]) -> list[Collector]:
        out: list[Collector] = []
        paths = self.cfg["agent"].get("paths", {})
        for name in names:
            if name == "procfs":
                out.append(ProcfsCollector(paths.get("proc", "/proc"), node=self.node))
            elif name == "tetragon":
                out.append(TetragonCollector(paths.get("tetragon", "/var/run/cilium/tetragon/tetragon.log")))
            elif name == "falco":
                out.append(FalcoCollector(paths.get("falco", "/var/run/falco/events.json")))
            elif name == "audit":
                out.append(AuditLogCollector(paths.get("audit", "/var/log/kubernetes/audit/audit.log")))
            elif name == "k8s_events" and self.kube is not None:
                out.append(KubeEventsCollector(self.kube, self.node))
            else:
                log.warning("collector %s unavailable or unknown; skipped", name)
        return out

    # -- pipeline -------------------------------------------------------------
    def submit(self, ev: RawEvent) -> None:
        try:
            self.queue.put_nowait(ev)
        except queue.Full:
            self.dropped += 1

    def handle(self, ev: RawEvent) -> list:
        """Process one observation synchronously (also used by tests and replay)."""
        self.podcache.enrich(ev)
        findings = self.rules.evaluate(ev)
        self.analyzer.note_exec_rate(ev.correlation_key, self.rules.exec_rate(ev.workload_key))
        emitted = []
        for sev in self.analyzer.process(ev, findings):
            if sev.category == Category.NORMAL:
                continue
            self.enforcer.handle(sev)
            emitted.append(self.emitter.emit(sev))
        self.processed += 1
        return emitted

    def _worker(self) -> None:
        while not self.stop.is_set():
            try:
                ev = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.handle(ev)
            except Exception:
                log.exception("failed to process %s observation", ev.type)

    def heartbeat_payload(self) -> dict[str, Any]:
        return build_heartbeat(self.emitter.agent_id, self.resource, "node-agent",
                               policy_dir=self.cfg["controller"].get("policy_dir"),
                               collectors={c.name: c.status for c in self.collectors},
                               buffer_depth=self.outbox.depth())

    def _heartbeat_loop(self) -> None:
        interval = float(self.cfg["agent"]["heartbeat_interval_s"])
        while not self.stop.is_set():
            if self.upstream:
                try:
                    self.upstream.heartbeat(self.heartbeat_payload())
                except UpstreamError as exc:
                    log.warning("heartbeat to controller failed: %s", exc)
            self.stop.wait(interval)

    def start(self) -> list[threading.Thread]:
        threads = [threading.Thread(target=self._worker, name="worker", daemon=True)]
        for c in self.collectors:
            threads.append(threading.Thread(target=c.run, args=(self.submit, self.stop), name=c.name, daemon=True))
        if self.reporter:
            threads.append(threading.Thread(target=self.reporter.run, args=(self.stop,), name="reporter", daemon=True))
        threads.append(threading.Thread(target=self._heartbeat_loop, name="heartbeat", daemon=True))
        for t in threads:
            t.start()
        return threads

    def run_forever(self) -> None:  # pragma: no cover - process entry point
        signal.signal(signal.SIGTERM, lambda *_: self.stop.set())
        signal.signal(signal.SIGINT, lambda *_: self.stop.set())
        threads = self.start()
        log.info("node agent %s started on %s with collectors %s", self.emitter.agent_id, self.node,
                 [c.name for c in self.collectors])
        self.stop.wait()
        for t in threads:
            t.join(timeout=5)
