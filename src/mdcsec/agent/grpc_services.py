"""gRPC servers for the Collect, Analyze and Enforce interfaces (report Table 1).

Each interface can run in-process (the default node agent) or as a separate
service, so a collector (e.g. a vendor eBPF sensor) or an analyzer can be
swapped without touching the components above it.  Requires the ``grpc`` extra.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterable, Iterator, Sequence
from concurrent import futures

import grpc

from ..common.events import Category, ResourceRef
from ..controller.policy_sync import PolicySync
from ..proto import agent_pb2, agent_pb2_grpc
from ..proto.convert import event_to_pb, pb_to_raw, raw_to_pb
from .analyzer import Analyzer
from .collectors.base import Collector
from .podcache import PodCache
from .rules import RuleEngine


class CollectorServicer(agent_pb2_grpc.CollectorServicer):
    """Streams normalized observations from the node's collectors."""

    def __init__(self, collectors: Sequence[Collector]) -> None:
        self.collectors = list(collectors)

    def Collect(self, request: agent_pb2.CollectRequest, context) -> Iterator[agent_pb2.Observation]:  # noqa: N802
        wanted = set(request.collectors)
        selected = [c for c in self.collectors if not wanted or c.name in wanted]
        if wanted and not selected:
            context.abort(grpc.StatusCode.NOT_FOUND, f"no collector named {sorted(wanted)}")
        interval = request.interval_s or 1.0
        stop = threading.Event()
        context.add_callback(stop.set)
        while not stop.is_set() and context.is_active():
            for c in selected:
                try:
                    for ev in c.poll():
                        yield raw_to_pb(ev)
                except Exception as exc:  # report, keep streaming the other collectors
                    c.status = f"error: {exc}"
            stop.wait(interval)


class AnalyzerServicer(agent_pb2_grpc.AnalyzerServicer):
    """Rule evaluation + fault/attack correlation; returns unchained events (seq 0)."""

    def __init__(self, resource: ResourceRef, rules: RuleEngine | None = None, analyzer: Analyzer | None = None,
                 podcache: PodCache | None = None, include_normal: bool = False) -> None:
        self.rules = rules or RuleEngine()
        self.analyzer = analyzer or Analyzer(resource)
        self.podcache = podcache
        self.include_normal = include_normal
        self._lock = threading.Lock()  # rule windows are shared state

    def Analyze(self, request_iterator: Iterable[agent_pb2.Observation], context) -> Iterator[agent_pb2.Event]:  # noqa: N802
        for obs in request_iterator:
            try:
                ev = pb_to_raw(obs)
            except (ValueError, json.JSONDecodeError) as exc:
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"bad observation: {exc}")
            with self._lock:
                if self.podcache is not None:
                    self.podcache.enrich(ev)
                findings = self.rules.evaluate(ev)
                self.analyzer.note_exec_rate(ev.correlation_key, self.rules.exec_rate(ev.workload_key))
                out = self.analyzer.process(ev, findings)
            for sev in out:
                if sev.category is Category.NORMAL and not self.include_normal:
                    continue
                yield event_to_pb(sev)


class EnforcerServicer(agent_pb2_grpc.EnforcerServicer):
    """Verifies a signed policy bundle, installs it atomically and applies it."""

    def __init__(self, sync: PolicySync) -> None:
        self.sync = sync

    def Enforce(self, request: agent_pb2.PolicyBundle, context) -> agent_pb2.EnforceResult:  # noqa: N802
        try:
            manifest = json.loads(request.manifest_json)
            signature = json.loads(request.signature_json)
        except json.JSONDecodeError as exc:
            return agent_pb2.EnforceResult(ok=False, version=request.version, problems=[f"bad JSON: {exc}"])
        res = self.sync.install(request.version, request.bundle, manifest, signature)
        return agent_pb2.EnforceResult(ok=res.changed, version=res.version or "", policy_hash=res.policy_hash or "",
                                       problems=res.problems, applied=res.applied)


def serve_agent_interfaces(address: str = "127.0.0.1:9445", *, collectors: Sequence[Collector] | None = None,
                           analyzer: AnalyzerServicer | None = None, enforcer: EnforcerServicer | None = None,
                           credentials: grpc.ServerCredentials | None = None,
                           workers: int = 8) -> tuple[grpc.Server, int]:
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=workers))
    if collectors is not None:
        agent_pb2_grpc.add_CollectorServicer_to_server(CollectorServicer(collectors), server)
    if analyzer is not None:
        agent_pb2_grpc.add_AnalyzerServicer_to_server(analyzer, server)
    if enforcer is not None:
        agent_pb2_grpc.add_EnforcerServicer_to_server(enforcer, server)
    port = server.add_secure_port(address, credentials) if credentials else server.add_insecure_port(address)
    server.start()
    return server, port
