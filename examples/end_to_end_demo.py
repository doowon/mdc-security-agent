"""End-to-end walk-through of the MDC security agent, in one process.

    python examples/end_to_end_demo.py

1. a training image built with a leaked key is blocked by the migration gate;
2. the clean image is attested at MDC-A and verified on arrival at MDC-B;
3. node-agent detections travel through the hash-chained outbox to the Security Manager;
4. the service route is switched to MDC-B with a signed update, and the old endpoint is revoked.
Everything runs locally on synthetic data; no network access is needed.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from mdcsec.agent.analyzer import Analyzer
from mdcsec.agent.rawevent import EXEC, K8S, RawEvent
from mdcsec.agent.rules import RuleEngine
from mdcsec.cli import main as cli
from mdcsec.common.crypto import SigningKey, TrustStore
from mdcsec.common.events import ResourceRef, Source
from mdcsec.controller.buffer import EventEmitter, Outbox
from mdcsec.controller.client import ManagerClient
from mdcsec.controller.reporter import Reporter
from mdcsec.dataset.seed import seed_records
from mdcsec.gate import MigrationGate
from mdcsec.manager.app import create_app
from mdcsec.manager.store import ManagerStore
from mdcsec.routing import MigrationOrchestrator, ProjectCA, RouteRegistry
from mdcsec.routing.migration import Migration
from mdcsec.routing.registry import RouteUpdate, sign_route_update
from mdcsec.scanner import ImageScanner, VulnDB


def step(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> None:
    work = Path(tempfile.mkdtemp(prefix="mdcsec-demo-"))
    cli(["--log-level", "ERROR", "demo", str(work / "leaky.tar")])
    cli(["--log-level", "ERROR", "demo", str(work / "clean.tar"), "--clean"])
    db = VulnDB(work / "vulndb.sqlite")
    db.upsert(seed_records())
    scanner = ImageScanner(db, use_trivy=False, use_git_secrets=False)

    key_a, key_b = SigningKey.generate(), SigningKey.generate()
    trust = TrustStore()
    trust.add("mdc-a", key_a.public)
    trust.add("mdc-b", key_b.public)
    gate_a = MigrationGate("mdc-a", key_a, trust, scanner)
    gate_b = MigrationGate("mdc-b", key_b, trust, scanner)

    step("1. migration pre-check of a leaky image at MDC-A")
    res = gate_a.precheck("llm-infer", work / "leaky.tar", "mdc-b")
    print("decision:", res.decision)
    for reason in res.report.decision.reasons:
        print("  -", reason)

    step("2. clean image: attestation at MDC-A, verification at MDC-B")
    weights = work / "model.safetensors"
    weights.write_bytes(b"\x00" * 1_000_000)
    res = gate_a.precheck("llm-infer", work / "clean.tar", "mdc-b", {"weights": weights})
    arrival = gate_b.verify_arrival(res.envelope, work / "clean.tar", {"weights": (weights, res.manifests["weights"])})
    print("decision:", res.decision, "| admitted at MDC-B:", arrival.admitted, "| signer:", arrival.check.signer)

    step("3. node-agent detections -> outbox -> Security Manager")
    resource = ResourceRef("mdc-b", "cluster-1", "gpu-node-3")
    store = ManagerStore()
    manager = TestClient(create_app(store, gate_trust=trust))
    outbox = Outbox()
    emitter = EventEmitter("mdc-b.cluster-1.gpu-node-3", outbox, "0.2.0")
    rules, analyzer = RuleEngine(), Analyzer(resource)
    pod = {"namespace": "ai", "pod": "llm-infer-0", "container": "server", "labels": {"mdcsec.io/profile": "inference"}}
    observations = [
        RawEvent(type=EXEC, source=Source.EBPF, ts=1000, binary="/tmp/xmrig", args=["-o", "stratum+tcp://p:3333"],
                 container_id="c" * 64, **pod),
        RawEvent(type=K8S, source=Source.K8S_EVENT, ts=1030, reason="OOMKilled", **pod),
        RawEvent(type=K8S, source=Source.K8S_EVENT, ts=5000, namespace="ai", pod="trainer-0", container="main",
                 reason="OOMKilled"),
    ]
    for obs in observations:
        for ev in analyzer.process(obs, rules.evaluate(obs)):
            emitter.emit(ev)
            print(f"  seq {ev.seq}: {ev.category.value:<10} {ev.severity.value:<8} {ev.kind}")
    stats = Reporter(outbox, ManagerClient("http://testserver", client=manager)).flush_once()
    print("forwarded:", stats.sent, "acked:", stats.acked, "| manager last_seq:",
          store.agent(emitter.agent_id)["last_seq"])
    verification = manager.post("/v1/verifications", json={"envelope": res.envelope, "reporter_mdc": "mdc-b",
                                                            "admitted": arrival.admitted}).json()
    print("verification recorded:", json.dumps({k: verification[k] for k in ("signature_ok", "signer", "service")}))

    step("4. route switch MDC-A -> MDC-B with signed update")
    ca = ProjectCA.create(trust_domain="mdc.project")
    routes = RouteRegistry(ca, ["mdc-a", "mdc-b", "mdc-c"])
    old = ca.issue_service("mdc-a", "llm-infer")
    routes.apply(sign_route_update(RouteUpdate("llm-infer", "mdc-a", "10.1.0.5:8443", 1, __import__("time").time()),
                                   old.cert, old.key))
    new = ca.issue_service("mdc-b", "llm-infer")
    orch = MigrationOrchestrator(routes, ca, resource, health_check=lambda endpoint: True)
    m = orch.run(Migration("llm-infer", "mdc-a", "mdc-b", "10.2.0.10:8443"), arrival.admitted, new.cert, new.key)
    print("state:", m.state.value, "| route:", routes.get("llm-infer").endpoint,
          "| old cert revoked:", ca.is_revoked(old.cert.serial_number))
    print(f"\nartifacts in {work}")


if __name__ == "__main__":
    main()
