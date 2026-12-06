"""Cluster controller process: relay API + forwarding + heartbeat + policy sync + periodic scan."""

from __future__ import annotations

import signal
import threading
from pathlib import Path
from typing import Any

from .. import AGENT_VERSION
from ..common.crypto import VerifyKey
from ..common.events import ResourceRef
from ..common.log import get_logger
from ..scanner.report import ImageScanner, ScanPolicy
from ..scanner.vulndb import VulnDB
from .buffer import EventEmitter, Outbox
from .client import ManagerClient
from .heartbeat import HeartbeatLoop, build_heartbeat
from .periodic import PeriodicScanner
from .policy_sync import PolicySync
from .registry import RegistryClient
from .reporter import Reporter

log = get_logger("controller")


class ControllerService:
    def __init__(self, cfg: dict[str, Any], tunnel_status=None) -> None:
        self.cfg = cfg
        r = cfg["resource"]
        self.resource = ResourceRef(r["mdc_id"], r["cluster_id"], r.get("node_id"))
        ccfg = cfg["controller"]
        tls = cfg["tls"]
        self.agent_id = f"{self.resource.mdc_id}.{self.resource.cluster_id}.controller"
        self.outbox = Outbox(ccfg["buffer_path"])
        self.emitter = EventEmitter(self.agent_id, self.outbox, AGENT_VERSION)
        self.client = ManagerClient(cfg["manager"]["url"], ca=tls.get("ca"), cert=tls.get("cert"),
                                    key=tls.get("key"), token=tls.get("token"))
        self.reporter = Reporter(self.outbox, self.client, int(ccfg.get("batch_size", 200)))
        self.tunnel_status = tunnel_status
        self.stop = threading.Event()
        self.threads: list[threading.Thread] = []
        self.policy_sync: PolicySync | None = None
        key_path = ccfg.get("policy_public_key")
        if key_path and Path(key_path).exists():
            self.policy_sync = PolicySync(self.client, VerifyKey.load(key_path), ccfg["policy_dir"],
                                          self.emitter, self.resource)
        self.periodic: PeriodicScanner | None = None
        reg = ccfg.get("registry") or {}
        if reg.get("url") and reg.get("repositories"):
            db = VulnDB(cfg["dataset"]["db_path"])
            scanner = ImageScanner(db, policy=ScanPolicy.from_config(cfg["gate"]))
            self.periodic = PeriodicScanner(
                RegistryClient(reg["url"], reg.get("username"), reg.get("password")), scanner, self.emitter,
                self.resource, list(reg["repositories"]),
                Path(ccfg["buffer_path"]).with_name("periodic.db"))

    def heartbeat_payload(self) -> dict[str, Any]:
        tunnels = []
        for t in (self.tunnel_status() if self.tunnel_status else []):
            d = t.to_dict()
            if d["state"] == "ESTABLISHED" and not t.healthy:
                d["state"] = "DEGRADED"  # IKE SA up but no installed CHILD_SA: traffic is not protected
            tunnels.append(d)
        return build_heartbeat(
            self.agent_id, self.resource, "cluster-controller", policy_dir=self.cfg["controller"]["policy_dir"],
            collectors={"relay": "running", "periodic-scan": "running" if self.periodic else "disabled",
                        "policy-sync": "running" if self.policy_sync else "disabled"},
            buffer_depth=self.outbox.depth(), tunnels=tunnels,
            last_scan_at=self.periodic.last_run if self.periodic else None)

    def _spawn(self, name: str, target, *args) -> None:
        t = threading.Thread(target=target, args=(self.stop, *args), name=name, daemon=True)
        t.start()
        self.threads.append(t)

    def start(self) -> None:
        ccfg = self.cfg["controller"]
        self._spawn("reporter", self.reporter.run)
        hb = HeartbeatLoop(self.client, self.heartbeat_payload, float(self.cfg["agent"]["heartbeat_interval_s"]))
        self._spawn("heartbeat", hb.run)
        if self.policy_sync:
            self._spawn("policy-sync", self.policy_sync.run, float(ccfg["policy_poll_interval_s"]))
        if self.periodic:
            self._spawn("periodic-scan", self.periodic.run, float(ccfg["periodic_scan_interval_s"]))

    def serve(self) -> None:  # pragma: no cover - process entry point
        import uvicorn

        from .relay import create_relay_app, flush_heartbeats

        self.start()
        app = create_relay_app(self.outbox, self.client)

        def flush_loop(stop: threading.Event) -> None:
            while not stop.is_set():
                flush_heartbeats(app, self.client)
                stop.wait(15.0)

        self._spawn("heartbeat-flush", flush_loop)
        host, _, port = self.cfg["controller"]["listen"].rpartition(":")
        tls = self.cfg["tls"]
        signal.signal(signal.SIGTERM, lambda *_: self.stop.set())
        import ssl

        uvicorn.run(app, host=host or "0.0.0.0", port=int(port),
                    ssl_certfile=tls.get("cert"), ssl_keyfile=tls.get("key"), ssl_ca_certs=tls.get("ca"),
                    ssl_cert_reqs=ssl.CERT_REQUIRED if tls.get("ca") else ssl.CERT_NONE,  # mTLS from node agents
                    log_level="info")
        self.stop.set()
