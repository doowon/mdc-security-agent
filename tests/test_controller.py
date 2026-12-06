from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from mdcsec.common.crypto import SigningKey
from mdcsec.common.events import Category, HashChain, SecurityEvent, Severity, Source
from mdcsec.controller.buffer import EventEmitter, Outbox
from mdcsec.controller.client import ManagerClient, UpstreamError
from mdcsec.controller.heartbeat import HeartbeatLoop, build_heartbeat
from mdcsec.controller.periodic import PeriodicScanner
from mdcsec.controller.policy_sync import PolicySync
from mdcsec.controller.registry import RegistryClient, RegistryError
from mdcsec.controller.relay import create_relay_app, flush_heartbeats
from mdcsec.controller.reporter import Reporter
from mdcsec.manager.app import create_app
from mdcsec.manager.store import ManagerStore
from mdcsec.policy.bundle import build_bundle
from mdcsec.scanner import ImageScanner

from conftest import AWS_SECRET, write_oci_layout


def ev(resource, kind="runtime.x", sev=Severity.HIGH) -> SecurityEvent:
    return SecurityEvent(resource, "", Source.EBPF, Category.SUSPICIOUS, sev, kind)


@pytest.fixture
def manager():
    store = ManagerStore()
    return store, TestClient(create_app(store))


# ---------------------------------------------------------------------- outbox
def test_outbox_chain_persists_across_restart(tmp_path, resource):
    path = tmp_path / "outbox.db"
    em = EventEmitter("a1", Outbox(path), "0.2.0")
    for i in range(3):
        em.emit(ev(resource, f"k{i}"))
    em.outbox.close()

    ob = Outbox(path)
    em2 = EventEmitter("a1", ob, "0.2.0")
    assert em2.last_seq == 3
    em2.emit(ev(resource))
    rows = [SecurityEvent.from_dict(e) for e in ob.batch("a1")]
    assert [e.seq for e in rows] == [1, 2, 3, 4]
    assert HashChain.verify(rows).ok
    assert ob.ack("a1", 2) == 2 and ob.depth() == 2


def test_outbox_prunes_low_severity_first(resource):
    ob = Outbox(max_rows=5)
    em = EventEmitter("a1", ob)
    for i in range(4):
        em.emit(ev(resource, f"info{i}", Severity.INFO))
    for i in range(4):
        em.emit(ev(resource, f"crit{i}", Severity.CRITICAL))
    kept = [e["severity"] for e in ob.batch("a1", 100)]
    assert ob.depth() == 5 and kept.count("critical") == 4
    assert ob.counter("pruned") == 3


# ---------------------------------------------------------------- store/forward
def test_reporter_store_and_forward_with_outage(manager, resource):
    store, http = manager
    ob = Outbox()
    em = EventEmitter("node-1", ob, "0.2.0")
    for i in range(7):
        em.emit(ev(resource, f"k{i}"))

    down = ManagerClient("http://manager", client=httpx.Client(
        base_url="http://manager", transport=httpx.MockTransport(lambda r: httpx.Response(503))))
    rep = Reporter(ob, down, batch_size=3)
    with pytest.raises(UpstreamError):
        rep.flush_once()
    assert ob.depth() == 7  # nothing lost while the manager is unreachable

    rep.client = ManagerClient("http://testserver", client=http)
    stats = rep.flush_once()
    assert stats.sent == 7 and stats.acked == 7 and ob.depth() == 0
    assert store.agent("node-1")["last_seq"] == 7


def test_reporter_parks_permanently_rejected_batch(resource):
    ob = Outbox()
    EventEmitter("n", ob).emit(ev(resource))
    bad = ManagerClient("http://m", client=httpx.Client(
        base_url="http://m", transport=httpx.MockTransport(lambda r: httpx.Response(422, json={"detail": "x"}))))
    stats = Reporter(ob, bad).flush_once()
    assert stats.errors and ob.depth() == 0


def test_reporter_backoff_grows_and_is_capped(resource):
    rep = Reporter(Outbox(), None, base_backoff=1, max_backoff=8)  # type: ignore[arg-type]
    assert rep.next_delay() == 0
    rep.failures = 10
    assert 4 <= rep.next_delay() <= 8


# ------------------------------------------------------------------------- relay
def test_relay_buffers_agent_batches_and_heartbeats(manager, resource):
    store, http = manager
    ob = Outbox()
    relay = create_relay_app(ob, upstream=None)
    rc = TestClient(relay)
    chain = HashChain()
    batch = [chain.append(SecurityEvent(resource, "node-9", Source.EBPF, Category.FAULT, Severity.MEDIUM,
                                        "k8s.oom")).to_dict() for _ in range(3)]
    r = rc.post("/v1/events:batch", json={"agent_id": "node-9", "events": batch}).json()
    assert r["accepted"] == 3 and r["ack_seq"] == 3
    r = rc.post("/v1/events:batch", json={"agent_id": "node-9", "events": batch[-1:]}).json()
    assert r["duplicates"] == 1

    hb = build_heartbeat("node-9", resource, "node-agent", collectors={"procfs": "running"})
    assert rc.post("/v1/agents/node-9/heartbeat", json=hb).json()["queued"]

    upstream = ManagerClient("http://testserver", client=http)
    assert flush_heartbeats(relay, upstream) == 1
    Reporter(ob, upstream).flush_once()
    assert store.agent("node-9")["last_seq"] == 3
    assert rc.get("/healthz").json()["buffered"] == 0


def test_heartbeat_loop_learns_expected_policy(manager, resource):
    _, http = manager
    loop = HeartbeatLoop(ManagerClient("http://testserver", client=http),
                         lambda: build_heartbeat("ctl", resource, "cluster-controller"))
    assert loop.beat()["ok"] and loop.expected_policy_hash is None


# ------------------------------------------------------------------- policy sync
def test_policy_sync_verifies_installs_and_applies(manager, tmp_path, resource):
    store, http = manager
    key = SigningKey.generate()
    files = {"kyverno/a.yaml": b"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n---\nkind: B\n",
             "seccomp/inference.json": b"{}"}
    bundle, manifest, sig, phash = build_bundle(files, "2026.12.1", key)
    store.put_policy("2026.12.1", bundle, manifest, sig, phash)
    applied: list[dict] = []
    ob = Outbox()
    em = EventEmitter("ctl", ob)
    sync = PolicySync(ManagerClient("http://testserver", client=http), key.public, tmp_path / "pol", em, resource,
                      applier=applied.append)
    res = sync.sync_once()
    assert res.changed and res.applied == 2 and sync.current_hash == phash
    assert (tmp_path / "pol" / "current" / "seccomp" / "inference.json").exists()
    assert not sync.sync_once().changed  # idempotent
    assert ob.batch("ctl")[0]["kind"] == "policy.applied" and em.policy_version == "2026.12.1"

    # a bundle signed by an unknown key is refused and reported
    rogue = SigningKey.generate()
    b2, m2, s2, h2 = build_bundle({"kyverno/a.yaml": b"kind: Evil\n"}, "2026.12.2", rogue)
    store.put_policy("2026.12.2", b2, m2, s2, h2)
    res = sync.sync_once()
    assert not res.changed and "manifest signature invalid" in res.problems
    assert sync.current_hash == phash
    assert ob.batch("ctl")[-1]["kind"] == "policy.rejected"


# --------------------------------------------------------------- registry client
class FakeRegistry:
    """Serves an OCI layout over the registry v2 API with bearer-token auth."""

    def __init__(self, layout: Path, repo: str, tags: list[str]) -> None:
        self.layout, self.repo, self.tags = layout, repo, tags
        self.token_requests = 0
        index = json.loads((layout / "index.json").read_text())
        self.manifest_digest = index["manifests"][0]["digest"]
        self.corrupt_blob = False

    def blob(self, digest: str) -> bytes:
        return (self.layout / "blobs" / "sha256" / digest.split(":")[1]).read_bytes()

    def __call__(self, req: httpx.Request) -> httpx.Response:
        if req.url.host == "auth.test":
            self.token_requests += 1
            assert req.url.params["scope"] == f"repository:{self.repo}:pull"
            return httpx.Response(200, json={"token": "tok"})
        if req.headers.get("authorization") != "Bearer tok":
            return httpx.Response(401, headers={
                "WWW-Authenticate": 'Bearer realm="https://auth.test/token",service="reg.test"'})
        path = req.url.path
        if path.endswith("/tags/list"):
            if "last" not in req.url.params:
                return httpx.Response(200, json={"tags": self.tags[:1]},
                                      headers={"Link": f'</v2/{self.repo}/tags/list?n=1&last={self.tags[0]}>; '
                                                       'rel="next"'})
            return httpx.Response(200, json={"tags": self.tags[1:]})
        if "/manifests/" in path:
            raw = self.blob(self.manifest_digest)
            return httpx.Response(200, content=raw, headers={"Docker-Content-Digest": self.manifest_digest})
        if "/blobs/" in path:
            data = self.blob(path.rsplit("/", 1)[1])
            return httpx.Response(200, content=data + (b"x" if self.corrupt_blob else b""))
        return httpx.Response(404)


@pytest.fixture
def registry(tmp_path):
    layout = write_oci_layout(tmp_path / "src", [
        {"etc/os-release": b"ID=debian\n", "var/lib/dpkg/status":
            b"Package: runc\nStatus: install ok installed\nVersion: 1.1.5+ds1-1\n"},
        {"app/.env": f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}\n".encode()},
    ])
    fake = FakeRegistry(layout, "ai/infer", ["1.0", "1.1"])
    client = RegistryClient("https://reg.test", client=httpx.Client(transport=httpx.MockTransport(fake)))
    return fake, client


def test_registry_token_auth_tags_and_pull(registry, tmp_path):
    fake, client = registry
    assert client.list_tags("ai/infer") == ["1.0", "1.1"]
    root, digest = client.pull_to_layout("ai/infer", "1.1", tmp_path / "pulled")
    assert digest == fake.manifest_digest and fake.token_requests == 1
    report = ImageScanner(use_trivy=False, use_git_secrets=False).scan(root)
    assert report.decision.action == "block" and report.summary()["secrets"] >= 1

    fake.corrupt_blob = True
    with pytest.raises(RegistryError, match="digest mismatch"):
        client.pull_to_layout("ai/infer", "1.0", tmp_path / "again")


def test_periodic_scan_flags_once_per_digest_and_dataset(registry, resource):
    _, client = registry
    ob = Outbox()
    em = EventEmitter("ctl", ob)
    ps = PeriodicScanner(client, ImageScanner(use_trivy=False, use_git_secrets=False), em, resource, ["ai/infer"])
    first = ps.scan_once()
    assert first.scanned == ["ai/infer:1.0"] and first.skipped == ["ai/infer:1.1"]  # both tags share a digest
    assert first.flagged and not first.errors
    out = ob.batch("ctl")
    assert out[0]["kind"] == "periodic.scan.block" and out[0]["category"] == "malicious"
    assert out[0]["detail"]["action"] == "update-or-patch"
    second = ps.scan_once()
    assert not second.scanned and len(second.skipped) == 2


def test_manager_client_maps_errors():
    def handler(req: httpx.Request) -> httpx.Response:
        return {"/v1/policies/latest": httpx.Response(404), "/x": httpx.Response(429)}.get(
            req.url.path, httpx.Response(200, json={"ok": True}))

    c = ManagerClient("http://m", client=httpx.Client(base_url="http://m", transport=httpx.MockTransport(handler)))
    assert c.get_policy() is None
    with pytest.raises(UpstreamError) as exc:
        c._request("GET", "/x")
    assert exc.value.retryable
    assert hashlib.sha256(b"").hexdigest()  # keep hashlib import meaningful for readers


def test_controller_service_wiring(tmp_path, manager):
    from mdcsec.common.config import load_config
    from mdcsec.controller.service import ControllerService
    from mdcsec.ipsec.status import TunnelStatus

    _, http = manager
    cfg = load_config(None, environ={})
    cfg["resource"].update({"mdc_id": "mdc-a", "cluster_id": "c1"})
    cfg["controller"].update({"buffer_path": str(tmp_path / "ob.db"), "policy_dir": str(tmp_path / "pol")})
    svc = ControllerService(cfg, tunnel_status=lambda: [TunnelStatus("mdc-a--mdc-b", "ESTABLISHED")])
    assert svc.agent_id == "mdc-a.c1.controller" and svc.policy_sync is None and svc.periodic is None
    hb = svc.heartbeat_payload()
    assert hb["role"] == "cluster-controller" and hb["tunnels"][0]["name"] == "mdc-a--mdc-b"
    assert hb["tunnels"][0]["state"] == "DEGRADED"
    svc.client = svc.reporter.client = ManagerClient("http://testserver", client=http)
    assert svc.client.heartbeat(hb)["ok"]
    status = http.get("/v1/agents/mdc-a.c1.controller/status").json()
    assert "tunnel_down" in status["flags"]
