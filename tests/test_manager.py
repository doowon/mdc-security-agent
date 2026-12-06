from __future__ import annotations

import base64
import gzip
import hashlib
import json
import time

import pytest
from fastapi.testclient import TestClient

from mdcsec.common.crypto import SigningKey, TrustStore
from mdcsec.common.events import Category, HashChain, SecurityEvent, Severity, Source
from mdcsec.gate.attestation import Attestation, sign_attestation
from mdcsec.manager.app import TokenAuth, create_app
from mdcsec.manager.health import HealthPolicy, classify
from mdcsec.manager.sinks import FanoutSink, MemorySink, NdjsonSink, sink_from_config
from mdcsec.manager.store import ManagerStore
from mdcsec.policy.bundle import build_bundle

AGENT = "mdc-a.cluster-1.node-1"


def events(resource, n: int, chain: HashChain | None = None, agent: str = AGENT) -> list[dict]:
    chain = chain or HashChain()
    out = []
    for i in range(n):
        ev = SecurityEvent(resource, agent, Source.EBPF, Category.SUSPICIOUS, Severity.HIGH, f"runtime.k{i}",
                           subject={"pod": "llm-0", "namespace": "ai"}, detail={"i": i})
        out.append(chain.append(ev).to_dict())
    return out


def heartbeat(resource, agent: str = AGENT, **kw) -> dict:
    hb = {"agent_id": agent, "resource": {"mdc_id": resource.mdc_id, "cluster_id": resource.cluster_id,
                                          "node_id": resource.node_id},
          "agent_version": "0.2.0", "role": "node-agent", "timestamp": time.time(),
          "collectors": {"tetragon": "running"}, "tunnels": []}
    hb.update(kw)
    return hb


@pytest.fixture
def app_env():
    sink = MemorySink()
    gate_key = SigningKey.generate()
    trust = TrustStore()
    trust.add("mdc-a", gate_key.public)
    policy_key = SigningKey.generate()
    store = ManagerStore()
    app = create_app(store, gate_trust=trust, policy_key=policy_key.public, sink=sink)
    return TestClient(app), store, sink, gate_key, policy_key


def test_heartbeat_and_status(app_env, resource):
    client, *_ = app_env
    assert client.get("/healthz").json()["status"] == "ok"
    r = client.post(f"/v1/agents/{AGENT}/heartbeat", json=heartbeat(resource))
    assert r.status_code == 200 and r.json()["ok"]
    st = client.get(f"/v1/agents/{AGENT}/status").json()
    assert st["health"] == "ok" and st["collectors"]["tetragon"] == "running"
    assert client.get("/v1/agents/nope/status").status_code == 404
    bad = client.post("/v1/agents/other/heartbeat", json=heartbeat(resource))
    assert bad.status_code == 400


def test_batch_ingest_chain_duplicates_gap_conflict(app_env, resource):
    client, store, sink, *_ = app_env
    chain = HashChain()
    evs = events(resource, 5, chain)
    r = client.post("/v1/events:batch", json={"agent_id": AGENT, "events": evs[:3]}).json()
    assert (r["accepted"], r["ack_seq"], r["chain_ok"]) == (3, 3, True)
    assert len(sink.events) == 3

    # resend overlapping batch (retry after lost ack) -> duplicates, not re-emitted
    body = gzip.compress(json.dumps({"agent_id": AGENT, "events": evs[1:5]}).encode())
    r = client.post("/v1/events:batch", content=body,
                    headers={"Content-Encoding": "gzip", "Content-Type": "application/json"}).json()
    assert (r["accepted"], r["duplicates"], r["ack_seq"]) == (2, 2, 5)
    assert len(sink.events) == 5

    # gap: seq 6 missing
    more = events(resource, 3, chain)
    r = client.post("/v1/events:batch", json={"agent_id": AGENT, "events": [more[0], more[2]][1:]}).json()
    assert r["gaps"] == [[6, 7]] and r["ack_seq"] == 8

    # conflict: a different record for an already accepted seq
    forged = events(resource, 1)[0]
    forged["agent_id"] = AGENT
    r = client.post("/v1/events:batch", json={"agent_id": AGENT, "events": [forged]}).json()
    assert r["rejected"] == 1 and "conflicts" in r["problems"][0]
    kinds = {i["kind"] for i in client.get("/v1/incidents").json()}
    assert {"gap", "conflict"} <= kinds


def test_tampered_and_relinked_records(app_env, resource):
    client, *_ = app_env
    chain = HashChain()
    evs = events(resource, 2, chain)
    evs[1]["detail"]["i"] = 42  # altered after hashing
    r = client.post("/v1/events:batch", json={"agent_id": AGENT, "events": evs}).json()
    assert r["accepted"] == 1 and "hash mismatch" in r["problems"][0]

    # valid hash but prev_hash points elsewhere (records deleted and the chain rebuilt)
    rebuilt = events(resource, 2, HashChain(1, "e" * 64))
    r = client.post("/v1/events:batch", json={"agent_id": AGENT, "events": rebuilt[:1]}).json()
    assert not r["chain_ok"]
    client.post(f"/v1/agents/{AGENT}/heartbeat", json=heartbeat(resource))
    st = client.get(f"/v1/agents/{AGENT}/status").json()
    assert st["health"] == "tamper_suspect"


def test_batch_validation(app_env, resource):
    client, *_ = app_env
    evs = events(resource, 1)
    r = client.post("/v1/events:batch", json={"agent_id": "someone-else", "events": evs})
    assert r.status_code == 422
    r = client.post("/v1/events:batch", content=b"\x1f\x8bnot-gzip", headers={"Content-Encoding": "gzip"})
    assert r.status_code == 400


def test_event_queries_and_summary(app_env, resource):
    client, *_ = app_env
    client.post("/v1/events:batch", json={"agent_id": AGENT, "events": events(resource, 4)})
    rows = client.get("/v1/events", params={"min_severity": "high", "mdc_id": "mdc-a", "limit": 2}).json()
    assert len(rows) == 2 and rows[0]["severity"] == "high"
    s = client.get("/v1/summary").json()
    assert s["events_by_category"]["suspicious"] == 4


def test_verifications_endpoint(app_env):
    client, _, _, gate_key, _ = app_env
    env = sign_attestation(Attestation("llm", "img", "sha256:c", [], "mdc-a", "mdc-b", "allow", {}), gate_key)
    out = client.post("/v1/verifications", json={"envelope": env, "reporter_mdc": "mdc-b", "admitted": True}).json()
    assert out["signature_ok"] and out["signer"] == "mdc-a" and out["service"] == "llm"
    rogue = sign_attestation(Attestation("llm", "img", "c", [], "mdc-a", "mdc-b", "allow", {}),
                             SigningKey.generate())
    out = client.post("/v1/verifications", json={"envelope": rogue, "reporter_mdc": "mdc-b"}).json()
    assert not out["signature_ok"] and "signature not trusted" in out["problems"]
    assert len(client.get("/v1/verifications", params={"service": "llm"}).json()) == 2


def test_policy_upload_distribution_and_mismatch_flag(app_env, resource):
    client, store, _, _, policy_key = app_env
    bundle, manifest, sig, phash = build_bundle({"kyverno/a.yaml": b"kind: X\n"}, "v1", policy_key)
    body = {"version": "v1", "bundle_b64": base64.b64encode(bundle).decode(), "manifest": manifest,
            "signature": sig}
    assert client.post("/v1/policies", json=body).json()["hash"] == phash
    assert client.get("/v1/policies/latest").json()["version"] == "v1"
    assert client.get("/v1/policies/v9").status_code == 404

    forged = dict(body, bundle_b64=base64.b64encode(build_bundle({"kyverno/a.yaml": b"kind: Y\n"}, "v1",
                                                                  policy_key)[0]).decode())
    assert client.post("/v1/policies", json=forged).status_code == 400
    wrong = dict(body, version="v2")
    assert client.post("/v1/policies", json=wrong).status_code == 400

    client.post(f"/v1/agents/{AGENT}/heartbeat", json=heartbeat(resource, policy_hash="0" * 64))
    st = client.get(f"/v1/agents/{AGENT}/status").json()
    assert "policy_mismatch" in st["flags"]
    client.post(f"/v1/agents/{AGENT}/heartbeat", json=heartbeat(resource, policy_hash=phash))
    assert client.get(f"/v1/agents/{AGENT}/status").json()["health"] == "ok"


def test_token_auth(resource):
    token_hash = hashlib.sha256(b"s3cret").hexdigest()
    app = create_app(ManagerStore(), auth=TokenAuth({AGENT: token_hash}, admin_token_sha256=token_hash))
    client = TestClient(app)
    assert client.post(f"/v1/agents/{AGENT}/heartbeat", json=heartbeat(resource)).status_code == 401
    ok = client.post(f"/v1/agents/{AGENT}/heartbeat", json=heartbeat(resource),
                     headers={"Authorization": "Bearer s3cret"})
    assert ok.status_code == 200
    assert client.post("/v1/events:batch", json={"agent_id": AGENT, "events": events(resource, 1)}).status_code == 401
    assert client.post("/v1/policies", json={"version": "v", "bundle_b64": "", "manifest": {},
                                             "signature": {}}).status_code == 401


def test_health_classification():
    pol = HealthPolicy(stale_after_s=60, down_after_s=300)
    now = 1000.0
    assert classify({"last_heartbeat": None}, None, pol, now)[0] == "never_seen"
    assert classify({"last_heartbeat": now - 100}, None, pol, now)[0] == "stale"
    assert classify({"last_heartbeat": now - 400, "chain_broken": 1}, None, pol, now)[0] == "down"
    overall, flags = classify({"last_heartbeat": now, "info": {
        "collectors": {"falco": "error: no such file"},
        "tunnels": [{"name": "mdc-a-mdc-b", "state": "CONNECTING"}]}}, None, pol, now)
    assert overall == "tunnel_down" and "collector_error" in flags


def test_sinks(tmp_path):
    mem = MemorySink()
    nd = NdjsonSink(tmp_path / "out" / "events.ndjson")
    fan = FanoutSink(mem, nd)
    fan.emit([{"a": 1}, {"b": 2}])
    fan.close()
    assert len(mem.events) == 2
    assert len((tmp_path / "out" / "events.ndjson").read_text().splitlines()) == 2
    assert type(sink_from_config({})).__name__ == "NullSink"
    assert type(sink_from_config({"type": "ndjson", "path": str(tmp_path / "x.ndjson")})).__name__ == "NdjsonSink"


def test_integer_timestamps_survive_json_transport(app_env, resource):
    """Regression: collectors may produce int timestamps; pydantic turns them into floats."""
    client, *_ = app_env
    chain = HashChain()
    evs = [chain.append(SecurityEvent(resource, AGENT, Source.EBPF, Category.MALICIOUS, Severity.CRITICAL,
                                      "runtime.crypto-miner", timestamp=1000 + i,
                                      detail={"targets": [("10.0.0.1", 22)]})).to_dict() for i in range(2)]
    r = client.post("/v1/events:batch", json={"agent_id": AGENT, "events": evs}).json()
    assert r["accepted"] == 2 and not r["problems"]
