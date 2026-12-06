from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from mdcsec.cli import main
from mdcsec.common.events import Category, HashChain, SecurityEvent, Severity, Source
from mdcsec.manager.sinks import MemorySink
from mdcsec.manager.store import ManagerStore

grpc = pytest.importorskip("grpc")


def test_grpc_stream_events(resource):
    from mdcsec.manager.grpc_server import event_to_pb, pb_to_event, serve, stream_batches

    chain = HashChain()
    evs = [chain.append(SecurityEvent(resource, "n1", Source.EBPF, Category.MALICIOUS, Severity.CRITICAL,
                                      "runtime.crypto-miner", subject={"pod": "p"}, detail={"n": i})).to_dict()
           for i in range(4)]
    assert pb_to_event(event_to_pb(evs[0]))["hash"] == evs[0]["hash"]
    store, sink = ManagerStore(), MemorySink()
    server, port = serve(store, "127.0.0.1:0", sink, workers=4)
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            acks = stream_batches(ch, [("n1", evs[:2]), ("n1", evs[1:]), ("other", evs[:1])])
    finally:
        server.stop(0)
    assert [a["ack_seq"] for a in acks[:2]] == [2, 4]
    assert acks[1]["duplicates"] == 1 and acks[1]["accepted"] == 2
    assert acks[2]["rejected"] == 1 and "mixed agent ids" in acks[2]["problems"][0]
    assert len(sink.events) == 4 and store.agent("n1")["last_seq"] == 4


# ------------------------------------------------------------------------- CLI
def run(capsys, *args: str) -> tuple[int, str]:
    code = main(["--log-level", "ERROR", *args])
    return code, capsys.readouterr().out


def test_cli_scan_gate_and_dataset(tmp_path, capsys):
    leaky, clean, db = tmp_path / "leaky.tar", tmp_path / "clean.tar", tmp_path / "v.db"
    assert run(capsys, "demo", str(leaky))[0] == 0
    assert run(capsys, "demo", str(clean), "--clean")[0] == 0
    code, out = run(capsys, "dataset", "seed", "--db", str(db))
    assert json.loads(out)["stored"] == 24
    code, out = run(capsys, "scan", str(leaky), "--db", str(db), "--no-trivy", "--no-git-secrets", "--json",
                    "--sbom", str(tmp_path / "sbom.json"))
    data = json.loads(out)
    assert code == 1 and data["summary"]["decision"] == "block"
    assert {v["cve_id"] for v in data["vulnerabilities"]} >= {"CVE-2024-21626"}
    assert json.loads((tmp_path / "sbom.json").read_text())["bomFormat"] == "CycloneDX"
    code, out = run(capsys, "scan", str(leaky), "--no-trivy", "--no-git-secrets", "--fail-on", "never")
    assert code == 0 and "decision   block" in out
    assert json.loads(run(capsys, "dataset", "stats", "--db", str(db))[1])["cves"] == 24

    keys = tmp_path / "keys"
    run(capsys, "gate", "keygen", "--name", "mdc-a", "--out", str(keys))
    weights = tmp_path / "w.bin"
    weights.write_bytes(b"\x01" * 3000)
    att, man = tmp_path / "att.json", tmp_path / "man.json"
    code, out = run(capsys, "gate", "precheck", "--image", str(clean), "--service", "llm", "--mdc", "mdc-a",
                    "--target", "mdc-b", "--key", str(keys / "mdc-a.key.pem"), "--no-trivy",
                    "--artifact", f"weights={weights}", "--out", str(att), "--manifests-out", str(man))
    assert code == 0 and json.loads(out)["decision"] == "allow"
    code, out = run(capsys, "gate", "verify", "--image", str(clean), "--attestation", str(att), "--trust",
                    str(keys), "--mdc", "mdc-b", "--no-trivy", "--manifests", str(man),
                    "--artifact", f"weights={weights}")
    assert code == 0 and json.loads(out)["admitted"]
    weights.write_bytes(b"\x02" * 3000)
    code, out = run(capsys, "gate", "verify", "--image", str(clean), "--attestation", str(att), "--trust",
                    str(keys), "--mdc", "mdc-b", "--no-trivy", "--manifests", str(man),
                    "--artifact", f"weights={weights}")
    assert code == 1 and not json.loads(out)["admitted"]
    code, out = run(capsys, "gate", "precheck", "--image", str(leaky), "--service", "llm", "--mdc", "mdc-a",
                    "--target", "mdc-b", "--key", str(keys / "mdc-a.key.pem"), "--no-trivy")
    assert code == 1 and json.loads(out)["attestation"] is None


def test_cli_policy_ca_ipsec_patch(tmp_path, capsys):
    pol = tmp_path / "policies"
    code, out = run(capsys, "policy", "render", "--out", str(pol), "--namespace", "ai")
    assert code == 0 and "networkpolicy/ai.yaml" in json.loads(out)["written"]
    run(capsys, "gate", "keygen", "--name", "policy", "--out", str(tmp_path / "k"))
    code, out = run(capsys, "policy", "bundle", "--dir", str(pol), "--version", "v1",
                    "--key", str(tmp_path / "k" / "policy.key.pem"), "--out", str(tmp_path / "bundle.json"))
    assert code == 0 and len(json.loads(out)["policy_hash"]) == 64
    trace = tmp_path / "trace.txt"
    trace.write_text("read write openat mount\n")
    code, out = run(capsys, "policy", "learn", "--input", str(trace), "--out", str(tmp_path / "sec.json"))
    assert json.loads(out)["rejected_forbidden"] == ["mount"]

    pki = tmp_path / "pki"
    run(capsys, "ca", "init", "--dir", str(pki), "--trust-domain", "mdc.test")
    code, out = run(capsys, "ca", "issue-service", "--dir", str(pki), "--mdc", "mdc-a", "--service", "llm")
    serial = json.loads(out)["serial"]
    assert Path(json.loads(out)["cert"]).exists()
    run(capsys, "ca", "issue-gateway", "--dir", str(pki), "--name", "mdc-a-gw", "--ip", "192.0.2.1")
    code, out = run(capsys, "ca", "revoke", "--dir", str(pki), "--serial", serial)
    assert code == 0 and (pki / "ca.crl").exists()

    topo = tmp_path / "topology.yaml"
    topo.write_text(yaml.safe_dump({"hub": "mdc-a", "sites": {
        "mdc-a": {"gateway": "192.0.2.1", "subnets": ["10.1.0.0/16"]},
        "mdc-b": {"gateway": "192.0.2.2", "subnets": ["10.2.0.0/16"]}}}))
    code, out = run(capsys, "ipsec", "render", "--topology", str(topo), "--out", str(tmp_path / "ipsec"))
    assert json.loads(out)["tunnels"] == ["mdc-a--mdc-b"]
    assert (tmp_path / "ipsec" / "mdc-b.swanctl.conf").read_text().count("connections {") == 1

    df = tmp_path / "Dockerfile"
    df.write_text("FROM python:3.11-slim\nCOPY .env /app/.env\nCMD [\"python\"]\n")
    code, out = run(capsys, "patch", str(df), "--diff", "--write", str(tmp_path / "Dockerfile.fixed"))
    assert "-COPY .env /app/.env" in out and "USER 10001" in (tmp_path / "Dockerfile.fixed").read_text()


def test_cli_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "mdcsec" in capsys.readouterr().out


def test_core_interfaces_collect_analyze_enforce(tmp_path, resource):
    """Report Table 1: Collect / Analyze / Enforce served over gRPC."""
    from mdcsec.agent.collectors.base import Collector
    from mdcsec.agent.grpc_services import AnalyzerServicer, EnforcerServicer, serve_agent_interfaces
    from mdcsec.agent.rawevent import EXEC, K8S, RawEvent
    from mdcsec.common.crypto import SigningKey
    from mdcsec.controller.policy_sync import PolicySync
    from mdcsec.policy.bundle import build_bundle
    from mdcsec.proto import agent_pb2, agent_pb2_grpc
    from mdcsec.proto.convert import pb_to_event, pb_to_raw, raw_to_pb

    class OneShot(Collector):
        name = "fake"

        def __init__(self) -> None:
            super().__init__()
            self.pending = [RawEvent(type=EXEC, source=Source.EBPF, ts=1000, pid=7, dst_port=None,
                                     binary="/usr/bin/xmrig", container_id="c" * 64, namespace="ai", pod="p",
                                     container="s", labels={"mdcsec.io/profile": "inference"},
                                     extra={"k": [1, 2]})]

        def poll(self):
            out, self.pending = self.pending, []
            return out

    roundtrip = pb_to_raw(raw_to_pb(OneShot().pending[0]))
    assert roundtrip.pid == 7 and roundtrip.dst_port is None and roundtrip.extra == {"k": [1, 2]}

    key = SigningKey.generate()
    applied: list = []
    sync = PolicySync(None, key.public, tmp_path / "pol", applier=applied.append)  # type: ignore[arg-type]
    server, port = serve_agent_interfaces("127.0.0.1:0", collectors=[OneShot()],
                                          analyzer=AnalyzerServicer(resource), enforcer=EnforcerServicer(sync))
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            stream = agent_pb2_grpc.CollectorStub(ch).Collect(agent_pb2.CollectRequest(interval_s=0.05))
            obs = next(iter(stream))
            stream.cancel()
            assert obs.binary == "/usr/bin/xmrig" and obs.pid == 7 and not obs.HasField("dst_port")

            k8s = raw_to_pb(RawEvent(type=K8S, source=Source.K8S_EVENT, ts=1020, namespace="ai", pod="p",
                                     container="s", reason="OOMKilled"))
            events = [pb_to_event(e) for e in agent_pb2_grpc.AnalyzerStub(ch).Analyze(iter([obs, k8s]))]
            assert [e["kind"] for e in events] == ["runtime.crypto-miner", "correlated.oom"]
            assert events[-1]["category"] == "malicious"
            assert all(e["seq"] == 0 for e in events)

            bundle, manifest, sig, phash = build_bundle({"np.yaml": b"kind: NetworkPolicy\n"}, "v7", key)
            enforcer = agent_pb2_grpc.EnforcerStub(ch)
            res = enforcer.Enforce(agent_pb2.PolicyBundle(version="v7", bundle=bundle,
                                                          manifest_json=json.dumps(manifest),
                                                          signature_json=json.dumps(sig)))
            assert res.ok and res.policy_hash == phash and res.applied == 1
            bad = enforcer.Enforce(agent_pb2.PolicyBundle(version="../x", bundle=bundle,
                                                          manifest_json=json.dumps(manifest),
                                                          signature_json=json.dumps(sig)))
            assert not bad.ok and "invalid policy version" in bad.problems[0]
    finally:
        server.stop(0)
