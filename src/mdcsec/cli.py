"""``mdcsec`` command-line interface."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .common.config import load_config
from .common.log import setup_logging


def _print(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))


# --------------------------------------------------------------------------- scan
def cmd_scan(a: argparse.Namespace) -> int:
    from .scanner import ImageScanner, ScanPolicy, SecretScanner, VulnDB

    db = VulnDB(a.db) if a.db else None
    scanner = ImageScanner(db, SecretScanner(base_layers=a.base_layers), ScanPolicy(),
                           use_trivy=not a.no_trivy, use_git_secrets=not a.no_git_secrets)
    report = scanner.scan(a.image)
    if a.sbom:
        Path(a.sbom).write_text(json.dumps(scanner.sbom(a.image), indent=2))
    data = report.to_dict(include_sbom=a.components)
    if a.json:
        _print(data)
    else:
        s = data["summary"]
        print(f"image      {', '.join(data['image']['repo_tags']) or data['image']['config_digest']}")
        print(f"decision   {s['decision']}")
        print(f"secrets    {s['secrets']} ({s['hidden_secrets']} hidden in earlier layers)")
        print(f"packages   {s['components']}   vulnerabilities {s['vulnerabilities']} {s['by_severity']}")
        for r in data["decision"]["reasons"]:
            print(f"  - {r}")
        for w in data["decision"]["warnings"]:
            print(f"  ! {w}")
    order = {"allow": 0, "quarantine": 1, "block": 2}
    return 1 if order.get(report.decision.action, 0) >= order.get(a.fail_on, 3) else 0


# ------------------------------------------------------------------------ dataset
def cmd_dataset(a: argparse.Namespace) -> int:
    from .dataset.nvd import NvdClient
    from .dataset.seed import refresh_seed, seed_records
    from .scanner import VulnDB

    db = VulnDB(a.db)
    if a.action == "seed":
        if a.refresh:
            _print(refresh_seed(db, NvdClient(a.api_key)))
        else:
            _print({"stored": db.upsert(seed_records())})
    elif a.action == "update":
        client = NvdClient(a.api_key)
        since = datetime.now(timezone.utc) - timedelta(days=a.days)
        n = 0
        batch = []
        for rec in client.fetch_since(since, keyword=a.keyword):
            batch.append(rec)
            if len(batch) >= 500:
                n += db.upsert(batch)
                batch = []
        n += db.upsert(batch)
        _print({"stored": n, "stats": db.stats()})
    else:
        _print(db.stats())
    return 0


# --------------------------------------------------------------------------- gate
def cmd_gate(a: argparse.Namespace) -> int:
    from .common.crypto import SigningKey, TrustStore
    from .gate import ChunkManifest, MigrationGate
    from .scanner import ImageScanner, VulnDB

    if a.action == "keygen":
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        key = SigningKey.generate()
        key.save(out / f"{a.name}.key.pem")
        key.public.save(out / f"{a.name}.pub.pem")
        _print({"private": str(out / f"{a.name}.key.pem"), "public": str(out / f"{a.name}.pub.pem"),
                "key_id": key.key_id})
        return 0
    trust = TrustStore.from_directory(a.trust) if a.trust else TrustStore()
    key = SigningKey.load(a.key) if getattr(a, "key", None) else SigningKey.generate()
    db = VulnDB(a.db) if a.db else None
    gate = MigrationGate(a.mdc, key, trust, ImageScanner(db, use_trivy=not a.no_trivy, use_git_secrets=False))
    if a.action == "precheck":
        artifacts = dict(x.split("=", 1) for x in a.artifact or [])
        res = gate.precheck(a.service, a.image, a.target, artifacts, image_ref=a.image_ref)
        if a.out and res.envelope:
            Path(a.out).write_text(json.dumps(res.envelope, indent=2))
        if a.manifests_out:
            Path(a.manifests_out).write_text(json.dumps({k: m.to_dict() for k, m in res.manifests.items()}, indent=2))
        _print(res.to_dict())
        return 0 if res.decision == "allow" else 1
    envelope = json.loads(Path(a.attestation).read_text())
    arts: dict[str, Any] = {}
    if a.manifests:
        manifests = json.loads(Path(a.manifests).read_text())
        for spec in a.artifact or []:
            name, path = spec.split("=", 1)
            arts[name] = (path, ChunkManifest.from_dict(manifests[name]))
    res = gate.verify_arrival(envelope, a.image, arts)
    _print({"admitted": res.admitted, "signer": res.check.signer, "problems": res.problems})
    return 0 if res.admitted else 1


# ------------------------------------------------------------------------- servers
def cmd_manager(a: argparse.Namespace) -> int:  # pragma: no cover - starts a server
    import uvicorn

    from .common.crypto import TrustStore, VerifyKey
    from .manager.app import TokenAuth, create_app
    from .manager.health import HealthPolicy
    from .manager.sinks import sink_from_config
    from .manager.store import ManagerStore

    cfg = load_config(a.config)
    m = cfg["manager"]
    store = ManagerStore(m["db_path"])
    sink = sink_from_config(m.get("sink") or {})
    trust = TrustStore.from_directory(m["gate_trust_dir"]) if m.get("gate_trust_dir") else TrustStore()
    pkey = VerifyKey.load(m["policy_public_key"]) if m.get("policy_public_key") else None
    tokens = None
    if m.get("agent_tokens_file"):
        tokens = json.loads(Path(m["agent_tokens_file"]).read_text())
    app = create_app(store, gate_trust=trust, policy_key=pkey, sink=sink,
                     auth=TokenAuth(tokens, m.get("admin_token_sha256")),
                     health=HealthPolicy(m["stale_after_s"], m["down_after_s"]))
    tls = cfg["tls"]
    if a.grpc_port:
        from .manager.grpc_server import mtls_credentials, serve

        creds = mtls_credentials(tls["cert"], tls["key"], tls["ca"]) if tls.get("cert") else None
        serve(store, f"[::]:{a.grpc_port}", sink, creds)
    import ssl

    uvicorn.run(app, host=a.host, port=a.port, ssl_certfile=tls.get("cert"), ssl_keyfile=tls.get("key"),
                ssl_ca_certs=tls.get("ca"), ssl_cert_reqs=ssl.CERT_REQUIRED if tls.get("ca") else ssl.CERT_NONE)
    return 0


def cmd_controller(a: argparse.Namespace) -> int:  # pragma: no cover - starts a server
    from .controller.service import ControllerService
    from .ipsec.status import current_status

    ControllerService(load_config(a.config), tunnel_status=current_status).serve()
    return 0


def cmd_agent(a: argparse.Namespace) -> int:  # pragma: no cover - long-running process
    from .agent.k8s import KubeClient
    from .agent.node_agent import NodeAgent
    from .controller.client import ManagerClient

    cfg = load_config(a.config)
    try:
        kube = KubeClient.in_cluster()
    except RuntimeError:
        kube = None
    tls = cfg["tls"]
    upstream = ManagerClient(cfg["agent"].get("controller_url", "https://mdcsec-controller:9443"),
                             ca=tls.get("ca"), cert=tls.get("cert"), key=tls.get("key"), token=tls.get("token"))
    agent = NodeAgent(cfg, kube, upstream)
    if a.grpc:  # expose the Collect/Analyze interfaces to external modules (report Table 1)
        from .agent.grpc_services import AnalyzerServicer, serve_agent_interfaces

        serve_agent_interfaces(a.grpc, collectors=agent.collectors,
                               analyzer=AnalyzerServicer(agent.resource, podcache=agent.podcache))
    agent.run_forever()
    return 0


# -------------------------------------------------------------------------- policy
def cmd_policy(a: argparse.Namespace) -> int:
    from .common.crypto import SigningKey
    from .policy import SeccompLearner, build_bundle, render_all

    if a.action == "render":
        key = Path(a.cosign_key).read_text() if a.cosign_key else None
        files = render_all(a.namespace or ["ai-workloads"], cosign_public_key=key)
        out = Path(a.out)
        for name, data in files.items():
            (out / name).parent.mkdir(parents=True, exist_ok=True)
            (out / name).write_bytes(data)
        _print({"written": sorted(files)})
    elif a.action == "bundle":
        root = Path(a.dir)
        files = {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}
        bundle, manifest, sig, phash = build_bundle(files, a.version, SigningKey.load(a.key))
        Path(a.out).write_text(json.dumps({"version": a.version, "bundle_b64": base64.b64encode(bundle).decode(),
                                           "manifest": manifest, "signature": sig}, indent=2))
        _print({"version": a.version, "policy_hash": phash, "files": len(files), "out": a.out})
    elif a.action == "upload":
        import httpx

        body = json.loads(Path(a.file).read_text())
        headers = {"Authorization": f"Bearer {a.token}"} if a.token else {}
        r = httpx.post(f"{a.manager.rstrip('/')}/v1/policies", json=body, headers=headers,
                       verify=a.ca or True, cert=(a.cert, a.key) if a.cert else None)
        _print(r.json())
        return 0 if r.status_code == 200 else 1
    elif a.action == "learn":
        learner = SeccompLearner(a.profile)
        text = Path(a.input).read_text()
        if a.tetragon:
            learner.observe_tetragon(json.loads(line) for line in text.splitlines() if line.strip())
        else:
            learner.observe(text.split())
        res = learner.propose()
        if a.out:
            Path(a.out).write_text(res.to_json())
        _print({"syscalls": len(res.profile["syscalls"][0]["names"]), "rejected_forbidden": res.rejected_forbidden,
                "added_vs_baseline": res.added_vs_baseline})
    return 0


# ----------------------------------------------------------------------------- CA
def cmd_ca(a: argparse.Namespace) -> int:
    from .routing.ca import ProjectCA

    if a.action == "init":
        ca = ProjectCA.create(trust_domain=a.trust_domain)
        ca.save(a.dir)
        _print({"ca": str(Path(a.dir) / "ca.crt"), "trust_domain": a.trust_domain})
        return 0
    ca = ProjectCA.load(a.dir)
    if a.action == "issue-service":
        issued = ca.issue_service(a.mdc, a.service, a.days)
        cert, key = issued.write(a.out or a.dir, f"{a.service}.{a.mdc}")
    elif a.action == "issue-gateway":
        issued = ca.issue_gateway(a.name, a.dns, a.ip, a.days)
        cert, key = issued.write(a.out or a.dir, a.name)
    else:  # revoke
        ca.revoke(int(a.serial, 0))
        ca.save(a.dir)
        _print({"revoked": a.serial, "crl": str(Path(a.dir) / "ca.crl")})
        return 0
    _print({"cert": str(cert), "key": str(key), "serial": hex(issued.cert.serial_number)})
    return 0


# -------------------------------------------------------------------------- ipsec
def cmd_ipsec(a: argparse.Namespace) -> int:
    from .ipsec import Topology, current_status, render_all

    if a.action == "render":
        topo = Topology.load(a.topology)
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        for site, conf in render_all(topo).items():
            (out / f"{site}.swanctl.conf").write_text(conf)
        _print({"sites": sorted(topo.sites), "tunnels": [t.name for t in topo.tunnels()]})
    else:
        _print([t.to_dict() | {"healthy": t.healthy} for t in current_status()])
    return 0


# -------------------------------------------------------------------------- patch
def cmd_patch(a: argparse.Namespace) -> int:
    from .patch import PatchWorkflow

    rec = PatchWorkflow().run(a.service, Path(a.dockerfile).read_text(), base_image_fix=a.base_fix)
    if a.write:
        Path(a.write).write_text(rec.final_dockerfile())
    if a.diff:
        print(rec.remediation.diff(a.dockerfile))
    else:
        _print(rec.to_dict())
    return 0


# --------------------------------------------------------------------------- demo
def cmd_demo(a: argparse.Namespace) -> int:
    from .scanner.image import build_docker_save

    status = (b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u1\n\n"
              b"Package: runc\nStatus: install ok installed\nVersion: 1.0.0~rc93+ds1-5\n")
    pem = b"OPENSSH " + b"PRIVATE KEY"  # assembled at run time so the source holds no key-shaped literal
    fake_key = (b"-----BEGIN " + pem + b"-----\n" + base64.b64encode(b"demo-not-a-real-key" * 4) +
                b"\n-----END " + pem + b"-----\n")
    layers: list[dict[str, bytes | None]] = [
        {"etc/os-release": b'ID=debian\nVERSION_ID="12"\n', "var/lib/dpkg/status": status},
        {"root/.ssh/id_rsa": fake_key, "app/server.py": b"print('inference server')\n"},
        {"root/.ssh/id_rsa": None},
    ]
    if a.clean:  # patched runc, no key material
        fixed = status.replace(b"1.0.0~rc93+ds1-5", b"1.1.12+ds1-1")
        layers = [{**layers[0], "var/lib/dpkg/status": fixed}, {"app/server.py": b"print('inference server')\n"}]
    build_docker_save(a.out, layers, config={"Env": ["PATH=/usr/bin"], "User": "10001"},
                      repo_tag="demo/inference:1.0",
                      history=["ADD rootfs", "COPY . /", "RUN rm /root/.ssh/id_rsa"][: len(layers)])
    _print({"image": a.out, "clean": a.clean})
    return 0


# --------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mdcsec", description="MDC security agent toolkit")
    p.add_argument("--version", action="version", version=f"mdcsec {__version__}")
    p.add_argument("--log-level", default="INFO")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a container image archive (docker save / OCI layout)")
    s.add_argument("image")
    s.add_argument("--db", help="local vulnerability dataset (SQLite)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--components", action="store_true", help="include SBOM components in JSON output")
    s.add_argument("--sbom", help="write CycloneDX SBOM to this file")
    s.add_argument("--no-trivy", action="store_true")
    s.add_argument("--no-git-secrets", action="store_true")
    s.add_argument("--base-layers", type=int, default=0)
    s.add_argument("--fail-on", choices=["quarantine", "block", "never"], default="block")
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("dataset", help="CWE/CVE dataset management")
    d.add_argument("action", choices=["seed", "update", "stats"])
    d.add_argument("--db", default="vulndb.sqlite")
    d.add_argument("--api-key")
    d.add_argument("--days", type=int, default=7)
    d.add_argument("--keyword")
    d.add_argument("--refresh", action="store_true")
    d.set_defaults(func=cmd_dataset)

    g = sub.add_parser("gate", help="migration security gate")
    g.add_argument("action", choices=["keygen", "precheck", "verify"])
    g.add_argument("--name", default="mdc")
    g.add_argument("--out")
    g.add_argument("--image")
    g.add_argument("--image-ref")
    g.add_argument("--service")
    g.add_argument("--mdc")
    g.add_argument("--target")
    g.add_argument("--key")
    g.add_argument("--trust", help="directory of <mdc>.pub.pem keys")
    g.add_argument("--db")
    g.add_argument("--artifact", action="append", help="name=path of a model/dataset file")
    g.add_argument("--attestation")
    g.add_argument("--manifests", help="chunk manifests JSON from precheck")
    g.add_argument("--manifests-out")
    g.add_argument("--no-trivy", action="store_true")
    g.set_defaults(func=cmd_gate)

    m = sub.add_parser("manager", help="run the central Security Manager")
    m.add_argument("action", choices=["serve"])
    m.add_argument("--config")
    m.add_argument("--host", default="0.0.0.0")
    m.add_argument("--port", type=int, default=8443)
    m.add_argument("--grpc-port", type=int)
    m.set_defaults(func=cmd_manager)

    c = sub.add_parser("controller", help="run the cluster controller")
    c.add_argument("action", choices=["run"])
    c.add_argument("--config")
    c.set_defaults(func=cmd_controller)

    ag = sub.add_parser("agent", help="run the node agent")
    ag.add_argument("action", choices=["run"])
    ag.add_argument("--config")
    ag.add_argument("--grpc", metavar="ADDR", help="also serve Collect/Analyze over gRPC, e.g. 127.0.0.1:9445")
    ag.set_defaults(func=cmd_agent)

    po = sub.add_parser("policy", help="AI-container policies")
    po.add_argument("action", choices=["render", "bundle", "upload", "learn"])
    po.add_argument("--out")
    po.add_argument("--namespace", action="append")
    po.add_argument("--cosign-key")
    po.add_argument("--dir")
    po.add_argument("--version")
    po.add_argument("--key")
    po.add_argument("--file")
    po.add_argument("--manager")
    po.add_argument("--token")
    po.add_argument("--ca")
    po.add_argument("--cert")
    po.add_argument("--profile", default="inference")
    po.add_argument("--input")
    po.add_argument("--tetragon", action="store_true")
    po.set_defaults(func=cmd_policy)

    ca = sub.add_parser("ca", help="project certificate authority")
    ca.add_argument("action", choices=["init", "issue-service", "issue-gateway", "revoke"])
    ca.add_argument("--dir", default="pki")
    ca.add_argument("--trust-domain", default="mdc.project")
    ca.add_argument("--mdc")
    ca.add_argument("--service")
    ca.add_argument("--name")
    ca.add_argument("--dns", action="append")
    ca.add_argument("--ip", action="append")
    ca.add_argument("--days", type=int, default=30)
    ca.add_argument("--serial")
    ca.add_argument("--out")
    ca.set_defaults(func=cmd_ca)

    ip = sub.add_parser("ipsec", help="inter-MDC IPSec configuration")
    ip.add_argument("action", choices=["render", "status"])
    ip.add_argument("--topology")
    ip.add_argument("--out", default="ipsec")
    ip.set_defaults(func=cmd_ipsec)

    pa = sub.add_parser("patch", help="Dockerfile remediation")
    pa.add_argument("dockerfile")
    pa.add_argument("--service", default="service")
    pa.add_argument("--base-fix")
    pa.add_argument("--write")
    pa.add_argument("--diff", action="store_true")
    pa.set_defaults(func=cmd_patch)

    de = sub.add_parser("demo", help="build a synthetic demo image")
    de.add_argument("out")
    de.add_argument("--clean", action="store_true")
    de.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.log_level)
    return int(args.func(args) or 0)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
