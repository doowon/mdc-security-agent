from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_end_to_end_demo_runs(capsys):
    spec = importlib.util.spec_from_file_location("demo", ROOT / "examples" / "end_to_end_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.main()
    out = capsys.readouterr().out
    assert "decision: block" in out
    assert "admitted at MDC-B: True" in out
    assert "forwarded: 4 acked: 4 | manager last_seq: 4" in out
    assert "state: completed" in out and "old cert revoked: True" in out


def test_example_topology_and_vulnerable_dockerfile():
    from mdcsec.ipsec import Topology, render_all
    from mdcsec.patch import lint

    topo = Topology.load(ROOT / "examples" / "topology.yaml")
    assert len(render_all(topo)) == 3
    rules = {i.rule for i in lint((ROOT / "examples" / "Dockerfile.vulnerable").read_text())}
    assert {"secret-copied", "secret-in-env", "secret-in-arg", "runs-as-root"} <= rules
    assert lint((ROOT / "deploy" / "docker" / "Dockerfile").read_text()) == []


def test_reference_policies_are_current():
    from mdcsec.policy import render_all

    files = render_all(["ai-workloads"])
    for name, data in files.items():
        assert (ROOT / "policies" / name).read_bytes() == data, f"policies/{name} is stale; run `make policies`"


def test_k8s_manifests_parse():
    import yaml

    kinds = []
    for f in sorted((ROOT / "deploy" / "k8s").glob("*.yaml")):
        kinds += [d["kind"] for d in yaml.safe_load_all(f.read_text()) if d]
    assert {"DaemonSet", "Deployment", "ClusterRole", "ConfigMap", "TracingPolicy"} <= set(kinds)
