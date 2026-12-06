from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from mdcsec.agent.analyzer import Analyzer
from mdcsec.agent.collectors.base import JsonLinesTail
from mdcsec.agent.collectors.external import map_audit, map_falco
from mdcsec.agent.collectors.kube import (
    ADMISSION_DENIED,
    CRASHLOOP,
    DEVICE_ERROR,
    IMAGEPULL,
    OOMKILLED,
    normalize_reason,
)
from mdcsec.agent.collectors.procfs import ProcfsCollector, container_id_from_cgroup, parse_proc_net_tcp
from mdcsec.agent.collectors.tetragon import map_event
from mdcsec.agent.enforcer import Enforcer
from mdcsec.agent.node_agent import NodeAgent
from mdcsec.agent.podcache import PodCache, parse_pod
from mdcsec.agent.rawevent import ALERT, CONNECT, DEVICE_OPEN, EXEC, FILE_OPEN, FILE_WRITE, K8S, RawEvent
from mdcsec.agent.rules import ProcessAllowlist, RuleConfig, RuleEngine
from mdcsec.common.config import load_config
from mdcsec.common.events import Category, ResourceRef, Severity, Source

CID = "a" * 64
POD = dict(namespace="ai", pod="llm-0", container="server")


def raw(type_: str, ts: float = 1000.0, profile: str | None = "inference", **kw) -> RawEvent:
    labels = {"mdcsec.io/profile": profile} if profile else {}
    base = dict(container_id=CID, image="reg/llm:1", **POD)
    base.update(kw)
    return RawEvent(type=type_, source=Source.EBPF, ts=ts, labels=labels, **base)


def k8s(reason: str, ts: float = 1010.0, **extra) -> RawEvent:
    # a restarted container has a new id: correlation must still work through ns/pod/container
    return RawEvent(type=K8S, source=Source.K8S_EVENT, ts=ts, container_id="b" * 64, reason=reason,
                    message=extra.pop("message", ""), extra=extra, **POD)


def rules_on(*events: RawEvent, cfg: RuleConfig | None = None) -> list[str]:
    eng = RuleEngine(cfg)
    return [f.rule for e in events for f in eng.evaluate(e)]


# ------------------------------------------------------------------------ rules
def test_runtime_rules_exec():
    assert "crypto-miner" in rules_on(raw(EXEC, binary="/usr/bin/xmrig"))
    assert "crypto-miner" in rules_on(raw(EXEC, binary="/app/x", args=["-o", "stratum+tcp://pool:3333"]))
    assert "escape-tooling" in rules_on(raw(EXEC, binary="/usr/bin/nsenter", args=["-t", "1", "-m"]))
    assert "shell-in-inference" in rules_on(raw(EXEC, binary="/bin/bash"))
    assert "shell-in-inference" not in rules_on(raw(EXEC, binary="/bin/bash", profile="training"))
    eng = RuleEngine()
    eng.evaluate(raw(EXEC, ts=1000, binary="/usr/bin/curl", args=["-o", "/tmp/x", "http://e/x"]))
    f = eng.evaluate(raw(EXEC, ts=1060, binary="/tmp/x"))
    assert f[0].rule == "exec-from-temp" and f[0].category is Category.MALICIOUS
    f = RuleEngine().evaluate(raw(EXEC, ts=1060, binary="/tmp/x"))
    assert f[0].category is Category.SUSPICIOUS


def test_process_allowlist_learning_and_drift():
    learn = RuleEngine(RuleConfig(learning=True))
    learn.evaluate(raw(EXEC, binary="/usr/bin/python3"))
    allow = ProcessAllowlist()
    allow.load(learn.allowlist.export())
    eng = RuleEngine(allowlist=allow)
    assert eng.evaluate(raw(EXEC, binary="/usr/bin/python3")) == []
    assert [f.rule for f in eng.evaluate(raw(EXEC, binary="/usr/bin/perl"))] == ["process-drift"]


def test_exec_storm_and_internal_scan():
    eng = RuleEngine(RuleConfig(exec_storm_threshold=5, scan_threshold=4))
    rules = [f.rule for i in range(6) for f in eng.evaluate(raw(EXEC, ts=1000 + i * 0.1, binary="/bin/true",
                                                                    profile=None))]
    assert rules.count("exec-storm") == 1
    rules = [f.rule for i in range(5) for f in eng.evaluate(raw(CONNECT, ts=1000 + i, dst_ip=f"10.0.0.{i}",
                                                                    dst_port=22))]
    assert rules == ["internal-scan"]
    assert rules_on(raw(CONNECT, dst_ip="203.0.113.5", dst_port=443)) == ["egress-not-allowed"]
    assert rules_on(raw(CONNECT, dst_ip="127.0.0.1", dst_port=8080)) == []


def test_file_and_device_rules():
    assert "escape-path-access" in rules_on(raw(FILE_OPEN, path="/var/run/docker.sock", binary="/bin/sh"))
    assert "sensitive-file-write" in rules_on(raw(FILE_WRITE, path="/etc/ld.so.preload", binary="/bin/sh"))
    assert "credential-read" in rules_on(raw(FILE_OPEN, binary="/bin/cat",
                                             path="/var/run/secrets/kubernetes.io/serviceaccount/token"))
    ok = raw(DEVICE_OPEN, path="/dev/nvidia0", extra={"allocated_devices": ["0"], "accelerators_requested": 1})
    assert rules_on(ok) == []
    other = raw(DEVICE_OPEN, path="/dev/nvidia3", extra={"allocated_devices": ["0"], "accelerators_requested": 1})
    assert rules_on(other) == ["unallocated-device"]
    nogpu = raw(DEVICE_OPEN, path="/dev/nvidia0", extra={"accelerators_requested": 0})
    assert rules_on(nogpu) == ["unallocated-device"]
    assert rules_on(raw(DEVICE_OPEN, path="/dev/nvidiactl", extra={})) == []


# ------------------------------------------------------- analyzer (report Table 2)
def analyze(*events: tuple[RawEvent, bool]) -> list:
    eng, an = RuleEngine(), Analyzer(ResourceRef("mdc-a", "c1", "n1"))
    out = []
    for ev, _ in events:
        f = eng.evaluate(ev)
        an.note_exec_rate(ev.correlation_key, eng.exec_rate(ev.workload_key))
        out += an.process(ev, f)
    return out


@pytest.mark.parametrize("name,before,symptom,category,kind", [
    ("crashloop-fault", [], k8s(CRASHLOOP, message="exit code 1: config missing"), Category.FAULT,
     "fault.crashloop"),
    ("crashloop-after-shell", [raw(EXEC, binary="/bin/sh")], k8s(CRASHLOOP), Category.SUSPICIOUS,
     "correlated.crashloop"),
    ("oom-fault", [], k8s(OOMKILLED), Category.FAULT, "fault.oom"),
    ("oom-miner", [raw(EXEC, binary="/usr/bin/xmrig")], k8s(OOMKILLED), Category.MALICIOUS, "correlated.oom"),
    ("pull-fault", [], k8s(IMAGEPULL, message="manifest unknown"), Category.FAULT, "fault.image-pull"),
    ("pull-signature", [], k8s(IMAGEPULL, message="image signature verification failed"), Category.SUSPICIOUS,
     "correlated.image-rejected"),
    ("admission", [], k8s(ADMISSION_DENIED, message="denied"), Category.SUSPICIOUS, "correlated.image-rejected"),
    ("device-fault", [], k8s(DEVICE_ERROR), Category.FAULT, "fault.device"),
    ("device-attack", [raw(DEVICE_OPEN, path="/dev/nvidia2", extra={"accelerators_requested": 0})],
     k8s(DEVICE_ERROR), Category.SUSPICIOUS, "correlated.device"),
])
def test_fault_vs_attack_correlation(name, before, symptom, category, kind):
    out = analyze(*[(e, True) for e in before], (symptom, True))
    last = out[-1]
    assert (last.category, last.kind) == (category, kind), name
    if category is Category.FAULT:
        assert last.severity.rank <= Severity.MEDIUM.rank


def test_correlation_window_expires():
    out = analyze((raw(EXEC, binary="/bin/sh", ts=1000), True), (k8s(CRASHLOOP, ts=1000 + 600), True))
    assert out[-1].kind == "fault.crashloop"


def test_policy_kill_with_prior_activity_is_not_a_fault():
    out = analyze((raw(EXEC, binary="/usr/bin/curl", ts=1000, profile=None), True),
                  (k8s(CRASHLOOP, ts=1005, signal=31, exit_code=159), True))
    assert out[-1].kind == "fault.crashloop"  # curl alone is not a finding
    out = analyze((raw(EXEC, binary="/usr/bin/curl", ts=1000, profile="preprocess"), True),
                  (k8s(CRASHLOOP, ts=1005, signal=31), True))
    assert out[-1].kind == "correlated.crashloop"


# ------------------------------------------------------------------- collectors
def test_normalize_k8s_reasons():
    assert normalize_reason("BackOff", "Back-off restarting failed container") == CRASHLOOP
    assert normalize_reason("OOMKilling", "") == OOMKILLED
    assert normalize_reason("Failed", "Failed to pull image reg/x: not found") == IMAGEPULL
    assert normalize_reason("UnexpectedAdmissionError", "") == DEVICE_ERROR
    assert normalize_reason("FailedCreate", "admission webhook kyverno denied the request") == ADMISSION_DENIED
    assert normalize_reason("Scheduled", "assigned to node") is None
    assert normalize_reason("Pulled", "room for improvement killed nothing") is None


def test_tetragon_mapping():
    pod = {"namespace": "ai", "name": "llm-0", "container": {"id": f"containerd://{CID}", "name": "server",
                                                             "image": {"name": "reg/llm:1"}},
           "pod_labels": {"mdcsec.io/profile": "inference"}}
    ex = map_event({"time": "2026-12-01T10:00:00Z", "node_name": "n1", "process_exec": {
        "process": {"pid": 42, "binary": "/bin/bash", "arguments": "-c id", "pod": pod},
        "parent": {"pid": 1, "binary": "/usr/bin/python3"}}})
    assert (ex.type, ex.binary, ex.args, ex.container_id, ex.profile) == (EXEC, "/bin/bash", ["-c", "id"], CID,
                                                                          "inference")
    dev = map_event({"process_kprobe": {"function_name": "security_file_open", "process": {"pod": pod},
                                        "args": [{"file_arg": {"path": "/dev/nvidia1"}}, {"int_arg": 4}]}})
    assert dev.type == DEVICE_OPEN
    wr = map_event({"process_kprobe": {"function_name": "security_file_permission", "process": {"pod": pod},
                                       "args": [{"file_arg": {"path": "/etc/passwd"}}, {"int_arg": 2}]}})
    assert wr.type == FILE_WRITE
    conn = map_event({"process_kprobe": {"function_name": "tcp_connect", "process": {"pod": pod},
                                         "args": [{"sock_arg": {"daddr": "10.1.2.3", "dport": 6379}}]}})
    assert (conn.type, conn.dst_ip, conn.dst_port) == (CONNECT, "10.1.2.3", 6379)
    assert map_event({"process_exit": {}}) is None


def test_falco_and_audit_mapping():
    f = map_falco({"time": "2026-12-01T10:00:00.123456789Z", "rule": "Terminal shell in container",
                   "priority": "Warning", "output": "shell spawned",
                   "output_fields": {"k8s.ns.name": "ai", "k8s.pod.name": "p", "container.id": "abc",
                                     "proc.cmdline": "bash -i"}})
    assert f.type == ALERT and f.extra["severity"] == "medium" and f.args == ["-i"] and f.ts > 1.7e9
    exec_ev = map_audit({"stage": "ResponseComplete", "verb": "create", "user": {"username": "alice"},
                         "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "ai", "name": "p"}})
    assert exec_ev.reason == "create/pods/exec"
    assert map_audit({"stage": "ResponseComplete", "verb": "get", "user": {"username": "system:kubelet"},
                      "objectRef": {"resource": "secrets"}}) is None
    benign_pod = {"stage": "ResponseComplete", "verb": "create", "user": {"username": "ci"},
                  "objectRef": {"resource": "pods", "namespace": "ai"}, "requestObject": {"spec": {
                      "containers": [{"name": "c"}]}}}
    assert map_audit(benign_pod) is None
    benign_pod["requestObject"]["spec"]["containers"][0]["securityContext"] = {"privileged": True}
    assert map_audit(benign_pod).extra["privileged_pod"]
    assert [x.rule for x in RuleEngine().evaluate(map_audit(benign_pod))] == ["privileged-pod"]


def test_jsonl_tail_rotation_and_partial_lines(tmp_path):
    p = tmp_path / "events.json"
    p.write_text('{"a": 1}\n')
    tail = JsonLinesTail(p)
    assert list(tail.read()) == []  # first open starts at the end
    with p.open("a") as fh:
        fh.write('{"b": 2}\n{"c": ')
    assert list(tail.read()) == [{"b": 2}]
    with p.open("a") as fh:
        fh.write('3}\nnot json\n')
    assert list(tail.read()) == [{"c": 3}]
    p.rename(tmp_path / "events.json.1")
    p.write_text('{"d": 4}\n')
    assert list(tail.read()) == [{"d": 4}]
    assert list(JsonLinesTail(p, from_start=True).read()) == [{"d": 4}]


def _fake_proc(root: Path, pid: int, cmd: list[str], cid: str | None, tcp: str = "") -> None:
    d = root / str(pid)
    (d / "net").mkdir(parents=True)
    (d / "cmdline").write_bytes(b"\x00".join(c.encode() for c in cmd) + b"\x00")
    (d / "status").write_text(f"Name:\t{cmd[0]}\nPPid:\t1\nUid:\t0\t0\t0\t0\n")
    (d / "cgroup").write_text(f"0::/kubepods/besteffort/pod1/cri-containerd-{cid}.scope\n" if cid else "0::/init\n")
    (d / "net" / "tcp").write_text("  sl  local_address rem_address   st\n" + tcp)
    (d / "net" / "tcp6").write_text("  sl  local_address rem_address   st\n")


def test_procfs_collector(tmp_path):
    assert container_id_from_cgroup(f"0::/kubepods/pod/docker-{CID}.scope") == CID
    assert parse_proc_net_tcp("h\n 0: 0100007F:1F90 0201000A:0050 01 x\n") == [
        ("127.0.0.1", 8080, "10.0.1.2", 80, "01")]
    root = tmp_path / "proc"
    _fake_proc(root, 10, ["/usr/bin/python3", "serve.py"], CID)
    _fake_proc(root, 11, ["/sbin/init"], None)
    col = ProcfsCollector(root, node="n1")
    assert col.poll() == []  # baseline
    _fake_proc(root, 12, ["/tmp/xmrig", "-o", "stratum+tcp://p:3333"], CID)
    # processes of one container share a network namespace, so pid 10 sees the miner's connection too
    (root / "10" / "net" / "tcp").write_text("  sl  local_address rem_address   st\n"
                                             " 0: 0201000A:A000 050F0FCB:0D05 01 x\n")
    evs = col.poll()
    kinds = {(e.type, e.binary or e.dst_ip) for e in evs}
    assert (EXEC, "/tmp/xmrig") in kinds and (CONNECT, "203.15.15.5") in kinds
    assert all(e.container_id == CID for e in evs)
    assert not [e for e in col.poll() if e.type == CONNECT]  # connections reported once


# ------------------------------------------------------------- pod cache/enforce
POD_OBJ = {
    "metadata": {"namespace": "ai", "name": "llm-0", "uid": "u1", "labels": {"mdcsec.io/profile": "inference"}},
    "spec": {"containers": [{"name": "server", "image": "reg/llm:1",
                             "env": [{"name": "NVIDIA_VISIBLE_DEVICES", "value": "0,1"}],
                             "resources": {"limits": {"nvidia.com/gpu": "2"}}}]},
    "status": {"containerStatuses": [{"name": "server", "containerID": f"containerd://{CID}"}]},
}


def test_pod_cache_enrichment():
    info = parse_pod(POD_OBJ)[CID]
    assert info.devices == ["0", "1"] and info.accelerators_requested == 2
    cache = PodCache(None, None)
    cache.load([POD_OBJ])
    ev = cache.enrich(RawEvent(type=DEVICE_OPEN, source=Source.EBPF, container_id=CID, path="/dev/nvidia1"))
    assert ev.pod == "llm-0" and ev.profile == "inference" and ev.extra["allocated_devices"] == ["0", "1"]
    assert RuleEngine().evaluate(ev) == []


class FakeKube:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def patch_labels(self, ns, pod, labels):
        self.calls.append(("label", ns, pod, labels))

    def delete_pod(self, ns, pod, grace_s=0):
        self.calls.append(("delete", ns, pod))


def test_enforcer_decisions():
    ev = analyze((raw(EXEC, binary="/usr/bin/xmrig"), True))[0]
    kube = FakeKube()
    act = Enforcer(kube, dry_run=False).handle(ev)
    assert act.kind == "delete" and act.executed and kube.calls[-1] == ("delete", "ai", "llm-0")
    assert ev.detail["response"]["executed"]
    dry = Enforcer(kube, dry_run=True).handle(ev)
    assert not dry.executed and len(kube.calls) == 2
    ev.subject["namespace"] = "kube-system"
    assert Enforcer(kube, dry_run=False).handle(ev) is None
    sus = analyze((raw(EXEC, binary="/bin/bash"), True))[0]
    assert Enforcer(kube, dry_run=False).handle(sus) is None  # suspicious: alert only


# ------------------------------------------------------------------- node agent
def test_node_agent_pipeline(tmp_path):
    cfg = load_config(None, environ={})
    cfg["resource"].update({"mdc_id": "mdc-a", "cluster_id": "c1", "node_id": "n1"})
    cfg["agent"].update({"id": "mdc-a.c1.n1", "buffer_path": str(tmp_path / "ob.db"), "collectors": []})
    agent = NodeAgent(cfg, kube=None, upstream=None, collectors=[])
    agent.podcache.load([POD_OBJ])
    assert agent.handle(RawEvent(type=EXEC, source=Source.EBPF, container_id=CID, binary="/usr/bin/python3")) == []
    out = agent.handle(RawEvent(type=EXEC, source=Source.EBPF, container_id=CID, binary="/bin/sh", ts=1000))
    assert [e.kind for e in out] == ["runtime.shell-in-inference"] and out[0].seq == 2 - 1
    out = agent.handle(RawEvent(type=K8S, source=Source.K8S_EVENT, namespace="ai", pod="llm-0", container="server",
                                reason=CRASHLOOP, ts=1030))
    assert out[0].kind == "correlated.crashloop" and out[0].prev_hash == agent.outbox.batch(cfg["agent"]["id"])[0]["hash"]
    hb = agent.heartbeat_payload()
    assert hb["buffer_depth"] == 2 and hb["role"] == "node-agent"
    assert os.path.exists(tmp_path / "ob.db")
    json.dumps(hb)
