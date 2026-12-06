"""Runtime detection rules applied to raw observations.

Each rule returns zero or more :class:`Finding` objects.  Findings carry a
category (suspicious / malicious) and severity; the analyzer later decides
whether operational symptoms around them are faults or attacks.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ..common.events import Category, Severity
from .rawevent import ALERT, AUDIT, CONNECT, DEVICE_OPEN, EXEC, FILE_OPEN, FILE_WRITE, RawEvent

MINER_BINARIES = {"xmrig", "xmr-stak", "minerd", "cpuminer", "ethminer", "nbminer", "t-rex", "lolminer",
                  "phoenixminer", "nanominer", "gminer", "teamredminer"}
SHELLS = {"sh", "bash", "dash", "ash", "zsh", "ksh", "busybox"}
ESCAPE_BINARIES = {"nsenter", "unshare", "chroot", "mount", "insmod", "modprobe", "capsh", "setcap"}
ESCAPE_PATHS = ("/proc/sys/kernel/core_pattern", "/sys/kernel/uevent_helper", "/proc/sysrq-trigger",
                "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
                "/var/run/crio/crio.sock", "/sys/fs/cgroup/release_agent", "/proc/1/root")
SENSITIVE_WRITES = ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/root/.ssh/authorized_keys",
                    "/etc/ld.so.preload", "/etc/crontab")
DOWNLOADERS = {"curl", "wget", "aria2c", "tftp", "nc", "ncat"}
TEMP_EXEC_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")
CREDENTIAL_PATHS = ("/var/run/secrets/kubernetes.io/serviceaccount/token", "/root/.aws/credentials",
                    "/root/.docker/config.json", "/root/.kube/config")


@dataclass
class Finding:
    rule: str
    category: Category
    severity: Severity
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleConfig:
    egress_allow_cidrs: tuple[str, ...] = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
    accelerator_device_globs: tuple[str, ...] = ("/dev/nvidia*", "/dev/dri/*", "/dev/npu*")
    scan_threshold: int = 20  # distinct internal (ip, port) targets per window -> lateral-movement scan
    scan_window_s: float = 60.0
    exec_storm_threshold: int = 50  # execs per container per window
    exec_storm_window_s: float = 10.0
    learning: bool = False  # process allow-list learning mode


class ProcessAllowlist:
    """Per-image executable allow-list (drift prevention for inference containers)."""

    def __init__(self) -> None:
        self._by_image: dict[str, set[str]] = defaultdict(set)

    def learn(self, image: str, binary: str) -> None:
        self._by_image[image].add(binary)

    def known(self, image: str) -> bool:
        return image in self._by_image

    def allowed(self, image: str, binary: str) -> bool:
        return binary in self._by_image.get(image, set())

    def export(self) -> dict[str, list[str]]:
        return {k: sorted(v) for k, v in self._by_image.items()}

    def load(self, data: dict[str, Iterable[str]]) -> None:
        for image, binaries in data.items():
            self._by_image[image].update(binaries)


class RuleEngine:
    def __init__(self, cfg: RuleConfig | None = None, allowlist: ProcessAllowlist | None = None) -> None:
        self.cfg = cfg or RuleConfig()
        self.allowlist = allowlist or ProcessAllowlist()
        self._nets = [ipaddress.ip_network(c) for c in self.cfg.egress_allow_cidrs]
        self._targets: dict[str, deque[tuple[float, str, int]]] = defaultdict(deque)
        self._execs: dict[str, deque[float]] = defaultdict(deque)
        self._downloads: dict[str, deque[tuple[float, list[str]]]] = defaultdict(deque)

    # -- helpers -------------------------------------------------------------
    def _egress_allowed(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return addr.is_loopback or any(addr in n for n in self._nets)

    @staticmethod
    def _base(binary: str | None) -> str:
        return posixpath.basename(binary or "")

    # -- evaluation -------------------------------------------------------------
    def evaluate(self, ev: RawEvent) -> list[Finding]:
        handlers = {EXEC: self._exec, CONNECT: self._connect, FILE_OPEN: self._file, FILE_WRITE: self._file,
                    DEVICE_OPEN: self._device, ALERT: self._alert, AUDIT: self._audit}
        handler = handlers.get(ev.type)
        return handler(ev) if handler else []

    def _exec(self, ev: RawEvent) -> list[Finding]:
        out: list[Finding] = []
        base = self._base(ev.binary)
        cmdline = " ".join(ev.args)
        if base in MINER_BINARIES or "stratum+tcp://" in cmdline or "stratum+ssl://" in cmdline:
            out.append(Finding("crypto-miner", Category.MALICIOUS, Severity.CRITICAL,
                               f"crypto-miner {base} started", {"binary": ev.binary, "args": ev.args[:10]}))
        if base in ESCAPE_BINARIES:
            out.append(Finding("escape-tooling", Category.MALICIOUS, Severity.HIGH,
                               f"{base} executed inside a container (namespace/host escape tooling)",
                               {"binary": ev.binary, "args": ev.args[:10]}))
        if base in SHELLS and ev.profile == "inference":
            out.append(Finding("shell-in-inference", Category.SUSPICIOUS, Severity.HIGH,
                               "interactive shell started in an inference container", {"binary": ev.binary}))
        if ev.binary and ev.binary.startswith(TEMP_EXEC_DIRS):
            recent = any(0 <= ev.ts - t < 300 for t, _ in self._downloads.get(ev.workload_key, ()))
            out.append(Finding("exec-from-temp", Category.MALICIOUS if recent else Category.SUSPICIOUS,
                               Severity.HIGH, f"binary executed from writable temp dir {ev.binary}"
                               + (" shortly after a download" if recent else ""), {"binary": ev.binary}))
        if base in DOWNLOADERS:
            dq = self._downloads[ev.workload_key]
            dq.append((ev.ts, ev.args[:5]))
            while dq and ev.ts - dq[0][0] > 600:
                dq.popleft()
            if ev.profile == "preprocess":
                out.append(Finding("download-in-preprocess", Category.SUSPICIOUS, Severity.MEDIUM,
                                   f"{base} used inside a preprocessing container", {"args": ev.args[:5]}))
        if ev.image and ev.binary:
            if self.cfg.learning:
                self.allowlist.learn(ev.image, ev.binary)
            elif ev.profile == "inference" and self.allowlist.known(ev.image) \
                    and not self.allowlist.allowed(ev.image, ev.binary):
                out.append(Finding("process-drift", Category.SUSPICIOUS, Severity.MEDIUM,
                                   f"{ev.binary} is not in the learned process allow-list of {ev.image}",
                                   {"binary": ev.binary}))
        dq_exec = self._execs[ev.workload_key]
        dq_exec.append(ev.ts)
        while dq_exec and ev.ts - dq_exec[0] > self.cfg.exec_storm_window_s:
            dq_exec.popleft()
        if len(dq_exec) == self.cfg.exec_storm_threshold:
            out.append(Finding("exec-storm", Category.SUSPICIOUS, Severity.MEDIUM,
                               f"{len(dq_exec)} process executions in {self.cfg.exec_storm_window_s:.0f}s",
                               {"count": len(dq_exec)}))
        return out

    def exec_rate(self, key: str) -> int:
        return len(self._execs.get(key, ()))

    def _connect(self, ev: RawEvent) -> list[Finding]:
        out: list[Finding] = []
        if not ev.dst_ip:
            return out
        if not self._egress_allowed(ev.dst_ip):
            out.append(Finding("egress-not-allowed", Category.SUSPICIOUS, Severity.MEDIUM,
                               f"outbound connection to {ev.dst_ip}:{ev.dst_port} outside allowed ranges",
                               {"dst_ip": ev.dst_ip, "dst_port": ev.dst_port}))
        else:
            dq = self._targets[ev.workload_key]
            dq.append((ev.ts, ev.dst_ip, int(ev.dst_port or 0)))
            while dq and ev.ts - dq[0][0] > self.cfg.scan_window_s:
                dq.popleft()
            distinct = {(ip, port) for _, ip, port in dq}
            if len(distinct) == self.cfg.scan_threshold:
                out.append(Finding("internal-scan", Category.MALICIOUS, Severity.HIGH,
                                   f"{len(distinct)} distinct internal targets in {self.cfg.scan_window_s:.0f}s "
                                   "(lateral-movement scanning)", {"targets": sorted(distinct)[:20]}))
        return out

    def _file(self, ev: RawEvent) -> list[Finding]:
        path = ev.path or ""
        out: list[Finding] = []
        if path.startswith(ESCAPE_PATHS):
            out.append(Finding("escape-path-access", Category.MALICIOUS, Severity.CRITICAL,
                               f"access to host-escape path {path}", {"path": path, "binary": ev.binary}))
        if ev.type == FILE_WRITE and path.startswith(SENSITIVE_WRITES):
            out.append(Finding("sensitive-file-write", Category.SUSPICIOUS, Severity.HIGH,
                               f"write to {path}", {"path": path, "binary": ev.binary}))
        if path.startswith(CREDENTIAL_PATHS) and self._base(ev.binary) in SHELLS | DOWNLOADERS | {"cat", "base64"}:
            out.append(Finding("credential-read", Category.SUSPICIOUS, Severity.HIGH,
                               f"{self._base(ev.binary)} read credential file {path}", {"path": path}))
        return out

    def _device(self, ev: RawEvent) -> list[Finding]:
        path = ev.path or ""
        if not any(fnmatch.fnmatch(path, g) for g in self.cfg.accelerator_device_globs):
            return []
        if path in ("/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools", "/dev/nvidia-modeset"):
            return []  # control nodes shared by every GPU container
        allocated = [str(d) for d in ev.extra.get("allocated_devices") or []]
        requested = int(ev.extra.get("accelerators_requested") or 0)
        index = "".join(ch for ch in posixpath.basename(path) if ch.isdigit())
        if requested == 0 or (allocated and index and index not in allocated and "all" not in allocated):
            return [Finding("unallocated-device", Category.SUSPICIOUS, Severity.HIGH,
                            f"container opened accelerator {path} that was not allocated to it",
                            {"path": path, "allocated": allocated, "requested": requested})]
        return []

    def _alert(self, ev: RawEvent) -> list[Finding]:
        sev = Severity(ev.extra.get("severity", "medium"))
        cat = Category.MALICIOUS if sev.rank >= Severity.HIGH.rank else Category.SUSPICIOUS
        return [Finding(f"falco:{ev.reason}", cat, sev, ev.message or str(ev.reason), {"rule": ev.reason})]

    def _audit(self, ev: RawEvent) -> list[Finding]:
        reason = ev.reason or ""
        if reason.startswith(("create/pods/exec", "get/pods/exec", "create/pods/attach")):
            sev = Severity.HIGH if ev.profile == "inference" else Severity.MEDIUM
            return [Finding("kubectl-exec", Category.SUSPICIOUS, sev, ev.message or reason, ev.extra)]
        if reason.startswith(("get/secrets", "list/secrets", "watch/secrets")):
            return [Finding("secret-access", Category.SUSPICIOUS, Severity.MEDIUM, ev.message or reason, ev.extra)]
        if reason == "create/pods" and ev.extra.get("privileged_pod"):
            return [Finding("privileged-pod", Category.SUSPICIOUS, Severity.HIGH, ev.message or reason, ev.extra)]
        if "rolebindings" in reason:
            return [Finding("rbac-change", Category.SUSPICIOUS, Severity.MEDIUM, ev.message or reason, ev.extra)]
        if "networkpolicies" in reason:
            return [Finding("netpol-change", Category.SUSPICIOUS, Severity.HIGH, ev.message or reason, ev.extra)]
        return []
