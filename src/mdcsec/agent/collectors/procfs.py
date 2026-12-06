"""/proc-based fallback collector (no eBPF required).

Detects new processes by diffing PIDs between polls and new outbound TCP
connections per network namespace by reading ``/proc/<pid>/net/tcp{,6}``.
Container membership is derived from ``/proc/<pid>/cgroup``.  Short-lived
processes between polls can be missed -- use the Tetragon collector for
complete coverage; procfs keeps the agent useful on nodes without eBPF.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct
from pathlib import Path

from ...common.events import Source
from ..rawevent import CONNECT, EXEC, RawEvent
from .base import Collector

CONTAINER_ID = re.compile(r"([0-9a-f]{64})")
TCP_ESTABLISHED = "01"
TCP_SYN_SENT = "02"


def container_id_from_cgroup(text: str) -> str | None:
    for line in text.splitlines():
        if "kubepods" in line or "docker" in line or "containerd" in line or "crio" in line:
            m = CONTAINER_ID.search(line)
            if m:
                return m.group(1)
    return None


def _hex_ip(hexstr: str) -> str:
    raw = bytes.fromhex(hexstr)
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, struct.pack("<I", struct.unpack(">I", raw)[0]))
    words = struct.unpack(">4I", raw)
    return str(ipaddress.IPv6Address(b"".join(struct.pack("<I", w) for w in words)))


def parse_proc_net_tcp(text: str) -> list[tuple[str, int, str, int, str]]:
    """Return (local_ip, local_port, remote_ip, remote_port, state) tuples."""
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        local, remote, state = parts[1], parts[2], parts[3]
        lip, lport = local.split(":")
        rip, rport = remote.split(":")
        out.append((_hex_ip(lip), int(lport, 16), _hex_ip(rip), int(rport, 16), state))
    return out


class ProcfsCollector(Collector):
    name = "procfs"

    def __init__(self, proc_root: str | Path = "/proc", node: str | None = None,
                 containers_only: bool = True) -> None:
        super().__init__()
        self.proc = Path(proc_root)
        self.node = node
        self.containers_only = containers_only
        self._known_pids: set[int] | None = None
        self._seen_conns: set[tuple[str, str, int]] = set()

    def _read(self, pid: int, name: str) -> str:
        try:
            return (self.proc / str(pid) / name).read_text(errors="replace")
        except OSError:
            return ""

    def _pids(self) -> set[int]:
        try:
            return {int(p) for p in os.listdir(self.proc) if p.isdigit()}
        except OSError:
            return set()

    def poll(self) -> list[RawEvent]:
        pids = self._pids()
        events: list[RawEvent] = []
        if self._known_pids is None:
            self._known_pids = pids  # baseline: do not report everything already running
            new = set()
        else:
            new = pids - self._known_pids
            self._known_pids = pids
        netns_reported: set[str] = set()
        for pid in sorted(pids):
            cid = container_id_from_cgroup(self._read(pid, "cgroup"))
            if self.containers_only and not cid:
                continue
            if pid in new:
                cmd = self._read(pid, "cmdline").split("\x00")
                cmd = [c for c in cmd if c]
                status = self._read(pid, "status")
                ppid = re.search(r"^PPid:\s+(\d+)", status, re.M)
                uid = re.search(r"^Uid:\s+(\d+)", status, re.M)
                try:
                    exe = os.readlink(self.proc / str(pid) / "exe")
                except OSError:
                    exe = cmd[0] if cmd else ""
                events.append(RawEvent(
                    type=EXEC, source=Source.PROCFS, node=self.node, container_id=cid, pid=pid,
                    ppid=int(ppid.group(1)) if ppid else None, uid=int(uid.group(1)) if uid else None,
                    binary=exe, args=cmd[1:]))
            if cid and cid not in netns_reported:
                netns_reported.add(cid)
                for fname in ("net/tcp", "net/tcp6"):
                    for lip, _lp, rip, rport, state in parse_proc_net_tcp(self._read(pid, fname)):
                        if state not in (TCP_ESTABLISHED, TCP_SYN_SENT) or rport == 0:
                            continue
                        if rip in ("0.0.0.0", "::", "127.0.0.1", "::1"):
                            continue
                        key = (cid, rip, rport)
                        if key in self._seen_conns:
                            continue
                        self._seen_conns.add(key)
                        events.append(RawEvent(type=CONNECT, source=Source.PROCFS, node=self.node,
                                               container_id=cid, pid=pid, dst_ip=rip, dst_port=rport,
                                               extra={"local_ip": lip}))
        if len(self._seen_conns) > 200_000:
            self._seen_conns.clear()
        return events
