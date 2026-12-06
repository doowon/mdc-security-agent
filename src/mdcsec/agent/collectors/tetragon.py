"""Cilium Tetragon (eBPF) event collector.

Reads Tetragon's JSON export (``--export-filename``) and maps
``process_exec``, ``process_kprobe`` (file and socket hooks from the
TracingPolicies in ``deploy/k8s/tetragon-policy.yaml``) and
``process_tracepoint`` events to :class:`RawEvent`.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from ...common.events import Source
from ..rawevent import CONNECT, DEVICE_OPEN, EXEC, FILE_OPEN, FILE_WRITE, RawEvent
from .base import Collector, JsonLinesTail

FILE_HOOKS = {"security_file_permission", "security_file_open", "fd_install", "security_mmap_file"}
WRITE_MASK = 0x2  # MAY_WRITE
CONNECT_HOOKS = {"tcp_connect", "security_socket_connect"}


def _ts(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _process_fields(proc: dict[str, Any]) -> dict[str, Any]:
    pod = proc.get("pod") or {}
    container = pod.get("container") or {}
    args = proc.get("arguments") or ""
    return {
        "pid": proc.get("pid"),
        "uid": proc.get("uid"),
        "binary": proc.get("binary"),
        "args": args.split() if isinstance(args, str) else list(args),
        "namespace": pod.get("namespace"),
        "pod": pod.get("name"),
        "container": container.get("name"),
        "container_id": (container.get("id") or "").split("://")[-1] or None,
        "image": (container.get("image") or {}).get("name"),
        "labels": {kv.split("=", 1)[0]: kv.split("=", 1)[1] for kv in pod.get("pod_labels", []) if "=" in kv}
        if isinstance(pod.get("pod_labels"), list) else dict(pod.get("pod_labels") or {}),
    }


def map_event(obj: dict[str, Any], device_prefixes: tuple[str, ...] = ("/dev/nvidia", "/dev/dri", "/dev/npu"),
              ) -> RawEvent | None:
    node = obj.get("node_name")
    ts = _ts(obj.get("time"))
    if "process_exec" in obj:
        proc = obj["process_exec"].get("process") or {}
        f = _process_fields(proc)
        parent = obj["process_exec"].get("parent") or {}
        return RawEvent(type=EXEC, source=Source.EBPF, node=node, ppid=parent.get("pid"),
                        extra={"parent_binary": parent.get("binary")}, **f, **({"ts": ts} if ts else {}))
    body = obj.get("process_kprobe") or obj.get("process_tracepoint")
    if not body:
        return None
    f = _process_fields(body.get("process") or {})
    fn = body.get("function_name") or body.get("event") or ""
    args = body.get("args") or []
    if fn in FILE_HOOKS:
        path = None
        mask = 0
        for a in args:
            if "file_arg" in a:
                path = a["file_arg"].get("path")
            if "int_arg" in a:
                mask = int(a["int_arg"])
        if not path:
            return None
        if path.startswith(device_prefixes):
            etype = DEVICE_OPEN
        else:
            etype = FILE_WRITE if mask & WRITE_MASK else FILE_OPEN
        return RawEvent(type=etype, source=Source.EBPF, node=node, path=path, extra={"hook": fn}, **f,
                        **({"ts": ts} if ts else {}))
    if fn in CONNECT_HOOKS:
        for a in args:
            sock = a.get("sock_arg") or a.get("sockaddr_arg")
            if sock:
                return RawEvent(type=CONNECT, source=Source.EBPF, node=node, dst_ip=sock.get("daddr") or sock.get("addr"),
                                dst_port=int(sock.get("dport") or sock.get("port") or 0), extra={"hook": fn}, **f,
                                **({"ts": ts} if ts else {}))
    return None


class TetragonCollector(Collector):
    name = "tetragon"

    def __init__(self, export_file: str | Path = "/var/run/cilium/tetragon/tetragon.log",
                 from_start: bool = False) -> None:
        super().__init__()
        self.tail = JsonLinesTail(export_file, from_start=from_start)

    def poll(self) -> list[RawEvent]:
        out = []
        for obj in self.tail.read():
            ev = map_event(obj)
            if ev is not None:
                out.append(ev)
        return out
