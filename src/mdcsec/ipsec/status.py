"""Tunnel status from ``swanctl --list-sas`` for heartbeats and events.

The parser is tolerant: it extracts the IKE_SA name/state/age and, per
CHILD_SA, the state and byte counters, ignoring lines it does not recognise.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Any

from ..common.events import Category, ResourceRef, SecurityEvent, Severity, Source

IKE_LINE = re.compile(r"^(?P<name>[\w.\-]+): #\d+, (?P<state>[A-Z_]+), IKEv(?P<ver>\d)")
CHILD_LINE = re.compile(r"^\s+(?P<name>[\w.\-]+): #\d+, reqid \d+, (?P<state>[A-Z_]+), (?P<mode>[A-Z_]+)")
ESTABLISHED = re.compile(r"established (?P<s>\d+)s ago")
REKEY = re.compile(r"rekeying in (?P<s>\d+)s")
BYTES = re.compile(r"^\s+(?P<dir>in|out)\s+\S+,\s+(?P<bytes>\d+) bytes")


@dataclass
class ChildSA:
    name: str
    state: str
    mode: str
    bytes_in: int = 0
    bytes_out: int = 0


@dataclass
class TunnelStatus:
    name: str
    state: str
    established_s: int | None = None
    bytes_in: int = 0
    bytes_out: int = 0
    last_rekey_s: int | None = None
    children: list[ChildSA] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("children")
        return d

    @property
    def healthy(self) -> bool:
        return self.state == "ESTABLISHED" and all(c.state == "INSTALLED" for c in self.children) and bool(self.children)


def parse_list_sas(text: str) -> list[TunnelStatus]:
    tunnels: list[TunnelStatus] = []
    current: TunnelStatus | None = None
    child: ChildSA | None = None
    for line in text.splitlines():
        m = IKE_LINE.match(line)
        if m:
            current = TunnelStatus(m.group("name"), m.group("state"))
            tunnels.append(current)
            child = None
            continue
        if current is None:
            continue
        m = CHILD_LINE.match(line)
        if m:
            child = ChildSA(m.group("name"), m.group("state"), m.group("mode"))
            current.children.append(child)
            continue
        m = ESTABLISHED.search(line)
        if m and child is None:
            current.established_s = int(m.group("s"))
        m = BYTES.match(line)
        if m and child is not None:
            n = int(m.group("bytes"))
            if m.group("dir") == "in":
                child.bytes_in += n
                current.bytes_in += n
            else:
                child.bytes_out += n
                current.bytes_out += n
    return tunnels


def current_status(timeout: int = 10) -> list[TunnelStatus]:
    binary = shutil.which("swanctl")
    if not binary:
        return []
    try:
        out = subprocess.run([binary, "--list-sas"], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_list_sas(out.stdout)


def missing_tunnels(expected: list[str], status: list[TunnelStatus]) -> list[str]:
    up = {t.name for t in status if t.healthy}
    return [name for name in expected if name not in up]


def tunnel_events(expected: list[str], status: list[TunnelStatus], resource: ResourceRef) -> list[SecurityEvent]:
    events = []
    for name in missing_tunnels(expected, status):
        events.append(SecurityEvent(
            resource=resource, agent_id="", source=Source.IPSEC, category=Category.FAULT,
            severity=Severity.HIGH, kind="ipsec.tunnel-down", subject={"tunnel": name},
            detail={"message": f"IPSec tunnel {name} is not established; inter-MDC traffic for it is blocked"},
        ))
    return events
