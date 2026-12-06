"""Inter-MDC IPSec topology model (hub-and-spoke + optional direct tunnels).

Example ``topology.yaml``::

    trust_domain: mdc.project
    hub: central
    sites:
      central: {gateway: 198.51.100.1, subnets: [10.0.0.0/16]}
      mdc-a:   {gateway: 203.0.113.10, subnets: [10.10.0.0/16]}
      mdc-b:   {gateway: 203.0.113.20, subnets: [10.20.0.0/16]}
    direct_tunnels:
      - [mdc-a, mdc-b]      # frequent AI-service migration between A and B
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Site:
    name: str
    gateway: str
    subnets: tuple[str, ...]
    gateway_id: str = ""

    @property
    def ike_id(self) -> str:
        return self.gateway_id or f"{self.name}-gw"


@dataclass(frozen=True)
class Tunnel:
    a: str
    b: str
    kind: str  # hub | direct

    @property
    def name(self) -> str:
        return f"{self.a}--{self.b}"

    def peer_of(self, site: str) -> str:
        return self.b if site == self.a else self.a


@dataclass
class Topology:
    hub: str
    sites: dict[str, Site]
    direct: list[tuple[str, str]] = field(default_factory=list)
    trust_domain: str = "mdc.project"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Topology:
        sites = {}
        for name, s in (data.get("sites") or {}).items():
            sites[name] = Site(name, str(s["gateway"]), tuple(s.get("subnets") or []),
                               s.get("gateway_id") or f"{name}-gw.{data.get('trust_domain', 'mdc.project')}")
        topo = cls(hub=data["hub"], sites=sites, direct=[tuple(p) for p in data.get("direct_tunnels") or []],
                   trust_domain=data.get("trust_domain", "mdc.project"))
        problems = topo.validate()
        if problems:
            raise ValueError("invalid topology: " + "; ".join(problems))
        return topo

    @classmethod
    def load(cls, path: str | Path) -> Topology:
        return cls.from_dict(yaml.safe_load(Path(path).read_text()))

    def validate(self) -> list[str]:
        problems = []
        if self.hub not in self.sites:
            problems.append(f"hub {self.hub!r} is not a site")
        nets: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
        for site in self.sites.values():
            try:
                ipaddress.ip_address(site.gateway)
            except ValueError:
                problems.append(f"{site.name}: gateway {site.gateway!r} is not an IP address")
            if not site.subnets:
                problems.append(f"{site.name}: no protected subnets")
            for s in site.subnets:
                try:
                    net = ipaddress.ip_network(s, strict=True)
                except ValueError as exc:
                    problems.append(f"{site.name}: bad subnet {s}: {exc}")
                    continue
                for other, onet in nets:
                    if other != site.name and net.version == onet.version and net.overlaps(onet):
                        problems.append(f"subnet {net} of {site.name} overlaps {onet} of {other}")
                nets.append((site.name, net))
        for a, b in self.direct:
            for x in (a, b):
                if x not in self.sites:
                    problems.append(f"direct tunnel references unknown site {x!r}")
            if self.hub in (a, b):
                problems.append(f"direct tunnel {a}-{b} duplicates a hub tunnel")
            if a == b:
                problems.append(f"direct tunnel {a}-{b} connects a site to itself")
        return problems

    def tunnels(self) -> list[Tunnel]:
        out = [Tunnel(self.hub, s, "hub") for s in sorted(self.sites) if s != self.hub]
        seen = set()
        for a, b in self.direct:
            key = tuple(sorted((a, b)))
            if key not in seen:
                seen.add(key)
                out.append(Tunnel(key[0], key[1], "direct"))
        return out

    def tunnels_of(self, site: str) -> list[Tunnel]:
        return [t for t in self.tunnels() if site in (t.a, t.b)]

    def reachable_via_hub(self, site: str) -> list[str]:
        """Remote subnets a spoke reaches through the hub (hub transit for non-direct peers)."""
        if site == self.hub:
            return []
        direct_peers = {t.peer_of(site) for t in self.tunnels_of(site) if t.kind == "direct"}
        nets = list(self.sites[self.hub].subnets)
        for name, s in sorted(self.sites.items()):
            if name not in (site, self.hub) and name not in direct_peers:
                nets += s.subnets
        return nets
