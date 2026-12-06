"""Registry-vs-reality consistency check.

For every active route, connect to the endpoint over TLS and compare the
SPIFFE identity in the presented certificate with the identity stored in the
registry.  A mismatch means traffic would reach something other than the
registered service (hijacked or dangling endpoint) and is reported.
"""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass

from cryptography import x509

from ..common.events import Category, ResourceRef, SecurityEvent, Severity, Source
from .ca import ProjectCA, service_identity
from .registry import RouteRegistry

CertFetcher = Callable[[str], x509.Certificate | None]


def fetch_peer_cert(endpoint: str, timeout: float = 5.0) -> x509.Certificate | None:
    host, _, port = endpoint.rpartition(":")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # identity is checked against the project CA below
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    except (OSError, ValueError):
        return None
    return x509.load_der_x509_certificate(der) if der else None


@dataclass
class Mismatch:
    service: str
    endpoint: str
    expected: str
    observed: str | None
    problems: list[str]


class ConsistencyChecker:
    def __init__(self, registry: RouteRegistry, ca: ProjectCA, fetch: CertFetcher = fetch_peer_cert) -> None:
        self.registry = registry
        self.ca = ca
        self.fetch = fetch

    def check(self) -> list[Mismatch]:
        out = []
        for route in self.registry.routes():
            if route.state != "active":
                continue
            cert = self.fetch(route.endpoint)
            if cert is None:
                out.append(Mismatch(route.service, route.endpoint, route.identity, None, ["endpoint unreachable"]))
                continue
            problems = self.ca.verify(cert)
            observed = service_identity(cert)
            if observed != route.identity:
                problems.append("endpoint presents a different service identity")
            if problems:
                out.append(Mismatch(route.service, route.endpoint, route.identity, observed, problems))
        return out

    def check_and_block(self, resource: ResourceRef) -> list[SecurityEvent]:
        events = []
        for mm in self.check():
            hijack = mm.observed is not None
            if hijack:
                self.registry.mark(mm.service, "blocked")
            events.append(SecurityEvent(
                resource=resource, agent_id="", source=Source.ROUTING,
                category=Category.MALICIOUS if hijack else Category.FAULT,
                severity=Severity.CRITICAL if hijack else Severity.MEDIUM,
                kind="routing.identity-mismatch" if hijack else "routing.endpoint-unreachable",
                subject={"service": mm.service},
                detail={"endpoint": mm.endpoint, "expected": mm.expected, "observed": mm.observed,
                        "problems": mm.problems, "route_blocked": hijack},
            ))
        return events
